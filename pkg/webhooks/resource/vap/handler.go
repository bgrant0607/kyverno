package vap

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/kyverno/kyverno/pkg/admissionpolicy"
	"github.com/kyverno/kyverno/pkg/clients/dclient"
	engineapi "github.com/kyverno/kyverno/pkg/engine/api"
	admissionutils "github.com/kyverno/kyverno/pkg/utils/admission"
	"github.com/kyverno/kyverno/pkg/webhooks/handlers"
	"go.uber.org/multierr"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	admissionregistrationv1listers "k8s.io/client-go/listers/admissionregistration/v1"
)

type handler struct {
	vapLister        admissionregistrationv1listers.ValidatingAdmissionPolicyLister
	vapBindingLister admissionregistrationv1listers.ValidatingAdmissionPolicyBindingLister
	client           dclient.Interface
}

func New(
	vapLister admissionregistrationv1listers.ValidatingAdmissionPolicyLister,
	vapBindingLister admissionregistrationv1listers.ValidatingAdmissionPolicyBindingLister,
	client dclient.Interface,
) *handler {
	return &handler{
		vapLister:        vapLister,
		vapBindingLister: vapBindingLister,
		client:           client,
	}
}

func (h *handler) Validate(ctx context.Context, logger logr.Logger, admissionRequest handlers.AdmissionRequest, _ string, _ time.Time) handlers.AdmissionResponse {
	// Extract the resource from the admission request.
	newResource, oldResource, err := admissionutils.ExtractResources(nil, admissionRequest.AdmissionRequest)
	if err != nil {
		logger.Error(err, "failed to extract resources")
		return admissionutils.Response(admissionRequest.UID, err)
	}
	resource := newResource
	if resource.Object == nil {
		resource = oldResource
	}

	gvk := schema.GroupVersionKind{
		Group:   admissionRequest.Kind.Group,
		Version: admissionRequest.Kind.Version,
		Kind:    admissionRequest.Kind.Kind,
	}
	gvr := schema.GroupVersionResource{
		Group:    admissionRequest.Resource.Group,
		Version:  admissionRequest.Resource.Version,
		Resource: admissionRequest.Resource.Resource,
	}

	// List all ValidatingAdmissionPolicies and bindings.
	policies, err := h.vapLister.List(labels.Everything())
	if err != nil {
		logger.Error(err, "failed to list ValidatingAdmissionPolicies")
		return admissionutils.Response(admissionRequest.UID, err)
	}
	bindings, err := h.vapBindingLister.List(labels.Everything())
	if err != nil {
		logger.Error(err, "failed to list ValidatingAdmissionPolicyBindings")
		return admissionutils.Response(admissionRequest.UID, err)
	}

	// Evaluate each policy against the resource.
	var errs []error
	var warnings []string
	for _, policy := range policies {
		policyData := engineapi.NewValidatingAdmissionPolicyData(policy)
		for _, binding := range bindings {
			if binding.Spec.PolicyName == policy.GetName() {
				policyData.AddBinding(*binding)
			}
		}

		response, err := admissionpolicy.Validate(policyData, resource, gvk, gvr, map[string]map[string]string{}, h.client, nil, false)
		if err != nil {
			logger.Error(err, "failed to validate resource against ValidatingAdmissionPolicy", "policy", policy.GetName())
			errs = append(errs, fmt.Errorf("ValidatingAdmissionPolicy %s error: %w", policy.GetName(), err))
			continue
		}

		for _, rule := range response.PolicyResponse.Rules {
			switch rule.Status() {
			case engineapi.RuleStatusFail:
				errs = append(errs, fmt.Errorf("ValidatingAdmissionPolicy %s failed: %s", policy.GetName(), rule.Message()))
			case engineapi.RuleStatusError:
				errs = append(errs, fmt.Errorf("ValidatingAdmissionPolicy %s error: %s", policy.GetName(), rule.Message()))
			case engineapi.RuleStatusWarn:
				warnings = append(warnings, fmt.Sprintf("ValidatingAdmissionPolicy %s: %s", policy.GetName(), rule.Message()))
			}
		}
	}

	return admissionutils.Response(admissionRequest.UID, multierr.Combine(errs...), warnings...)
}
