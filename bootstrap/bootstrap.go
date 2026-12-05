// Package bootstrap implements SDK state initialization from the control plane.
package bootstrap

import (
	"context"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel"

	apiv1 "atol.sh/sdk-go/gen/go/atol/api/v1"
	"atol.sh/sdk-go/gen/go/atol/api/v1/apiv1connect"
	"atol.sh/sdk-go/internal/policyintegrity"
	policyengine "atol.sh/sdk-go/policy/engine"
	"atol.sh/sdk-go/zanzibar"
)

// Result contains the bootstrap state and continuation token.
type Result struct {
	ContinuationToken string
	// TenantID is the canonical tenant authorized by the control plane.
	TenantID string
	// AuthorizationModelRevision is the monotonic revision loaded into the
	// Zanzibar engine.
	AuthorizationModelRevision int64
	// PolicyData is the dynamic policy-data overlay loaded at bootstrap. The
	// sync client re-applies it on bundle swaps so it is not wiped (ADR 0022).
	PolicyData map[string]any
}

// Bootstrap fetches state from the control plane and loads it into the engines.
func Bootstrap(ctx context.Context, controlPlaneURL, orgID string, httpClient *http.Client, zanzibarEngine *zanzibar.Engine, policyEngine *policyengine.Engine) (*Result, error) {
	return bootstrap(ctx, controlPlaneURL, orgID, httpClient, zanzibarEngine, policyEngine, false)
}

// BootstrapWithPolicyBundleIntegrity requires a SHA-512 commitment for an active bundle.
func BootstrapWithPolicyBundleIntegrity(ctx context.Context, controlPlaneURL, orgID string, httpClient *http.Client, zanzibarEngine *zanzibar.Engine, policyEngine *policyengine.Engine) (*Result, error) {
	return bootstrap(ctx, controlPlaneURL, orgID, httpClient, zanzibarEngine, policyEngine, true)
}

func bootstrap(ctx context.Context, controlPlaneURL, orgID string, httpClient *http.Client, zanzibarEngine *zanzibar.Engine, policyEngine *policyengine.Engine, requireBundleDigest bool) (*Result, error) {
	ctx, span := otel.Tracer("atol-sdk").Start(ctx, "sdk.Bootstrap")
	defer span.End()

	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	// Create Connect-go client for DPAgentService.
	client := apiv1connect.NewDPAgentServiceClient(
		httpClient,
		controlPlaneURL,
	)

	// Fetch bootstrap snapshot.
	resp, err := client.GetBootstrapSnapshot(ctx, connect.NewRequest(&apiv1.GetBootstrapSnapshotRequest{
		OrgId: orgID,
	}))
	if err != nil {
		return nil, fmt.Errorf("get bootstrap snapshot: %w", err)
	}

	snap := resp.Msg
	if snap.GetTenantId() == "" {
		return nil, fmt.Errorf("get bootstrap snapshot: canonical tenant ID is empty")
	}
	if requireBundleDigest && ((len(snap.GetPolicyBundle()) == 0 && snap.GetPolicyBundleVersion() != 0) ||
		(len(snap.GetPolicyBundle()) != 0 && snap.GetPolicyBundleVersion() <= 0)) {
		return nil, fmt.Errorf("get bootstrap snapshot: inconsistent active policy bundle state")
	}
	if err := policyintegrity.Verify(snap.GetPolicyBundle(), snap.GetPolicyBundleSha512(), requireBundleDigest); err != nil {
		return nil, fmt.Errorf("get bootstrap snapshot: %w", err)
	}

	// Load authorization model.
	if snap.AuthorizationModel != "" {
		var loadErr error
		if snap.GetAuthorizationModelRevision() > 0 {
			loadErr = zanzibarEngine.ActivateModel(
				[]byte(snap.AuthorizationModel), snap.GetAuthorizationModelRevision(),
			)
		} else {
			loadErr = zanzibarEngine.LoadModel([]byte(snap.AuthorizationModel))
		}
		if loadErr != nil {
			return nil, fmt.Errorf("load authorization model: %w", loadErr)
		}
	}

	// Load tuples into Zanzibar engine.
	// Proto tuples use "type:id" format for User and Object, matching WriteTuple's API.
	for _, t := range snap.Tuples {
		if err := zanzibarEngine.WriteTuple(ctx, t.User, t.Relation, t.Object); err != nil {
			return nil, fmt.Errorf("write tuple: %w", err)
		}
	}

	// Load policy bundle with the dynamic data overlay.
	var policyData map[string]any
	if snap.PolicyData != nil {
		policyData = snap.PolicyData.AsMap()
	}
	if len(snap.PolicyBundle) > 0 {
		if err := policyEngine.LoadBundle(snap.PolicyBundle, policyData); err != nil {
			return nil, fmt.Errorf("load policy bundle: %w", err)
		}
	}

	return &Result{
		ContinuationToken:          snap.ContinuationToken,
		TenantID:                   snap.GetTenantId(),
		AuthorizationModelRevision: snap.GetAuthorizationModelRevision(),
		PolicyData:                 policyData,
	}, nil
}
