package bootstrap

import (
	"bytes"
	"context"
	"crypto/sha512"
	"net/http/httptest"
	"strings"
	"testing"

	apiv1 "atol.sh/sdk-go/gen/go/atol/api/v1"
	"atol.sh/sdk-go/gen/go/atol/api/v1/apiv1connect"
	policyengine "atol.sh/sdk-go/policy/engine"
	"connectrpc.com/connect"
	"github.com/open-policy-agent/opa/v1/bundle"
)

type snapshotFixture struct {
	apiv1connect.UnimplementedDPAgentServiceHandler
	snapshot *apiv1.GetBootstrapSnapshotResponse
}

func (f snapshotFixture) GetBootstrapSnapshot(context.Context, *connect.Request[apiv1.GetBootstrapSnapshotRequest]) (*connect.Response[apiv1.GetBootstrapSnapshotResponse], error) {
	return connect.NewResponse(f.snapshot), nil
}

func TestStrictBootstrapLoadsVerifiedPolicy(t *testing.T) {
	var archive bytes.Buffer
	if err := bundle.Write(&archive, bundle.Bundle{
		Modules: []bundle.ModuleFile{{URL: "/policy.rego", Path: "/policy.rego", Raw: []byte("package atol\nallow := true\n")}},
		Data:    map[string]any{"atol": map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum512(archive.Bytes())
	_, handler := apiv1connect.NewDPAgentServiceHandler(snapshotFixture{snapshot: &apiv1.GetBootstrapSnapshotResponse{
		TenantId: "tenant", PolicyBundle: archive.Bytes(), PolicyBundleSha512: digest[:], PolicyBundleVersion: 1,
	}})
	server := httptest.NewServer(handler)
	defer server.Close()
	engine := policyengine.New(nil)
	if _, err := BootstrapWithPolicyBundleIntegrity(t.Context(), server.URL, "tenant", server.Client(), nil, engine); err != nil {
		t.Fatalf("load verified archive: %v", err)
	}
	decision, err := engine.Evaluate(t.Context(), policyengine.EvalInput{User: "user:test", Relation: "view", Object: "document:synthetic"})
	if err != nil || decision == nil || !decision.Allowed {
		t.Fatalf("verified policy was not used: %v", err)
	}
}

func TestBootstrapChecksBundleBeforeLoadingPolicy(t *testing.T) {
	archive := []byte("candidate policy archive")
	wrong := sha512.Sum512([]byte("other archive"))
	for _, tc := range []struct {
		name    string
		archive []byte
		digest  []byte
		version int32
		wantErr string
	}{
		{name: "missing", archive: archive, version: 1, wantErr: "invalid SHA-512"},
		{name: "wrong", archive: archive, digest: wrong[:], version: 1, wantErr: "digest mismatch"},
		{name: "missing active archive", version: 1, wantErr: "inconsistent active policy"},
		{name: "inactive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, handler := apiv1connect.NewDPAgentServiceHandler(snapshotFixture{snapshot: &apiv1.GetBootstrapSnapshotResponse{
				TenantId: "tenant", PolicyBundle: tc.archive, PolicyBundleSha512: tc.digest, PolicyBundleVersion: tc.version,
			}})
			server := httptest.NewServer(handler)
			defer server.Close()
			result, err := BootstrapWithPolicyBundleIntegrity(t.Context(), server.URL, "tenant", server.Client(), nil, nil)
			if tc.wantErr == "" {
				if err != nil || result == nil {
					t.Fatalf("bootstrap without an active policy: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) || result != nil {
				t.Fatalf("bootstrap error %v, want %q", err, tc.wantErr)
			}
		})
	}
}
