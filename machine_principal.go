package sdk

import (
	"context"

	"atol.sh/sdk-go/device"
)

const machinePrincipalContextKey contextKey = "atol_machine"

// MachinePrincipal is a verified machine identity and access token ID.
type MachinePrincipal struct {
	ClientID string
	OrgID    string
	TokenID  string
}

// Subject returns the issuer-assigned identity of the machine credential.
func (p MachinePrincipal) Subject() string {
	return "machine:" + p.ClientID
}

// MachinePrincipalFromContext returns the machine identity admitted by the
// resource middleware. Machine requests have no authenticated user or session.
func MachinePrincipalFromContext(ctx context.Context) (MachinePrincipal, bool) {
	p, ok := ctx.Value(machinePrincipalContextKey).(MachinePrincipal)
	return p, ok
}

// ContextWithMachinePrincipal stores a machine principal in the context.
// The context value alone does not satisfy the middleware's DPoP checks.
func ContextWithMachinePrincipal(ctx context.Context, p MachinePrincipal) context.Context {
	return context.WithValue(device.ContextWithoutDevice(ctx), machinePrincipalContextKey, p)
}
