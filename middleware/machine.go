package middleware

import (
	"context"
	"maps"
	"net/http"
	"strings"

	sdk "atol.sh/sdk-go"
	"atol.sh/sdk-go/device"
	"atol.sh/sdk-go/identity"
)

// MachineRoute selects an exact HTTP method and escaped path, or a unary RPC
// method and procedure path. Query parameters are excluded.
type MachineRoute struct {
	Method string
	Path   string
}

// MachinePolicy authorizes a verified machine identity on its declared route.
type MachinePolicy func(ctx context.Context, principal sdk.MachinePrincipal) bool

// MachineHTTPMiddleware allows machine access on the wrapped HTTP route only
// with a successful policy decision. Ordinary user authentication is unchanged.
func MachineHTTPMiddleware(engine *sdk.Atol, routes map[MachineRoute]MachinePolicy) func(http.Handler) http.Handler {
	return httpMiddleware(engine, maps.Clone(routes), false)
}

// MachineRPCBridge verifies machine proofs and authorizes the exact HTTP
// procedure before forwarding the private proof marker. Wrap a Connect or
// gRPC ServeHTTP handler, with both unary and streaming interceptors installed.
// Only an intercepted unary procedure can turn the marker into a principal.
func MachineRPCBridge(engine *sdk.Atol, routes map[MachineRoute]MachinePolicy) func(http.Handler) http.Handler {
	return httpMiddleware(engine, maps.Clone(routes), true)
}

func admitMachineHTTP(w http.ResponseWriter, r *http.Request, next http.Handler, engine *sdk.Atol, scheme, token string, claims *identity.AtolClaims, routes map[MachineRoute]MachinePolicy, rpcBridge bool) {
	if len(routes) == 0 || len(r.Header.Values("Authorization")) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	path := r.URL.EscapedPath()
	policy := routes[MachineRoute{Method: r.Method, Path: path}]
	if policy == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if rpcBridge {
		if (r.Method != http.MethodPost && r.Method != http.MethodGet) || path != r.URL.Path {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	} else if isStreamingRPCContentType(r.Header.Get("Content-Type")) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if scheme != "DPoP" || engine.VerifyMachineProof(r, claims.Cnf.JKT, token) != nil {
		engine.DPoPValidator().WriteChallenge(w, true, sdk.WithInvalidProofError())
		return
	}
	principal := machinePrincipal(claims)
	ctx := verifiedMachineContext(r.Context(), principal)
	if !policy(ctx, principal) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if rpcBridge {
		ctx = markHTTPAuth(device.ContextWithoutDevice(r.Context()), engine, token, httpAuthContext{machineProcedure: path, dpopVerified: true})
	}
	next.ServeHTTP(w, r.WithContext(ctx))
}

func admitMachineRPC(ctx context.Context, engine *sdk.Atol, scheme, token, procedure string, claims *identity.AtolClaims, streaming bool) (context.Context, bool) {
	marker := verifiedHTTPAuth(ctx, engine, token)
	if streaming || !strings.EqualFold(scheme, "DPoP") || !marker.dpopVerified ||
		procedure == "" || marker.machineProcedure != procedure {
		return nil, false
	}
	return verifiedMachineContext(ctx, machinePrincipal(claims)), true
}

func verifiedMachineContext(ctx context.Context, principal sdk.MachinePrincipal) context.Context {
	return sdk.ContextMarkDPoPVerified(sdk.ContextWithMachinePrincipal(ctx, principal))
}

func machinePrincipal(claims *identity.AtolClaims) sdk.MachinePrincipal {
	return sdk.MachinePrincipal{ClientID: claims.ClientID, OrgID: claims.OrgID, TokenID: claims.TokenID}
}
