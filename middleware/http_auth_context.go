package middleware

import (
	"context"
	"crypto/sha512"

	sdk "atol.sh/sdk-go"
)

type httpAuthContextKey struct{}

type httpAuthContext struct {
	engine           *sdk.Atol
	tokenHash        [sha512.Size384]byte
	clientIP         string
	dpopVerified     bool
	machineProcedure string
}

func markHTTPAuth(ctx context.Context, engine *sdk.Atol, token string, marker httpAuthContext) context.Context {
	marker.engine = engine
	marker.tokenHash = sha512.Sum384([]byte(token))
	return context.WithValue(ctx, httpAuthContextKey{}, marker)
}

func verifiedHTTPAuth(ctx context.Context, engine *sdk.Atol, token string) httpAuthContext {
	marker, ok := ctx.Value(httpAuthContextKey{}).(httpAuthContext)
	if !ok || marker.engine != engine || marker.tokenHash != sha512.Sum384([]byte(token)) {
		return httpAuthContext{}
	}
	return marker
}
