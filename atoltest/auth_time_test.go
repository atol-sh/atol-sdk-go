package atoltest

import (
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"

	sdk "atol.sh/sdk-go"
)

func TestValidateTokenAuthTime(t *testing.T) {
	factory := NewTokenFactory(t)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: factory.privateKey},
		(&jose.SignerOptions{}).WithHeader("kid", factory.kid).WithType("at+jwt"),
	)
	if err != nil {
		t.Fatal(err)
	}
	validator := sdk.NewTokenValidator(factory.JWKSUrl(), factory.Issuer(), "api", sdk.WithRequiredTokenType("at+jwt"))
	now := time.Now().UTC().Truncate(time.Second)
	standard := now.Add(-10 * time.Minute)
	legacy := now.Add(-time.Minute)
	base := gojosejwt.Claims{
		Issuer: factory.Issuer(), Subject: "test-user", Audience: gojosejwt.Audience{"api"},
		IssuedAt: gojosejwt.NewNumericDate(now), Expiry: gojosejwt.NewNumericDate(now.Add(time.Hour)),
	}
	for _, tc := range []struct {
		name    string
		claims  map[string]any
		want    time.Time
		wantErr bool
	}{
		{name: "standard", claims: map[string]any{"auth_time": standard.Unix()}, want: standard},
		{name: "legacy", claims: map[string]any{"atol:auth_time": legacy.Unix()}, want: legacy},
		{name: "standard wins over newer legacy", claims: map[string]any{"auth_time": standard.Unix(), "atol:auth_time": legacy.Unix()}, want: standard},
		{name: "absent even with iat"},
		{name: "zero standard does not use legacy", claims: map[string]any{"auth_time": 0, "atol:auth_time": legacy.Unix()}},
		{name: "non-numeric standard", claims: map[string]any{"auth_time": "invalid", "atol:auth_time": legacy.Unix()}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := gojosejwt.Signed(signer).Claims(base).Claims(tc.claims).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			principal, _, claims, _, err := validator.ValidateToken(t.Context(), token)
			if tc.wantErr {
				if err == nil {
					t.Fatal("ValidateToken accepted a non-numeric auth_time")
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateToken: %v", err)
			}
			if !principal.AuthTime.Equal(tc.want) {
				t.Errorf("Principal.AuthTime = %v, want %v", principal.AuthTime, tc.want)
			}
			var wantUnix int64
			if !tc.want.IsZero() {
				wantUnix = tc.want.Unix()
			}
			if claims.AuthTime != wantUnix {
				t.Errorf("claims.AuthTime = %d, want %d", claims.AuthTime, wantUnix)
			}
		})
	}
}
