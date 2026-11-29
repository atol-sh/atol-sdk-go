package atoltest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"

	sdk "atol.sh/sdk-go"
	"atol.sh/sdk-go/identity"
)

const (
	machineClientID = "atol_mkid_AAAAAAAAAAAAAAAAAAAAAA"
	machineOrgID    = "01KBJX5N9P3M51DG67T31FNKDC"
	machineAudience = "game"
)

func TestMachineTokenProfile(t *testing.T) {
	t.Parallel()
	f := NewMachineTokenFactory(t)
	prover, err := NewDPoPProver()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	validator := sdk.NewTokenValidator(f.JWKSUrl(), f.Issuer(), machineAudience,
		sdk.WithExpectedOrgID(machineOrgID), sdk.WithAllowTestTokens(), sdk.WithMachineTokens(f.MachineJWKSUrl(), machineAudience))
	mint := func(opts ...TokenOption) string {
		return f.MintMachineToken(machineClientID, machineOrgID, machineAudience, prover.JKT(), opts...)
	}

	token := mint(WithJTI("token-a"))
	user, identity, claims, session, err := validator.ValidateToken(ctx, token)
	if err != nil {
		t.Fatalf("validate machine token: %v", err)
	}
	if user != nil || identity != nil || session != "" {
		t.Error("machine JWT returned human or session context")
	}
	if !claims.Machine || claims.ClientID != machineClientID || claims.OrgID != machineOrgID || claims.TokenID != "token-a" {
		t.Error("verified machine claims did not match the fixture")
	}

	for _, tc := range []struct {
		name string
		opts []TokenOption
	}{
		{name: "wrong tenant", opts: []TokenOption{WithOrgID("tenant-b")}},
		{name: "wrong audience", opts: []TokenOption{WithAudience("other-game")}},
		{name: "ordinary subject", opts: []TokenOption{WithSubject("alice")}},
		{name: "wrong token type", opts: []TokenOption{WithTokenType("JWT")}},
		{name: "missing confirmation", opts: []TokenOption{WithConfirmation("")}},
		{name: "noncanonical confirmation", opts: []TokenOption{WithConfirmation("wrong")}},
		{name: "machine and test markers", opts: []TokenOption{WithTestUser()}},
		{name: "machine and roles", opts: []TokenOption{WithRoles("admin")}},
		{name: "machine and identity", opts: []TokenOption{WithIdentity("alice", "oidc")}},
		{name: "machine and MFA", opts: []TokenOption{WithMFA()}},
		{name: "machine and auth time", opts: []TokenOption{WithAuthTime(time.Now())}},
		{name: "machine and plan", opts: []TokenOption{WithPlan("enterprise")}},
		{name: "overlong lifetime", opts: []TokenOption{WithExpiry(301 * time.Second)}},
		{name: "expired within user clock skew", opts: []TokenOption{WithExpiry(-5 * time.Second)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, _, err := validator.ValidateToken(ctx, mint(tc.opts...)); !errors.Is(err, sdk.ErrMachineTokenRejected) {
				t.Errorf("validation error = %v, want machine token rejected", err)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"wrong issuer", f.machine.mint(f.Issuer()+"/other", machineFixture(prover.JKT()), nil)},
		{"same purpose with ordinary signature", f.tokenSigningKey.mint(f.Issuer(), machineFixture(prover.JKT()), nil)},
		{"human profile with machine signature", f.machine.mint(f.Issuer(), tokenConfig{
			subject: "alice", audience: machineAudience, authMethod: "password", expiry: time.Minute,
		}, nil)},
		{"invalid client ID", f.MintMachineToken("atol_mkid_wrong", machineOrgID, machineAudience, prover.JKT())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, _, err := validator.ValidateToken(ctx, tc.token); err == nil {
				t.Error("validation succeeded, want rejection")
			}
		})
	}

	t.Run("ordinary and test-user claims remain valid", func(t *testing.T) {
		for _, method := range []string{"password", "test"} {
			token := f.MintToken(WithAudience(machineAudience), WithOrgID(machineOrgID), WithAuthMethod(method), WithJTI("session-a"))
			user, _, claims, session, err := validator.ValidateToken(ctx, token)
			if err != nil || user == nil || claims.Machine || session != "session-a" {
				t.Errorf("method %s received unexpected user or session result, error = %v", method, err)
			}
		}
	})

	t.Run("test-user opt-in never enables machine verification", func(t *testing.T) {
		baseline := sdk.NewTokenValidator(f.JWKSUrl(), f.Issuer(), machineAudience,
			sdk.WithExpectedOrgID(machineOrgID), sdk.WithAllowTestTokens())
		if _, _, _, _, err := baseline.ValidateToken(ctx, token); !errors.Is(err, sdk.ErrMachineTokenRejected) {
			t.Errorf("validation error = %v, want machine token rejected", err)
		}
	})
}

func TestMachineSignatureOutsideLegacyTrust(t *testing.T) {
	t.Parallel()
	f := NewMachineTokenFactory(t)
	prover, err := NewDPoPProver()
	if err != nil {
		t.Fatal(err)
	}
	machine := f.MintMachineToken(machineClientID, machineOrgID, machineAudience, prover.JKT())
	token, err := gojosejwt.ParseSigned(machine, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}

	// Exercise just the legacy trust boundary, without audience, token type,
	// machine markers, or any claim-level rejection in the new validator.
	legacyKeys, err := identity.NewJWKSFetcher(f.JWKSUrl()).GetKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyKeys.Keys) == 0 || len(legacyKeys.Key(token.Headers[0].KeyID)) > 0 {
		t.Fatal("ordinary JWKS unexpectedly empty or contains the machine key ID")
	}
	for _, key := range legacyKeys.Keys {
		var claims gojosejwt.Claims
		if err := token.Claims(key.Key, &claims); err == nil {
			t.Error("legacy JWKS verified machine signature")
		}
	}
}

func machineFixture(jkt string) tokenConfig {
	return tokenConfig{
		subject: "machine:" + machineClientID, clientID: machineClientID,
		orgID: machineOrgID, audience: machineAudience, jkt: jkt,
		typ: "at+jwt", authMethod: "machine", expiry: time.Minute,
	}
}
