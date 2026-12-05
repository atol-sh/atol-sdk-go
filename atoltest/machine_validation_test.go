package atoltest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	sdk "atol.sh/sdk-go"
)

func TestValidateMachineTokenBindsClientAndProof(t *testing.T) {
	t.Parallel()

	t.Run("compatibility", func(t *testing.T) {
		t.Parallel()
		verifyMachineTokenBindings(t, NewMachineTokenFactory(t), NewDPoPProver, nil, nil)
	})
	t.Run("ML-DSA-87", func(t *testing.T) {
		t.Parallel()
		verifyMachineTokenBindings(t, NewCNSATokenFactory(t), NewMLDSA87DPoPProver,
			[]sdk.ValidatorOption{sdk.WithRequiredMLDSA87()}, []sdk.DPoPValidatorOption{sdk.WithRequiredMLDSA87Proofs()})
	})
}

func verifyMachineTokenBindings(t *testing.T, factory *TokenFactory, newProver func() (*DPoPProver, error),
	tokenOptions []sdk.ValidatorOption, proofOptions []sdk.DPoPValidatorOption,
) {
	t.Helper()

	validator := sdk.NewTokenValidator(factory.JWKSUrl(), factory.Issuer(), machineAudience,
		append(tokenOptions, sdk.WithExpectedOrgID(machineOrgID), sdk.WithMachineTokens(factory.MachineJWKSUrl(), machineAudience))...)
	prover, err := newProver()
	if err != nil {
		t.Fatal(err)
	}
	other, err := newProver()
	if err != nil {
		t.Fatal(err)
	}
	guard := sdk.NewSingleVerifierReplayGuard()
	dpop := sdk.NewDPoPValidator(append(proofOptions, sdk.WithReplayGuard(guard))...)
	const origin = "https://api.example.com"
	token := factory.MintMachineToken(machineClientID, machineOrgID, machineAudience, prover.JKT(), WithJTI("one"))
	secondToken := factory.MintMachineToken(machineClientID, machineOrgID, machineAudience, prover.JKT(), WithJTI("two"))
	request := func(t *testing.T, key *DPoPProver, proofToken string) *http.Request {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, origin+"/operate", nil).WithContext(t.Context())
		req.Header.Set("Authorization", "DPoP "+token)
		if key != nil {
			proofJWT, err := key.Proof(req.Method, req.URL.String(), proofToken)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("DPoP", proofJWT)
		}
		return req
	}
	for _, tc := range []struct {
		name, client string
		key          *DPoPProver
		proofToken   string
		want         error
	}{
		{"different client", "atol_mkid_AQEBAQEBAQEBAQEBAQEBAQ", prover, token, sdk.ErrMachineTokenRejected},
		{"empty expected client", "", prover, token, sdk.ErrMachineTokenRejected},
		{"different proof key", machineClientID, other, token, sdk.ErrDPoPJKTMismatch},
		{"different access token", machineClientID, prover, secondToken, sdk.ErrDPoPATHMismatch},
		{"absent proof", machineClientID, nil, token, sdk.ErrDPoPMalformed},
		{"absent token hash", machineClientID, prover, "", sdk.ErrDPoPATHMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := request(t, tc.key, tc.proofToken)
			if claims, err := validator.ValidateMachineToken(req, dpop, origin, tc.client); claims != nil || !errors.Is(err, tc.want) {
				t.Errorf("got claims=%t, error=%v, want %v", claims != nil, err, tc.want)
			}
		})
	}
	req := request(t, prover, token)
	if _, err := validator.ValidateMachineToken(req, sdk.NewDPoPValidator(), origin, machineClientID); !errors.Is(err, sdk.ErrMachineTokenRejected) {
		t.Errorf("missing explicit replay guard returned %v, want machine token rejection", err)
	}
	bearer := req.Clone(t.Context())
	bearer.Header.Set("Authorization", "Bearer "+token)
	if _, err := validator.ValidateMachineToken(bearer, dpop, origin, machineClientID); !errors.Is(err, sdk.ErrMachineTokenRejected) {
		t.Errorf("bearer scheme returned %v, want machine token rejection", err)
	}
	claims, err := validator.ValidateMachineToken(req, dpop, origin, machineClientID)
	if err != nil || claims == nil || claims.ClientID != machineClientID || !claims.Machine {
		t.Fatalf("valid token returned claims=%t, error=%v", claims != nil, err)
	}
	if _, err := validator.ValidateMachineToken(req, dpop, origin, machineClientID); !errors.Is(err, sdk.ErrDPoPReplay) {
		t.Errorf("reused request returned %v, want replay error", err)
	}
	secondVerifier := sdk.NewDPoPValidator(append(proofOptions, sdk.WithReplayGuard(guard))...)
	if _, err := validator.ValidateMachineToken(req.Clone(t.Context()), secondVerifier, origin, machineClientID); !errors.Is(err, sdk.ErrDPoPReplay) {
		t.Errorf("reused proof on a second request and verifier returned %v, want replay error", err)
	}

}

func TestCNSATokenFactoryValidatesOrdinaryUserToken(t *testing.T) {
	t.Parallel()

	factory := NewCNSATokenFactory(t)
	validator := sdk.NewTokenValidator(factory.JWKSUrl(), factory.Issuer(), "ordinary-api",
		sdk.WithRequiredMLDSA87(), sdk.WithRequiredTokenType("at+jwt"))
	token := factory.MintToken(WithSubject("test-user"), WithAudience("ordinary-api"))
	user, _, claims, _, err := validator.ValidateToken(t.Context(), token)
	if err != nil || user == nil || user.UserID != "test-user" || claims == nil || claims.Machine {
		t.Fatalf("ordinary token returned user=%t, claims=%t, error=%v", user != nil, claims != nil, err)
	}
}

func TestMachineTokenFailFast(t *testing.T) {
	t.Parallel()
	factory := NewMachineTokenFactory(t)
	prover, err := NewDPoPProver()
	if err != nil {
		t.Fatal(err)
	}
	var machineRequests atomic.Int32
	canceled := make(chan struct{}, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/machine-jwks.json" {
			machineRequests.Add(1)
			<-r.Context().Done()
			canceled <- struct{}{}
			return
		}
		key := factory.public.(jose.JSONWebKey)
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	validator := sdk.NewTokenValidator(server.URL+"/keys", server.URL, machineAudience,
		sdk.WithExpectedOrgID(machineOrgID), sdk.WithMachineTokens(server.URL+"/.well-known/machine-jwks.json", machineAudience),
		sdk.WithMachineTokenFailFast(200*time.Millisecond))
	token := factory.machine.mint(server.URL, machineFixture(prover.JKT()), nil)
	for range 2 {
		if _, _, _, _, err := validator.ValidateToken(t.Context(), token); !errors.Is(err, sdk.ErrMachineTokenRejected) {
			t.Errorf("JWKS timeout or cooldown returned %v, want machine token rejection", err)
		}
	}
	if got := machineRequests.Load(); got != 1 {
		t.Errorf("got %d machine JWKS requests, want 1", got)
	}
	t.Run("caller deadline", func(t *testing.T) {
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("configured timeout did not cancel the request")
		}
		validator := sdk.NewTokenValidator(server.URL+"/keys", server.URL, machineAudience,
			sdk.WithExpectedOrgID(machineOrgID), sdk.WithMachineTokens(server.URL+"/.well-known/machine-jwks.json", machineAudience),
			sdk.WithMachineTokenFailFast(time.Minute))
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		if _, _, _, _, err := validator.ValidateToken(ctx, token); !errors.Is(err, sdk.ErrMachineTokenRejected) {
			t.Errorf("caller timeout returned %v, want machine token rejection", err)
		}
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("caller deadline did not cancel the request")
		}
	})
	ordinary := factory.tokenSigningKey.mint(server.URL, tokenConfig{
		subject: "alice", authMethod: "password", audience: machineAudience, expiry: time.Minute,
	}, nil)
	if user, _, _, _, err := validator.ValidateToken(t.Context(), ordinary); err != nil || user == nil {
		t.Errorf("ordinary validation got user=%t, error=%v", user != nil, err)
	}
}
