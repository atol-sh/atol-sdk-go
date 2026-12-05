// Command atoltest-server runs a standalone mock OIDC server for E2E tests.
// It replaces external Node.js mock-auth servers with a single Go binary.
//
// Usage:
//
//	go run atol.sh/sdk-go/cmd/atoltest-server [-addr :3100] [-signing-algorithm ML-DSA-87]
//
// Endpoints:
//
//	GET  /.well-known/openid-configuration  — OIDC discovery document
//	GET  /.well-known/jwks.json             — JSON Web Key Set
//	POST /oauth/token                       — Mint a signed JWT
//	GET  /health                            — Health check
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"
)

func main() {
	addr := flag.String("addr", ":3100", "listen address")
	algorithm := flag.String("signing-algorithm", defaultSigningAlgorithm, "JWT signing algorithm (ML-DSA-87 or RS256)")
	flag.Parse()

	s, err := newServer(*algorithm)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("atoltest-server listening on %s", *addr)
	if err := http.ListenAndServe(*addr, s.handler()); err != nil {
		log.Fatal(err)
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("POST /oauth/token", s.handleToken)
	mux.HandleFunc("GET /health", s.handleHealth)

	return corsMiddleware(mux)
}

func (s *server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": []any{s.jwk}})
}

func (s *server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	base := fmt.Sprintf("http://%s", r.Host)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"jwks_uri":                              base + "/.well-known/jwks.json",
		"userinfo_endpoint":                     base + "/userinfo",
		"id_token_signing_alg_values_supported": []string{s.algorithm},
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
	})
}

type tokenRequest struct {
	Sub      string   `json:"sub"`
	Email    string   `json:"email"`
	OrgID    string   `json:"org_id"`
	Roles    []string `json:"roles"`
	Plan     string   `json:"plan"`
	Audience string   `json:"audience"`
}

func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	var req tokenRequest
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
	}

	if req.Sub == "" {
		req.Sub = "test-user"
	}
	if req.Email == "" {
		req.Email = "test@example.com"
	}

	issuer := fmt.Sprintf("http://%s", r.Host)
	accessToken, err := mintToken(s.accessSigner, issuer, req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}

	idToken := accessToken
	if s.idSigner != nil {
		idToken, err = mintToken(s.idSigner, issuer, req)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   86400,
		"id_token":     idToken,
	})
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func mintToken(signer jose.Signer, issuer string, req tokenRequest) (string, error) {
	now := time.Now()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("generate token ID: %w", err)
	}

	standard := gojosejwt.Claims{
		Issuer:   issuer,
		Subject:  req.Sub,
		IssuedAt: gojosejwt.NewNumericDate(now),
		Expiry:   gojosejwt.NewNumericDate(now.Add(24 * time.Hour)),
		ID:       hex.EncodeToString(nonce[:]),
	}
	if req.Audience != "" {
		standard.Audience = gojosejwt.Audience{req.Audience}
	}

	custom := map[string]any{
		"email": req.Email,
	}
	if req.OrgID != "" {
		custom["atol:org_id"] = req.OrgID
	}
	if len(req.Roles) > 0 {
		custom["atol:roles"] = req.Roles
	}
	if req.Plan != "" {
		custom["atol:plan"] = req.Plan
	}

	return gojosejwt.Signed(signer).Claims(standard).Claims(custom).Serialize()
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
