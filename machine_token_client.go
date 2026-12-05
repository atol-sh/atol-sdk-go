package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MachineTokenClient requests tenant machine access tokens using an
// ML-DSA-87 DPoP key paired with a mint-only client credential.
type MachineTokenClient struct {
	endpoint string
	clientID string
	secret   string
	signer   *MLDSA87DPoPSigner
	http     *http.Client
}

// MintedMachineToken is the OAuth response to a machine token request.
// The receiving service must still verify the JWT, proof, and route policy.
type MintedMachineToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// NewMachineTokenClient binds the HTTPS tenant issuer and the mint-only
// client credential to signer. Supply an unauthenticated HTTP client if a
// specific transport policy is required. Redirects are disabled.
func NewMachineTokenClient(issuer, clientID, secret string, signer *MLDSA87DPoPSigner, httpClient *http.Client) (*MachineTokenClient, error) {
	base, err := serviceBaseURL(issuer)
	if err != nil || !strings.HasPrefix(base, "https://") {
		return nil, errors.New("machine token issuer requires a valid HTTPS origin")
	}
	if !isMachineKeyID(clientID) || !validMachineMintSecret(secret) || signer == nil || signer.key == nil {
		return nil, errors.New("machine token client requires a mint credential and an ML-DSA-87 proof key")
	}
	client := serviceHTTPClient(httpClient)
	client.Jar = nil
	return &MachineTokenClient{
		endpoint: base + "/auth/token", clientID: clientID, secret: secret, signer: signer, http: client,
	}, nil
}

func validMachineMintSecret(secret string) bool {
	for _, prefix := range []string{"atol_msk2_", "atol_msk_"} {
		if material, ok := strings.CutPrefix(secret, prefix); ok {
			return validBase64URL(material, 32)
		}
	}
	return false
}

// Mint requests an access token with a fresh proof. Call Mint again with
// a new proof after an ambiguous response. A prior attempt may have committed.
func (c *MachineTokenClient) Mint(ctx context.Context) (*MintedMachineToken, error) {
	proof, err := c.signer.SignProof(http.MethodPost, c.endpoint, "", "")
	if err != nil {
		return nil, fmt.Errorf("create machine token proof: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return nil, fmt.Errorf("create machine token request: %w", err)
	}
	req.SetBasicAuth(c.clientID, c.secret)
	req.Header.Set("DPoP", proof)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request machine access token: %w", err)
	}
	defer resp.Body.Close()
	const maxMintResponseBytes = 32 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMintResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read machine access token response: %w", err)
	}
	if len(body) > maxMintResponseBytes {
		return nil, errors.New("machine access token response exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, decodeMachineMintError(resp, body)
	}
	var token MintedMachineToken
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, errors.New("invalid machine access token response")
	}
	if token.TokenType != "DPoP" || token.ExpiresIn <= 0 || token.ExpiresIn > int64(machineTokenMaxAge/time.Second) {
		return nil, errors.New("invalid machine access token response")
	}
	// The issuer is a pinned HTTPS endpoint. The receiver still verifies the
	// signature. Reject a response outside the requested signing profile.
	strict := TokenValidator{requireMLDSA87: true}
	jwt, err := strict.parseJWT(token.AccessToken)
	if err != nil || len(jwt.Headers) != 1 || jwt.Headers[0].KeyID == "" || jwt.Headers[0].ExtraHeaders["typ"] != "at+jwt" {
		return nil, errors.New("machine issuer returned a token outside the ML-DSA-87 profile")
	}
	return &token, nil
}

func decodeMachineMintError(resp *http.Response, body []byte) error {
	var envelope struct {
		Code string `json:"error"`
	}
	_ = json.Unmarshal(body, &envelope)
	if !validServiceErrorCode(envelope.Code) {
		envelope.Code = ""
	}
	result := &ServiceError{Status: resp.StatusCode, Code: envelope.Code}
	if seconds, err := strconv.ParseInt(resp.Header.Get("Retry-After"), 10, 32); err == nil && seconds > 0 {
		result.RetryAfter = time.Duration(seconds) * time.Second
	}
	return result
}
