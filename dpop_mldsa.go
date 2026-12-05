package sdk

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"atol.sh/sdk-go/internal/mldsajose"
)

const maxDPoPProofBytes = 24 << 10

type dpopClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
	IAT   int64  `json:"iat"`
}

type mldsaDPoPHeader struct {
	Algorithm string              `json:"alg"`
	Type      string              `json:"typ"`
	JWK       mldsajose.PublicJWK `json:"jwk"`
}

func decodeDPoPSegment(value string) ([]byte, error) {
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return nil, ErrDPoPMalformed
	}
	return base64.RawURLEncoding.Strict().DecodeString(value)
}

func dpopProtectedHeader(raw string) ([]string, string, error) {
	segments := strings.SplitN(raw, ".", 4)
	if len(segments) != 3 {
		return nil, "", ErrDPoPMalformed
	}
	header, err := decodeDPoPSegment(segments[0])
	if err != nil {
		return nil, "", ErrDPoPMalformed
	}
	var fields machineClaimFields
	if err := json.Unmarshal(header, &fields); err != nil {
		return nil, "", ErrDPoPMalformed
	}
	var algorithm string
	if err := json.Unmarshal(fields["alg"], &algorithm); err != nil {
		return nil, "", ErrDPoPMalformed
	}
	return segments, algorithm, nil
}

func verifyMLDSA87DPoP(segments []string) (dpopClaims, string, error) {
	var claims dpopClaims
	protected, err := decodeDPoPSegment(segments[0])
	if err != nil {
		return claims, "", ErrDPoPMalformed
	}
	var headerFields, jwkFields machineClaimFields
	if err := json.Unmarshal(protected, &headerFields); err != nil || len(headerFields) != 3 ||
		headerFields["alg"] == nil || headerFields["typ"] == nil ||
		json.Unmarshal(headerFields["jwk"], &jwkFields) != nil || len(jwkFields) != 3 ||
		jwkFields["alg"] == nil || jwkFields["kty"] == nil || jwkFields["pub"] == nil {
		return claims, "", ErrDPoPMalformed
	}
	var header mldsaDPoPHeader
	if err := json.Unmarshal(protected, &header); err != nil || header.Algorithm != mldsajose.Algorithm || header.Type != "dpop+jwt" {
		return claims, "", ErrDPoPMalformed
	}
	key, err := header.JWK.Key()
	if err != nil {
		return claims, "", ErrDPoPMalformed
	}
	signature, err := decodeDPoPSegment(segments[2])
	if err != nil || len(signature) != mldsa.MLDSA87SignatureSize {
		return claims, "", ErrDPoPSignature
	}
	if err := mldsa.Verify(key, []byte(segments[0]+"."+segments[1]), signature, nil); err != nil {
		return claims, "", ErrDPoPSignature
	}
	payload, err := decodeDPoPSegment(segments[1])
	if err != nil {
		return claims, "", ErrDPoPMalformed
	}
	var fields machineClaimFields
	if err := json.Unmarshal(payload, &fields); err != nil {
		return claims, "", ErrDPoPMalformed
	}
	// Unmarshal only exact claim names. The stdlib's case-insensitive struct
	// field matching could otherwise interpret a second, differently cased
	// claim name as a replacement for a required claim.
	for name, value := range map[string]any{
		"jti": &claims.JTI, "htm": &claims.HTM, "htu": &claims.HTU,
		"ath": &claims.ATH, "nonce": &claims.Nonce, "iat": &claims.IAT,
	} {
		if raw := fields[name]; raw != nil && json.Unmarshal(raw, value) != nil {
			return claims, "", ErrDPoPMalformed
		}
	}
	return claims, header.JWK.Thumbprint(), nil
}

// MLDSA87DPoPSigner signs RFC 9449 proofs using a caller-owned ML-DSA-87 key.
type MLDSA87DPoPSigner struct {
	key *mldsa.PrivateKey
	jwk mldsajose.PublicJWK
}

// NewMLDSA87DPoPSigner binds a caller-owned key to the RFC 9964 proof profile.
func NewMLDSA87DPoPSigner(key *mldsa.PrivateKey) (*MLDSA87DPoPSigner, error) {
	if key == nil || key.Equal(&mldsa.PrivateKey{}) {
		return nil, errors.New("DPoP requires an ML-DSA-87 private key")
	}
	public := key.PublicKey()
	if public.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("DPoP requires an ML-DSA-87 private key")
	}
	return &MLDSA87DPoPSigner{key: key, jwk: mldsajose.EncodePublicJWK(public)}, nil
}

// Thumbprint returns the value expected in the bound token's cnf.jkt claim.
func (s *MLDSA87DPoPSigner) Thumbprint() string {
	return s.jwk.Thumbprint()
}

// SignProof signs a DPoP proof. For token endpoint requests pass an empty
// access token, and for resource requests supply the token being presented.
// Pass a server nonce only when the issuer or resource server requests one.
func (s *MLDSA87DPoPSigner) SignProof(method, publicURI, accessToken, nonce string) (string, error) {
	u, err := url.Parse(publicURI)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || method == "" {
		return "", errors.New("invalid DPoP proof endpoint or method")
	}
	claims := dpopClaims{
		JTI: rand.Text(), HTM: strings.ToUpper(method), HTU: normalizeDPoPURI(publicURI),
		IAT: time.Now().Unix(), Nonce: nonce,
	}
	if accessToken != "" {
		claims.ATH = accessTokenHash(accessToken)
	}
	header := mldsaDPoPHeader{Algorithm: mldsajose.Algorithm, Type: "dpop+jwt", JWK: s.jwk}
	protected, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("encode DPoP proof header: %w", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode DPoP proof claims: %w", err)
	}
	input := base64.RawURLEncoding.EncodeToString(protected) + "." + base64.RawURLEncoding.EncodeToString(payload)
	if len(input)+1+base64.RawURLEncoding.EncodedLen(mldsa.MLDSA87SignatureSize) > maxDPoPProofBytes {
		return "", errors.New("DPoP proof exceeds size limit")
	}
	sig, err := s.key.Sign(nil, []byte(input), nil)
	if err != nil {
		return "", fmt.Errorf("sign DPoP proof: %w", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
