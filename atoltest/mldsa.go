package atoltest

import (
	"crypto/mldsa"

	"github.com/go-jose/go-jose/v4"

	"atol.sh/sdk-go/internal/mldsajose"
)

type mldsa87FixtureSigner struct {
	key *mldsa.PrivateKey
}

// The fixture supplies the RFC 9964 public JWK explicitly where it belongs.
// Returning nil keeps go-jose's classical JWK encoder out of the signing path.
func (s mldsa87FixtureSigner) Public() *jose.JSONWebKey { return nil }

func (s mldsa87FixtureSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{mldsajose.Algorithm}
}

func (s mldsa87FixtureSigner) SignPayload(payload []byte, algorithm jose.SignatureAlgorithm) ([]byte, error) {
	if algorithm != mldsajose.Algorithm {
		return nil, jose.ErrUnsupportedAlgorithm
	}
	return s.key.Sign(nil, payload, nil)
}
