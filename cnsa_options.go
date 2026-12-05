package sdk

import (
	"bytes"
	"fmt"
	"net/http"

	hmacpkg "atol.sh/sdk-go/hmac"
)

// WithCNSATLS applies the controlled CNSA 2.0 TLS profile to SDK control-plane
// and signing-key connections. Provide complete ML-DSA-87 CA and CRL bundles.
func WithCNSATLS(caPEM, crlsPEM []byte) NewOption {
	caPEM = bytes.Clone(caPEM)
	crlsPEM = bytes.Clone(crlsPEM)
	return func(o *newOptions) {
		o.cnsaTLS = func() (*http.Client, error) {
			return NewCNSAHTTPClient(caPEM, crlsPEM)
		}
	}
}

func sdkHTTPClients(config Config, opts newOptions) (controlPlane, keys *http.Client, err error) {
	controlPlane = http.DefaultClient
	if opts.cnsaTLS != nil {
		keys, err = opts.cnsaTLS()
		if err != nil {
			return nil, nil, fmt.Errorf("configure CNSA TLS: %w", err)
		}
		controlPlane = keys
	}
	if config.KeyID != "" && config.SecretKey != "" {
		signed := http.Client{}
		if keys != nil {
			signed = *keys
		}
		signed.Transport = hmacpkg.NewTransport(config.KeyID, config.SecretKey, signed.Transport)
		controlPlane = &signed
	}
	return controlPlane, keys, nil
}

func newConfiguredTokenValidator(config Config, strictClient *http.Client, machineOrigin string) *TokenValidator {
	if config.JWKSUrl == "" {
		return nil
	}
	var validatorOptions []ValidatorOption
	if strictClient != nil {
		validatorOptions = append(validatorOptions, WithJWKSHTTPClient(strictClient))
	}
	if config.RequireMLDSA87 {
		validatorOptions = append(validatorOptions, WithRequiredMLDSA87())
	}
	if config.AllowTestTokens {
		validatorOptions = append(validatorOptions, WithAllowTestTokens(), WithExpectedOrgID(config.StoreID))
	}
	if machineOrigin != "" {
		validatorOptions = append(validatorOptions, WithMachineTokens(config.MachineJWKSUrl, config.MachineAudience), WithExpectedOrgID(config.StoreID))
	}
	return NewTokenValidator(config.JWKSUrl, config.Issuer, config.Audience, validatorOptions...)
}
