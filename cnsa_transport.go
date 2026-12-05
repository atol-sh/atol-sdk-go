package sdk

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"time"
)

// NewCNSAHTTPClient creates an HTTPS client for a controlled peer with a
// dedicated ML-DSA-87 CA hierarchy and complete, directly signed CRLs. It
// requires TLS 1.3, ML-KEM-1024 and TLS_AES_256_GCM_SHA384 before sending HTTP
// traffic. Go controls the ClientHello cipher suite and signature order, so
// use a peer that selects the required profile. The client follows no redirects
// and uses no proxy or session resumption. Connections stop when their
// certificate or revocation evidence ceases to be current.
func NewCNSAHTTPClient(caPEM, crlsPEM []byte) (*http.Client, error) {
	roots := x509.NewCertPool()
	if err := parseCNSAPEM(caPEM, "CERTIFICATE", func(der []byte) error {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("parse certificate: %w", err)
		}
		if !cert.IsCA || !cnsaCertificate(cert) {
			return errors.New("expected ML-DSA-87 CA certificate")
		}
		roots.AddCert(cert)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("load CNSA TLS trust anchors: %w", err)
	}
	var crls []*x509.RevocationList
	if err := parseCNSAPEM(crlsPEM, "X509 CRL", func(der []byte) error {
		list, err := x509.ParseRevocationList(der)
		if err != nil {
			return fmt.Errorf("parse CRL: %w", err)
		}
		if !cnsaCRL(list) {
			return errors.New("expected complete ML-DSA-87 CRL with authority key ID")
		}
		crls = append(crls, list)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("load CNSA TLS revocation lists: %w", err)
	}

	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &cnsaLifetimeConn{Conn: conn}, nil
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
			RootCAs:                roots,
			SessionTicketsDisabled: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				_, err := cnsaConnectionDeadline(state, crls, time.Now())
				return err
			},
		},
	}
	return &http.Client{
		Transport: cnsaTransport{Transport: transport, crls: crls},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

type cnsaTransport struct {
	*http.Transport
	crls []*x509.RevocationList
}

func (t cnsaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.User != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("CNSA TLS requires an HTTPS URL without user info")
	}
	trace := &httptrace.ClientTrace{GotConn: t.enforcePeerDeadline}
	ctx := httptrace.WithClientTrace(req.Context(), trace)
	return t.Transport.RoundTrip(req.WithContext(ctx))
}

func parseCNSAPEM(data []byte, label string, parse func([]byte) error) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return errors.New("empty PEM bundle")
	}
	begin := []byte("-----BEGIN " + label + "-----")
	end := []byte("-----END " + label + "-----")
	for len(data) > 0 {
		body, rest, found := bytes.Cut(data, end)
		if !found || !bytes.HasPrefix(body, begin) || bytes.Contains(body[len(begin):], begin) {
			return errors.New("unexpected data in PEM bundle")
		}
		block, trailing := pem.Decode(data[:len(body)+len(end)])
		if block == nil || block.Type != label || len(block.Headers) > 0 || len(trailing) > 0 {
			return errors.New("invalid PEM block")
		}
		if err := parse(block.Bytes); err != nil {
			return err
		}
		data = bytes.TrimSpace(rest)
	}
	return nil
}

func cnsaConnectionDeadline(state tls.ConnectionState, crls []*x509.RevocationList, now time.Time) (time.Time, error) {
	if state.Version != tls.VersionTLS13 || state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 ||
		state.CurveID != tls.MLKEM1024 || state.DidResume {
		return time.Time{}, errors.New("negotiated TLS parameters do not meet CNSA policy")
	}
	for _, chain := range state.VerifiedChains {
		if until := cnsaChainDeadline(chain, crls, now); !until.IsZero() {
			return until, nil
		}
	}
	return time.Time{}, errors.New("no ML-DSA-87 certificate chain with current revocation status")
}

func cnsaChainDeadline(chain []*x509.Certificate, crls []*x509.RevocationList, now time.Time) time.Time {
	if len(chain) < 2 {
		return time.Time{}
	}
	until := chain[0].NotAfter
	for i, cert := range chain {
		if !cnsaCertificate(cert) || !now.Before(cert.NotAfter) {
			return time.Time{}
		}
		if cert.NotAfter.Before(until) {
			until = cert.NotAfter
		}
		if i+1 == len(chain) {
			continue
		}
		revocationExpiry := cnsaRevocationDeadline(cert, chain[i+1], crls, now)
		if revocationExpiry.IsZero() {
			return time.Time{}
		}
		if revocationExpiry.Before(until) {
			until = revocationExpiry
		}
	}
	return until
}

func cnsaCertificate(cert *x509.Certificate) bool {
	key, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && key.Parameters() == mldsa.MLDSA87() && cert.SignatureAlgorithm == x509.MLDSA87
}

func cnsaCRL(list *x509.RevocationList) bool {
	if list.SignatureAlgorithm != x509.MLDSA87 || len(list.AuthorityKeyId) == 0 ||
		list.Number == nil || !list.NextUpdate.After(list.ThisUpdate) {
		return false
	}
	for _, extension := range list.Extensions {
		switch extension.Id.String() {
		case "2.5.29.35", "2.5.29.20": // Authority key identifier, CRL number.
		default:
			// Scoped, delta and indirect CRLs need additional processing.
			return false
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, extension := range entry.Extensions {
			if extension.Critical || extension.Id.String() == "2.5.29.29" {
				return false
			}
		}
	}
	return true
}

func cnsaRevocationDeadline(cert, issuer *x509.Certificate, crls []*x509.RevocationList, now time.Time) time.Time {
	if len(cert.CRLDistributionPoints) == 0 {
		return time.Time{}
	}
	var current *x509.RevocationList
	var scheduled time.Time
	for _, list := range crls {
		if !bytes.Equal(list.RawIssuer, issuer.RawSubject) || !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) ||
			list.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if now.Before(list.ThisUpdate) {
			if scheduled.IsZero() || list.ThisUpdate.Before(scheduled) {
				scheduled = list.ThisUpdate
			}
			continue
		}
		if current == nil || list.Number.Cmp(current.Number) > 0 {
			current = list
		} else if list.Number.Cmp(current.Number) == 0 && !bytes.Equal(list.Raw, current.Raw) {
			return time.Time{}
		}
	}
	if current == nil || !now.Before(current.NextUpdate) {
		return time.Time{}
	}
	for _, entry := range current.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return time.Time{}
		}
	}
	if !scheduled.IsZero() && scheduled.Before(current.NextUpdate) {
		return scheduled
	}
	return current.NextUpdate
}
