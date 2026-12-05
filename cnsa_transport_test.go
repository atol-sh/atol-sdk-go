package sdk

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCNSAHTTPClientValidatesNegotiatedParametersAndRevocation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, leaf, _, caKey := cnsaTestCertificates(t, now)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	crlPEM := cnsaTestCRL(t, now, ca, caKey, nil)
	client, err := NewCNSAHTTPClient(caPEM, crlPEM)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(cnsaTransport)
	state := tls.ConnectionState{
		Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.MLKEM1024,
		VerifiedChains: [][]*x509.Certificate{{leaf, ca}},
	}
	if err := transport.TLSClientConfig.VerifyConnection(state); err != nil {
		t.Errorf("conforming authenticated session rejected: %v", err)
	}
	for name, mutate := range map[string]func(*tls.ConnectionState){
		"aes128":      func(s *tls.ConnectionState) { s.CipherSuite = tls.TLS_AES_128_GCM_SHA256 },
		"hybrid":      func(s *tls.ConnectionState) { s.CurveID = tls.SecP384r1MLKEM1024 },
		"tls12":       func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"resumed":     func(s *tls.ConnectionState) { s.DidResume = true },
		"unverified":  func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"pinned-leaf": func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{leaf}} },
	} {
		t.Run(name, func(t *testing.T) {
			modified := state
			mutate(&modified)
			if err := transport.TLSClientConfig.VerifyConnection(modified); err == nil {
				t.Error("invalid session was accepted")
			}
		})
	}
	for name, list := range map[string][]byte{
		"revoked": cnsaTestCRL(t, now, ca, caKey, leaf.SerialNumber),
		"expired": cnsaTestCRL(t, now.Add(-24*time.Hour), ca, caKey, nil),
	} {
		t.Run(name, func(t *testing.T) {
			rejectingClient, err := NewCNSAHTTPClient(caPEM, list)
			if err != nil {
				t.Fatal(err)
			}
			if err := rejectingClient.Transport.(cnsaTransport).TLSClientConfig.VerifyConnection(state); err == nil {
				t.Error("noncurrent positive certificate status was accepted")
			}
		})
	}
}

func TestCNSAConnectionDeadlineUsesCertificateAndRevocationLifetime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, leaf, _, key := cnsaTestCertificates(t, now)
	state := tls.ConnectionState{
		Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.MLKEM1024,
		VerifiedChains: [][]*x509.Certificate{{leaf, ca}},
	}
	makeCRL := func(number int64, update, expiry time.Time) *x509.RevocationList {
		t.Helper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(number), ThisUpdate: update, NextUpdate: expiry,
		}, ca, key)
		if err != nil {
			t.Fatal(err)
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		return crl
	}
	short := now.Add(20 * time.Minute)
	scheduled := now.Add(10 * time.Minute)
	for _, tc := range []struct {
		name string
		crls []*x509.RevocationList
		want time.Time
	}{
		{"certificate", []*x509.RevocationList{makeCRL(1, now, now.Add(2*time.Hour))}, leaf.NotAfter},
		{"current CRL", []*x509.RevocationList{makeCRL(1, now, short)}, short},
		{"scheduled CRL", []*x509.RevocationList{makeCRL(1, now, short), makeCRL(2, scheduled, short)}, scheduled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline, err := cnsaConnectionDeadline(state, tc.crls, now)
			if err != nil || !deadline.Equal(tc.want) {
				t.Fatalf("deadline = %v, error %v, want %v", deadline, err, tc.want)
			}
		})
	}
}

func TestCNSAHTTPClientRejectsNonCNSAEndpointsBeforeHTTP(t *testing.T) {
	now := time.Now()
	ca, leaf, leafKey, caKey := cnsaTestCertificates(t, now)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	client, err := NewCNSAHTTPClient(caPEM, cnsaTestCRL(t, now, ca, caKey, nil))
	if err != nil {
		t.Fatal(err)
	}
	var delivered atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey}},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)
	for _, endpoint := range []string{server.URL, plain.URL} {
		response, err := client.Get(endpoint)
		if response != nil {
			_ = response.Body.Close()
		}
		if err == nil {
			t.Errorf("endpoint %s was unexpectedly reachable", endpoint)
		}
	}
	if got := delivered.Load(); got != 0 {
		t.Errorf("delivered %d requests, want 0", got)
	}
}

func cnsaTestCertificates(t *testing.T, now time.Time) (*x509.Certificate, *x509.Certificate, *mldsa.PrivateKey, *mldsa.PrivateKey) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		Subject: pkix.Name{CommonName: "CNSA test root"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		Subject: pkix.Name{CommonName: "api.test"}, SerialNumber: big.NewInt(2),
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{"api.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: []string{"https://pki.test/ca.crl"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return ca, leaf, leafKey, caKey
}

func cnsaTestCRL(t *testing.T, now time.Time, ca *x509.Certificate, key *mldsa.PrivateKey, revoked *big.Int) []byte {
	t.Helper()
	template := &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
	}
	if revoked != nil {
		template.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber: revoked, RevocationTime: template.ThisUpdate,
		}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}
