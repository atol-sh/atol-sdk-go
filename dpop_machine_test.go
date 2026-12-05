package sdk

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMachineProofReplayKeySHA384(t *testing.T) {
	t.Parallel()
	const want = "machine_dpop:v2:hMP9eWu1n1Cac69n4hRXKTie5jbIlcgj4eTqMmKuJMaDXSdNk3ge6-MzRSNBsKod"
	if got := machineProofReplayKey("https://api.example.com", "thumbprint", "proof-id"); got != want {
		t.Errorf("machine replay key = %q, want %q", got, want)
	}
}

func TestMachineDPoPFreshness(t *testing.T) {
	t.Parallel()
	prover := newTestProofBuilder(t)
	const origin = "https://api.example.com"
	const token = "access-token"
	engine := &Atol{machineOrigin: origin, dpopValidator: NewDPoPValidator(WithRequireATH())}
	for _, tc := range []struct {
		name string
		age  time.Duration
		want error
	}{
		{"current", 0, nil},
		{"within future skew", 15 * time.Second, nil},
		{"too far in future", 35 * time.Second, ErrDPoPStale},
		{"expired", -65 * time.Second, ErrDPoPStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "http://proxy/operate", nil)
			req.Header.Set("DPoP", prover.sign(proofOpts{
				htm: "POST", htu: origin + "/operate", iat: time.Now().Add(tc.age), ath: athFor(token),
			}))
			if err := engine.VerifyMachineProof(req, prover.jkt(t), token); !errors.Is(err, tc.want) {
				t.Errorf("proof error = %v, want %v", err, tc.want)
			}
		})
	}
}
