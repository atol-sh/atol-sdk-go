package middleware

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	sdk "atol.sh/sdk-go"
	"atol.sh/sdk-go/atoltest"
	"atol.sh/sdk-go/device"
	apiv1 "atol.sh/sdk-go/gen/go/atol/api/v1"
	"atol.sh/sdk-go/gen/go/atol/api/v1/apiv1connect"
	"atol.sh/sdk-go/identity"
)

const (
	machineClientID = "atol_mkid_AAAAAAAAAAAAAAAAAAAAAA"
	machineOrgID    = "01KBJX5N9P3M51DG67T31FNKDC"
	machineAudience = "game"
	machineOrigin   = "https://api.example.com"
)

type machineFixture struct {
	prover *atoltest.DPoPProver
	tokens *atoltest.TokenFactory
	token  string
}

func newMachineFixture(t *testing.T) machineFixture {
	t.Helper()
	f := atoltest.NewMachineTokenFactory(t)
	prover, err := atoltest.NewDPoPProver()
	if err != nil {
		t.Fatal(err)
	}
	return machineFixture{prover, f, f.MintMachineToken(machineClientID, machineOrgID, machineAudience, prover.JKT(), atoltest.WithJTI("token-a"))}
}

func (f machineFixture) config() sdk.Config {
	return sdk.Config{
		StoreID: machineOrgID, Issuer: f.tokens.Issuer(), JWKSUrl: f.tokens.JWKSUrl(), Audience: machineAudience,
		MachineJWKSUrl: f.tokens.MachineJWKSUrl(), MachineAudience: machineAudience, MachineResourceOrigin: machineOrigin,
	}
}

func (f machineFixture) engine(t *testing.T, guard sdk.ReplayGuard) *sdk.Atol {
	t.Helper()
	engine, err := sdk.New(f.config(), sdk.WithDPoPReplayGuard(guard))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	return engine
}

func (f machineFixture) request(t *testing.T, method, path, scheme, proof string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, "http://internal-proxy"+path, nil)
	r.Header.Set("Authorization", scheme+" "+f.token)
	r.Header.Set("DPoP", proof)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "attacker.example.com")
	return r
}

func machineProof(t *testing.T, prover *atoltest.DPoPProver, method, uri, token string) string {
	t.Helper()
	proof, err := prover.Proof(method, uri, token)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func assertMachineContext(t *testing.T, ctx context.Context) {
	t.Helper()
	if !sdk.IsDPoPVerified(ctx) {
		t.Error("machine request lacks verified DPoP context")
	}
	want := sdk.MachinePrincipal{ClientID: machineClientID, OrgID: machineOrgID, TokenID: "token-a"}
	if got, ok := sdk.MachinePrincipalFromContext(ctx); !ok || got != want {
		t.Errorf("machine principal = %+v, %v, want %+v, true", got, ok, want)
	}
	if _, ok := sdk.UserFromContext(ctx); ok {
		t.Error("machine request has a human user")
	}
	if _, ok := sdk.IdentityFromContext(ctx); ok {
		t.Error("machine request has a human identity")
	}
	if _, ok := sdk.ClaimsFromContext(ctx); ok {
		t.Error("machine request has user claims")
	}
	if sdk.DeviceFromContext(ctx) != nil {
		t.Error("machine request has device context")
	}
	if device.DeviceFromContext(ctx) != nil {
		t.Error("machine request has device context through the device package")
	}
}

func TestMachineHTTPAdmission(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	a := f.engine(t, sdk.NewSingleVerifierReplayGuard())
	otherProver, err := atoltest.NewDPoPProver()
	if err != nil {
		t.Fatal(err)
	}

	const path = "/operate"
	policy := func(ctx context.Context, principal sdk.MachinePrincipal) bool {
		assertMachineContext(t, ctx)
		return principal.Subject() == "machine:"+machineClientID
	}
	authorized := MachineHTTPMiddleware(a, map[MachineRoute]MachinePolicy{{Method: "POST", Path: path}: policy})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertMachineContext(t, r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	for _, tc := range []struct {
		name        string
		path        string
		scheme      string
		proofURI    string
		proofMethod string
		proofToken  string
		prover      *atoltest.DPoPProver
		contentType string
		middleware  func(http.Handler) http.Handler
		want        int
	}{
		{"admitted", path + "?q=x", "DPoP", machineOrigin + path, "POST", f.token, f.prover, "", authorized, 204},
		{"ordinary middleware", path, "DPoP", machineOrigin + path, "POST", f.token, f.prover, "", HTTPMiddleware(a), 401},
		{"undeclared route", "/other", "DPoP", machineOrigin + "/other", "POST", f.token, f.prover, "", authorized, 403},
		{"bearer with proof", path, "Bearer", machineOrigin + path, "POST", f.token, f.prover, "", authorized, 401},
		{"untrusted external host", path, "DPoP", "https://attacker.example.com" + path, "POST", f.token, f.prover, "", authorized, 401},
		{"wrong proof method", path, "DPoP", machineOrigin + path, "GET", f.token, f.prover, "", authorized, 401},
		{"wrong proof key", path, "DPoP", machineOrigin + path, "POST", f.token, otherProver, "", authorized, 401},
		{"missing ath", path, "DPoP", machineOrigin + path, "POST", "", f.prover, "", authorized, 401},
		{"incorrect ath", path, "DPoP", machineOrigin + path, "POST", "another-token", f.prover, "", authorized, 401},
		{"framed rpc on direct HTTP wrapper", path, "DPoP", machineOrigin + path, "POST", f.token, f.prover, "application/grpc", authorized, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := machineProof(t, tc.prover, tc.proofMethod, tc.proofURI, tc.proofToken)
			req := f.request(t, "POST", tc.path, tc.scheme, proof)
			req.Header.Set("Content-Type", tc.contentType)
			ctx := sdk.ContextWithUser(req.Context(), &sdk.Principal{UserID: "existing-user", Roles: []string{"admin"}})
			ctx = sdk.ContextWithIdentity(ctx, sdk.Identity{ID: "user-id"})
			ctx = sdk.ContextWithClaims(ctx, &identity.AtolClaims{MFAVerified: true})
			ctx = device.ContextWithDevice(ctx, &device.DeviceContext{DeviceID: "upstream-device"})
			w := httptest.NewRecorder()
			tc.middleware(handler).ServeHTTP(w, req.WithContext(ctx))
			if w.Code != tc.want {
				t.Errorf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}

type failingReplayGuard struct{}

func (failingReplayGuard) CheckAndRecord(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("replay backend down")
}

func TestMachineResourceReplayAcrossVerifiers(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	if a, err := sdk.New(f.config()); err == nil {
		a.Close()
		t.Fatal("machine trust configured without an explicit replay guard")
	}
	guard := sdk.NewSingleVerifierReplayGuard()
	nodes := []*sdk.Atol{f.engine(t, guard), f.engine(t, guard)}
	routes := map[MachineRoute]MachinePolicy{
		{Method: "POST", Path: "/operate"}: func(context.Context, sdk.MachinePrincipal) bool { return true },
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	proof := machineProof(t, f.prover, "POST", machineOrigin+"/operate", f.token)

	var wg sync.WaitGroup
	responses := make(chan int, len(nodes))
	for _, a := range nodes {
		wg.Go(func() {
			w := httptest.NewRecorder()
			MachineHTTPMiddleware(a, routes)(handler).ServeHTTP(w, f.request(t, "POST", "/operate", "DPoP", proof))
			responses <- w.Code
		})
	}
	wg.Wait()
	close(responses)
	got := make(map[int]int)
	for code := range responses {
		got[code]++
	}
	if got[http.StatusNoContent] != 1 || got[http.StatusUnauthorized] != 1 {
		t.Errorf("concurrent response counts = %v, want one admitted and one denied", got)
	}

	broken := f.engine(t, failingReplayGuard{})
	w := httptest.NewRecorder()
	MachineHTTPMiddleware(broken, routes)(handler).ServeHTTP(w, f.request(t, "POST", "/operate", "DPoP", proof))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("backend failure status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func TestMachineConnectBridge(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	a := f.engine(t, sdk.NewSingleVerifierReplayGuard())
	const unary = apiv1connect.DPAgentServiceGetBootstrapSnapshotProcedure
	const stream = apiv1connect.DPAgentServiceStreamMutationsProcedure
	routes := allowedMachineRoutes(unary, stream)
	path, h := apiv1connect.NewDPAgentServiceHandler(&streamDPAgentHandler{
		onUnary:  func(ctx context.Context) { assertMachineContext(t, ctx) },
		onStream: func(context.Context) { t.Error("machine request opened a Connect stream") },
	}, connect.WithInterceptors(ConnectInterceptor(a)))

	for _, tc := range []struct {
		name       string
		wrap       func(http.Handler) http.Handler
		wantAccept bool
	}{
		{"bridged and declared", MachineRPCBridge(a, routes), true},
		{"unbridged", func(h http.Handler) http.Handler { return h }, false},
		{"public proof flag without bridge", func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r.WithContext(sdk.ContextMarkDPoPVerified(r.Context())))
			})
		}, false},
		{"bridged and undeclared", MachineRPCBridge(a, nil), false},
		{"direct HTTP cannot authorize RPC", MachineHTTPMiddleware(a, routes), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.Handle(path, tc.wrap(h))
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			client := apiv1connect.NewDPAgentServiceClient(server.Client(), server.URL)
			req := connect.NewRequest(&apiv1.GetBootstrapSnapshotRequest{})
			req.Header().Set("Authorization", "DPoP "+f.token)
			req.Header().Set("DPoP", machineProof(t, f.prover, "POST", machineOrigin+unary, f.token))
			_, err := client.GetBootstrapSnapshot(context.Background(), req)
			if (err == nil) != tc.wantAccept {
				t.Errorf("unary error = %v, want accepted = %v", err, tc.wantAccept)
			}
		})
	}

	mux := http.NewServeMux()
	mux.Handle(path, MachineRPCBridge(a, routes)(h))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := apiv1connect.NewDPAgentServiceClient(server.Client(), server.URL)
	req := connect.NewRequest(&apiv1.StreamMutationsRequest{})
	req.Header().Set("Authorization", "DPoP "+f.token)
	req.Header().Set("DPoP", machineProof(t, f.prover, "POST", machineOrigin+stream, f.token))
	response, err := client.StreamMutations(context.Background(), req)
	if err == nil {
		response.Receive()
		err = response.Err()
	}
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("stream error = %v, want unauthenticated", err)
	}
}

func TestMachineGRPCBridge(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	a := f.engine(t, sdk.NewSingleVerifierReplayGuard())
	const procedure = "/game.Play/Operate"
	routes := allowedMachineRoutes(procedure)
	unary := GRPCUnaryInterceptor(a)
	stream := GRPCStreamInterceptor(a)
	for _, tc := range []struct {
		name        string
		procedure   string
		streaming   bool
		changeToken bool
		bridged     bool
		want        codes.Code
	}{
		{"unary", procedure, false, false, true, codes.OK},
		{"without bridge", procedure, false, false, false, codes.Unauthenticated},
		{"different procedure", "/game.Play/Other", false, false, true, codes.Unauthenticated},
		{"different token", procedure, false, true, true, codes.Unauthenticated},
		{"stream", procedure, true, false, true, codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := machineProof(t, f.prover, "POST", machineOrigin+procedure, f.token)
			req := f.request(t, "POST", procedure, "DPoP", proof)
			var callErr error
			h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				raw := f.token
				if tc.changeToken {
					raw = f.tokens.MintMachineToken(machineClientID, machineOrgID, machineAudience, f.prover.JKT())
				}
				ctx := metadata.NewIncomingContext(r.Context(), metadata.Pairs("authorization", "DPoP "+raw))
				if tc.streaming {
					callErr = stream(nil, &testGRPCServerStream{ctx: ctx}, &grpc.StreamServerInfo{}, func(any, grpc.ServerStream) error {
						t.Error("stream handler was called")
						return nil
					})
					return
				}
				_, callErr = unary(ctx, nil, &grpc.UnaryServerInfo{FullMethod: tc.procedure}, func(ctx context.Context, _ any) (any, error) {
					assertMachineContext(t, ctx)
					return nil, nil
				})
			})
			var entry http.Handler = h
			if tc.bridged {
				entry = MachineRPCBridge(a, routes)(h)
			}
			entry.ServeHTTP(httptest.NewRecorder(), req)
			if got := status.Code(callErr); got != tc.want {
				t.Errorf("gRPC code = %v, want %v", got, tc.want)
			}
		})
	}
}

type machineHealthServer struct {
	healthpb.UnimplementedHealthServer
	t *testing.T
}

func (s machineHealthServer) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	assertMachineContext(s.t, ctx)
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

func (s machineHealthServer) Watch(*healthpb.HealthCheckRequest, healthpb.Health_WatchServer) error {
	s.t.Error("machine request opened a gRPC stream")
	return nil
}

func TestMachineGRPCServeHTTP(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	a := f.engine(t, sdk.NewSingleVerifierReplayGuard())
	const unary = healthpb.Health_Check_FullMethodName
	const stream = healthpb.Health_Watch_FullMethodName
	g := grpc.NewServer(grpc.UnaryInterceptor(GRPCUnaryInterceptor(a)), grpc.StreamInterceptor(GRPCStreamInterceptor(a)))
	t.Cleanup(g.Stop)
	healthpb.RegisterHealthServer(g, machineHealthServer{t: t})
	h := MachineRPCBridge(a, allowedMachineRoutes(unary, stream))(g)
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)

	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	client, err := grpc.NewClient(strings.TrimPrefix(s.URL, "https://"), grpc.WithTransportCredentials(
		credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	c := healthpb.NewHealthClient(client)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	withProof := func(procedure string) context.Context {
		proof := machineProof(t, f.prover, "POST", machineOrigin+procedure, f.token)
		return metadata.AppendToOutgoingContext(ctx, "authorization", "DPoP "+f.token, "dpop", proof)
	}
	res, err := c.Check(withProof(unary), &healthpb.HealthCheckRequest{})
	if err != nil || res.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("unary response = %v, error = %v, want SERVING", res, err)
	}
	watch, err := c.Watch(withProof(stream), &healthpb.HealthCheckRequest{})
	if err == nil {
		_, err = watch.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("stream error = %v, want unauthenticated", err)
	}
}

func allowedMachineRoutes(paths ...string) map[MachineRoute]MachinePolicy {
	routes := make(map[MachineRoute]MachinePolicy, len(paths))
	for _, path := range paths {
		routes[MachineRoute{Method: "POST", Path: path}] = func(_ context.Context, p sdk.MachinePrincipal) bool {
			return p.ClientID == machineClientID
		}
	}
	return routes
}
