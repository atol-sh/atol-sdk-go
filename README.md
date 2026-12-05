# Atol SDK for Go

Go SDK for [Atol](https://atol.sh) — authentication and authorization for developers who ship. One SDK, one dashboard. Embeds JWT validation, OPA policy evaluation, and Zanzibar relationship checks in-process for <250us authorization decisions with no network I/O on the hot path.

The SDK runs inside your service and handles authentication and authorization locally. It connects to [atol.sh](https://atol.sh) at startup to pull your configuration, then makes all decisions in-memory. The source is open so you can see exactly what runs in your infrastructure.

```go
import sdk "atol.sh/sdk-go"
```

## Getting Started

### 1. Create an Atol account

Sign up at [atol.sh](https://atol.sh). Create an organization — this is your tenant in Atol and the scope for all users, roles, and policies.

### 2. Get your credentials

In the dashboard sidebar, open **APIs** and click **New API Key** to create a
server-to-server key (HMAC-signed). You'll need:

| Credential | Where to find it | What it's for |
|------------|-----------------|---------------|
| **Control plane URL** | Settings > General (your org's subdomain) | `https://<org-slug>.atol.sh` (`ControlPlaneURL` in the SDK config); also your OIDC issuer |
| **Org ID** | Settings > General (ORG ID) | Identifies your organization (`StoreID` in the SDK config) |
| **Key ID** | APIs > New API Key | Publishable credential (`KeyID` in the SDK config) |
| **Secret Key** | APIs > New API Key | Private credential, shown once (`SecretKey` in the SDK config) |
| **JWKS URL** | Auto-derived from `ControlPlaneURL` | Validates user JWTs; override via `JWKSUrl` only if your issuer differs |

### 3. Define your authorization model

In the dashboard, go to **Authorization > Model** and define your resource types and relationships:

```yaml
types:
  user: {}

  organization:
    relations:
      owner:
        types: [user]
      member:
        types: [user]

  document:
    relations:
      org:
        types: [organization]
      editor:
        union:
          - from: org
            lookup: owner
          - from: org
            lookup: member
      viewer:
        union:
          - editor
```

Each relation either lists the subject types that can be assigned directly
(`types: [user]`) or derives from other relations (`union:`). A union entry
that is a plain string references another relation on the same type; a
`{from, lookup}` entry walks a linked object (here: a document's `org`) and
checks a relation there.

### 4. Write your policy

In **Authorization > Rules**, write Rego rules that use `zanzibar.check()` as a built-in.
The engine evaluates these query paths, in order, and uses the first one that
is defined:

1. `data.atol.access.<resource_type>.allow`
2. `data.atol.allow`
3. `data.atol.access.<resource_type>.decision`
4. `data.atol.decision`

So your policy must live under `package atol` (or `package atol.access.<type>`),
and the input carries `input.user`, `input.relation`, and `input.object`
(plus `input.resource_type`, `input.resource_id`, and the enriched fields
from `Authorize()` such as `input.plan` and `input.mfa_verified`):

```rego
package atol

import rego.v1

default allow := false

allow if {
  input.relation == "editor"
  zanzibar.check(input.user, "editor", input.object)
}

allow if {
  input.relation == "viewer"
  zanzibar.check(input.user, "viewer", input.object)
}
```

If no query path is defined for an input, the SDK falls back to a bare
Zanzibar relationship check. An evaluation error never falls back — it is
surfaced to the caller and the request is denied.

### 5. Install the SDK

```bash
go get atol.sh/sdk-go
```

### 6. Initialize and bootstrap

```go
package main

import (
    "context"
    "log"
    "net/http"
    "os"

    sdk "atol.sh/sdk-go"
    atolmw "atol.sh/sdk-go/middleware"
)

func main() {
    atol, err := sdk.New(sdk.Config{
        ControlPlaneURL: "https://acme.atol.sh", // your per-tenant subdomain (org slug)
        KeyID:     os.Getenv("ATOL_KEY_ID"),
        SecretKey: os.Getenv("ATOL_SECRET_KEY"),
        StoreID:         os.Getenv("ATOL_ORG_ID"),
    })
    if err != nil {
        log.Fatal(err)
    }
    defer atol.Close()

    // Bootstrap: pulls your model, tuples, and policy bundle from atol.sh.
    if err := atol.Bootstrap(context.Background()); err != nil {
        log.Fatal(err)
    }

    // Middleware validates JWTs (issued by atol.sh) and sets the principal in context.
    mux := http.NewServeMux()
    mux.Handle("/api/", atolmw.HTTPMiddleware(atol)(apiHandler))

    log.Fatal(http.ListenAndServe(":8080", mux))
}
```

Set your credentials as environment variables — never hardcode them:

```bash
export ATOL_KEY_ID=atol_kid_...        # from dashboard APIs > New API Key
export ATOL_SECRET_KEY=atol_sk_...     # shown once on creation, never again
export ATOL_ORG_ID=org_01JQXYZ      # from dashboard Settings > General
```

## How It Works

```
┌─────────────────────────────────────────────────────┐
│  Atol (managed control plane)                       │
│  Dashboard:     app.atol.sh                         │
│  SDK endpoint:  <org>.atol.sh                       │
│                                                     │
│  You configure:                                     │
│    Users, orgs, roles → managed via dashboard/API   │
│    Authorization model → YAML in dashboard          │
│    Policies → Rego in dashboard                     │
│    Audit logs → viewable in dashboard               │
└──────────────┬──────────────────────┬───────────────┘
               │ bootstrap            │ sync (streaming)
               │ (model + tuples +    │ (live mutations)
               │  policy bundle)      │
               ▼                      ▼
┌─────────────────────────────────────────────────────┐
│  Your Service (with atol-sdk-go embedded)           │
│                                                     │
│  ├─ Token Validator  (JWKS from atol.sh)            │
│  ├─ OPA Engine       (policy bundle from bootstrap) │
│  ├─ Zanzibar Engine  (tuples from bootstrap + sync) │
│  ├─ Decision Logger  (async → atol.sh)              │
│  └─ State Sync       (streams mutations)            │
│                                                     │
│  sdk.Check(ctx, "editor", "doc:readme")  →  <250us  │
└─────────────────────────────────────────────────────┘
```

**Startup:** `Bootstrap()` pulls the authorization model, relationship tuples, and compiled OPA policy bundle from atol.sh via gRPC.

**Runtime:** `Check()` / `Can()` / `Authorize()` evaluate locally in memory. No network calls on the hot path.

**Live sync:** After bootstrap, the SDK streams mutations (tuple writes/deletes, model updates, policy updates) in real-time. When you grant a role in the dashboard, connected SDKs see it within milliseconds.

**Decision logs:** Authorization decisions are buffered locally and flushed asynchronously to atol.sh for the audit timeline.

**JWT validation:** User tokens issued by atol.sh are validated locally via JWKS. The SDK caches the signing keys and refreshes them automatically.

### What the SDK stores (and what it doesn't)

Everything the SDK holds is an **in-memory replica** of control-plane state. There is no SDK-side
database, nothing is written to disk, and there is no store to configure. If the process restarts,
it rebuilds on the next `Bootstrap()` and replays anything it missed — so there is nothing local to
back up.

| Held in the SDK | Source of truth | Kept fresh by |
|-----------------|-----------------|---------------|
| Relationship tuples + authorization model | atol.sh control plane | bootstrap snapshot, then live mutation stream |
| OPA policy bundle + policy data | atol.sh control plane | bootstrap, then live mutation stream |
| Revoked-session list (CRL) | atol.sh control plane | polled every 30s |
| JWKS signing keys | atol.sh control plane | fetched on demand, auto-refreshed |
| Decision logs | not stored — shipped out | async flush to atol.sh; dropped if the buffer is full |
| Materialized tuples | **your** application's database | your `RegisterMaterializer` callbacks; **never sent to atol.sh** |

Two consequences worth knowing:

- **The store is deliberately not pluggable** (there is no `WithStore` option). The in-memory store
  is a throwaway replica of control-plane state; injecting your own backend would mean
  reimplementing the bootstrap and sync contract. App-specific relationships have their own path in —
  `RegisterMaterializer` and [context tuples](#context-tuples) — and that data stays in your process.
- **Your data stays yours.** A decision is computed locally and never round-trips. Only writes
  (grant/revoke) and audit events go to the control plane; materialized tuples derived from your own
  data never leave the process.

## Authentication

Atol is also your identity provider. Your frontend redirects users to atol.sh for login (OIDC Authorization Code flow), and your backend validates the resulting JWT with the SDK middleware.

**Frontend** — redirect to Atol login:
```
https://acme.atol.sh/authorize?
  client_id=YOUR_CLIENT_ID&
  redirect_uri=https://yourapp.com/callback&
  response_type=code&
  scope=openid profile email
```

Configure your OIDC client in the dashboard under **Settings > Authentication**. You'll get a `client_id` and can set allowed redirect URIs.

**Backend** — the SDK middleware handles the rest:
```go
// Middleware extracts the Bearer token, validates it against atol.sh JWKS,
// and sets the authenticated principal in the request context.
handler = atolmw.HTTPMiddleware(atol)(handler)

// In your handler, the principal is available:
p, _ := sdk.UserFromContext(ctx)
fmt.Println(p.UserID)     // "usr_01JQXYZ"
fmt.Println(p.Email)      // "user@example.com"
fmt.Println(p.OrgID)      // "org_01JQXYZ"
fmt.Println(p.Roles)      // ["admin"]
fmt.Println(p.Plan)       // "pro"
fmt.Println(p.AuthMethod) // "oidc"
```

### Service user management and test-user tokens

A backend with a tenant-scoped API key can call `MachineUserService`. Give the
key only the user scopes it needs. Keep the same issuing API key, idempotency
key, and input when retrying creation after an uncertain response. Use the
tenant's assigned regional API host. This example needs `users:create`,
`users:read`, and `users:invite`:

```go
users, err := sdk.NewMachineUserClient(sdk.Config{
    ControlPlaneURL: "https://api.us-1.atol.sh",
    StoreID: "tenant-id", // Canonical tenant ID from Settings > General, not its slug.
    KeyID: keyID,
    SecretKey: secretKey,
}, nil)
if err != nil { return err }
user, err := users.CreateUser(ctx, sdk.CreateMachineUserInput{
    Email: "player@example.com", DisplayName: "Player",
    IdempotencyKey: stableOperationID,
})
if err != nil { return err }
_, err = users.StartInvitation(ctx, user.ID, oidcClientID, stableInvitationID)
```

For an active, email-verified user with a password,
`StartPasswordReset(ctx, userID, stableResetID)` queues a one-use email and
returns delivery status without a link token. It requires the separate
`users:reset-initiate` and `users:read` key scopes. Completion revokes
sessions and deletes wrapped application data encryption keys. Retry an
uncertain response with the same issuing API key and idempotency key.

`ListUsersSince(ctx, updatedSince, pageSize, pageToken)` returns current users
including `EmailVerified`; use an overlapping time window and periodic full
walk because this is not a commit-ordered change feed. A key with
`sessions:revocations:read` can call `ListRevokedSessions(ctx)` and must refuse
tokens when a refresh fails or `snapshot.FreshAt(time.Now(), maxAge)` is false.
`FreshAt` rejects both stale and future timestamps; select `maxAge` to match
the resource server's maximum tolerated authorization-state age.

To check tenant serving state alongside session revocations, add the
`tenant:serving-lease:read` scope. Pass a fresh challenge to
`GetTenantServingLease(ctx, challenge)` on each call. Generate 32 bytes with
`crypto/rand` and encode them with `base64.RawURLEncoding`. An active reply's
`Deadline` is local and monotonic. Enforce it at each protected decision and
check the independent revocation snapshot. A restricted reply clears the lease
and wins at an equal epoch. Only a strictly newer active epoch clears a known
restriction. Clear immediately on `unauthenticated`, `permission_denied` or
`invalid_argument`. A timeout or `unavailable` leaves the original deadline in
force. The SDK validates each reply and the caller tracks these transitions.

An isolated test tenant can use a separate confidential OIDC client to mint an
access-only token for an existing test-marked user. Atol staff create the
immutable test tenant, and a platform administrator designates the test user;
a customer administrator cannot mark a user as test. The test client needs
the exact test-user grant, explicit audience, and allowed scopes:

```go
minter, err := sdk.NewTestUserTokenClient(
    "https://test-tenant.atol.sh", clientID, clientSecret, nil,
)
if err != nil { return err }
token, err := minter.Token(ctx, testUserID, "https://test-api.example.com", []string{"profile"})
```

Token validation rejects test-user tokens by default. A test-only resource
server with private SDK-plane access can use `sdk.New` with its exact canonical
`StoreID`, test issuer and audience, and `Config.AllowTestTokens`. Its HTTP,
Connect, and gRPC middleware requires a recent complete revocation snapshot,
checks the session ID, and rejects test tokens at their exact expiry. This
built-in snapshot path uses the private `DPAgentService`; a public regional API
URL and scoped machine key alone cannot reach it. Public customer services
should use direct `NewTokenValidator` with `WithAllowTestTokens()` and
`WithExpectedOrgID(canonicalTenantID)`, then enforce a fresh, complete
`MachineUserClient.ListRevokedSessions` snapshot and session-ID rejection at
each request boundary. Production resource servers should leave test-token
acceptance disabled. Built-in Connect and gRPC streaming handlers reject
test-user tokens because a stream could outlive the token or revocation
snapshot. HTTPMiddleware also denies test tokens on framed Connect streaming,
gRPC and gRPC-web transports when used without an RPC interceptor. Because
gRPC framing does not identify unary calls, this also denies test-token gRPC
unary calls under HTTPMiddleware. Plain HTTP handlers that upgrade or keep
connections open must enforce token renewal or close those connections
themselves. These client APIs require the corresponding control-plane service
release.

## Authorization

### Check permissions

```go
// From request context (uses the principal set by middleware):
allowed, err := atol.Check(ctx, "editor", "document:doc-123")

// Explicit user + relation + object:
allowed, err := atol.Can(ctx, "user:usr_01JQXYZ", "owner", "organization:org-456")

// Full OPA evaluation with enriched context (roles, plan, auth method, MFA):
decision, err := atol.Authorize(ctx, "publish", "post:post-789")
if decision.Allow {
    // proceed
}
```

### Grant and revoke access

Manage relationships through the [Atol dashboard](https://app.atol.sh) or API:

```bash
# Grant editor access via API
curl -X POST https://acme.atol.sh/api/v1/access/grant \
  -H "X-Atol-Key: $ATOL_KEY_ID" \
  -d '{"org_id": "org_01JQXYZ", "user": "user:usr_abc", "relation": "editor", "object": "document:doc-123"}'
```

Changes sync to connected SDKs in real-time — no restart needed.

### Context tuples

Overlay ephemeral relationships for a single check without persisting them:

```go
allowed, err := atol.Can(ctx, "user:alice", "viewer", "patient:p-123",
    sdk.WithContextTuples(
        model.Tuple{User: "patient:p-123", Relation: "provider", Object: "user:alice"},
    ),
)
```

### Materializers

Register callbacks that produce tuples from your app's own data at bootstrap time. Useful for relationships you already track in your database:

```go
atol.RegisterMaterializer("org-hierarchy", func(ctx context.Context) ([]model.Tuple, error) {
    // Query your database for org membership and return as tuples.
    // These tuples live in SDK memory only — never sent to atol.sh.
    return tuples, nil
})
```

## Middleware

Built-in middleware for HTTP, gRPC, and Connect-go:

```go
import atolmw "atol.sh/sdk-go/middleware"

// net/http
handler = atolmw.HTTPMiddleware(atol)(handler)

// gRPC: register both shapes so streams cannot bypass authentication.
grpc.NewServer(
    grpc.UnaryInterceptor(atolmw.GRPCUnaryInterceptor(atol)),
    grpc.StreamInterceptor(atolmw.GRPCStreamInterceptor(atol)),
)

// Connect-go
connect.WithInterceptors(atolmw.ConnectInterceptor(atol))
```

`ConnectInterceptor` now wraps both unary and streaming handlers. Code that
called its former unary function directly must call
`atolmw.ConnectInterceptor(atol).WrapUnary(next)`.

`Principal.ClientIP` and the device divergence event's observed IP use the
direct peer address (`RemoteAddr`) and ignore forwarded IP headers.
Applications behind trusted proxies can resolve their verified client address
separately.

## Sender-constrained tokens (DPoP)

The SDK accepts both `Bearer` and `DPoP` authorization schemes. For a DPoP
request it validates the proof JWT and binds it to the access token's `cnf.jkt`,
and requires `ath` to match the presented access token, so a stolen token
cannot be replayed without the matching proof key. DPoP proof
validation runs only on the HTTP middleware path. Connect and gRPC require
that same HTTP middleware for any DPoP-scheme or DPoP-bound token. Set
`Config.RequireDPoP = true` to reject plain Bearer tokens entirely once all your
clients are DPoP-capable.

## Machine access tokens

Pin the tenant issuer, canonical tenant ID, dedicated machine JWKS, and exact
machine audience. Keep the ordinary OIDC JWKS separate even if the user and
machine audiences are the same.

```go
engine, err := sdk.New(sdk.Config{
    Issuer:                "https://acme.atol.sh",
    StoreID:               tenantID,
    MachineJWKSUrl:        machineJWKSURL, // pinned URL from the tenant discovery document
    MachineAudience:       "https://api.acme.example",
    MachineResourceOrigin: "https://api.acme.example",
}, sdk.WithDPoPReplayGuard(sharedReplayGuard))
// Handle err before registering routes.

machineRoutes := map[middleware.MachineRoute]middleware.MachinePolicy{
    {Method: http.MethodPost, Path: "/operate"}: func(_ context.Context, p sdk.MachinePrincipal) bool {
        return p.ClientID == allowedKeyID
    },
}
mux.Handle("POST /operate", middleware.MachineHTTPMiddleware(engine, machineRoutes)(handler))
```

For Connect or gRPC over `ServeHTTP`, use `middleware.MachineRPCBridge` on the
RPC handler and install the SDK's unary and streaming interceptors. Declare
policies for exact procedure paths such as `/acme.Operations/Run`. Only
unary RPCs admit machine access tokens. Each handler reads its typed identity
with `sdk.MachinePrincipalFromContext`. `TokenID` identifies the access token
and `ClientID` identifies the current API key. When replacing a key, update the
application's allowlist to the new client ID.

The resource verifies `Authorization: DPoP` and a proof with `ath` for each
request. Enable `RequireMLDSA87` to enforce ML-DSA-87. Set
`MachineResourceOrigin` to the public HTTPS origin and
preserve the request path through proxies. The machine proof verifier uses the
configured origin and ignores forwarded host and scheme headers. Replay
enforcement must use one atomic backend shared by all verifier replicas. For a
deployment with exactly one verifier, opt into
`sdk.NewSingleVerifierReplayGuard()` explicitly.

Machine replay keys use the `machine_dpop:v2:` namespace and a full SHA-384
commitment. Validate that the shared guard accepts the 80-character key.
During the CNSA cutover, close the affected resource routes, stop all old
verifiers and wait until their final proofs and reservations expire before
opening the routes on the upgraded replicas. Account for verifier clock
differences. At the default tolerance an old reservation expires at most
120 seconds after it was accepted on that verifier's clock.

Direct `TokenValidator.ValidateToken` with `sdk.WithMachineTokens` only verifies
the JWT claim profile. The machine token ID is in `AtolClaims.TokenID`. A
protected endpoint must also verify the DPoP proof and authorize the route.

At a custom resource endpoint, use
`TokenValidator.ValidateMachineToken(request, dpopValidator, resourceOrigin, expectedClientID)`.
Configure the proof validator with `sdk.WithReplayGuard(guard)`. Provide the
public origin and expected API key ID from trusted configuration.
The SDK verifies the DPoP authorization scheme, signed client ID, and proof
bindings to the request, key, and access token. Apply revocation and route
policy in your application.

Opt in to `sdk.WithMachineTokenFailFast(200*time.Millisecond)` on a
`TokenValidator` to bound a machine JWKS fetch and reject without waiting for
an in-flight refresh or refresh cooldown. A fresh cached key can still validate
during a JWKS outage. Your caller context can impose a shorter deadline.

## Device intelligence

With `Config.Device.Enabled = true`, the middleware reads the `X-Atol-Device-Id`
header (set by the Atol client JS SDK) and exposes device signals to your Rego
policies as `input.device.*` — so a policy can deny detected bots or
high-anomaly sessions even when valid credentials are presented. The
auto-generated default policy already enforces this:

```rego
device_blocked if input.device.signals.bot == true
device_blocked if input.device.signals.anomaly_score > data.atol.device_max_anomaly_score
```

The scoring itself happens in the control plane; the SDK only carries the
signals. `atol.DriftDetector()` additionally compares each authenticated
request against the device bound to its session and reports divergences (a
changed user-agent family, or a missing fingerprint on a script-initiated call)
to the control plane without blocking the request.

## Zero-knowledge encryption

The `encryption` package derives a Key Encryption Key from a user password
(Argon2id over an HKDF-SHA384 salt bound to the user and client) and wraps or
unwraps a Data Encryption Key with AES-256-GCM. The password and DEK never
leave the process; only the wrapped DEK is stored. New wraps use a
`v2.` envelope with a 32-byte KEK and authenticated AES-256-GCM metadata.
For an unversioned historical wrapper, use
`DeriveLegacyKEK(password, userID, clientID, encryption.LegacyAtolKey)`
for a wrapper from Atol or `encryption.LegacyGoSDKKey` for one written by
the old Go SDK. Both historical producers used different salt derivations.
Go's FIPS-only HKDF rejects the original issuer profile's fixed 11-byte
input. Rewrap those records through the qualified legacy-reading migration
before requiring FIPS-only execution on that flow. The ciphertext reader
accepts the historical nonce-prefixed AES-GCM envelope with its original KEK.
`UnwrapDEK` handles both original encodings. Keep the existing DEK bytes
when rewrapping to v2.

```go
kek, err := encryption.DeriveKEK(password, userID, clientID)
dek, err := encryption.UnwrapDEK(wrappedDEKBase64, kek)
```

## SDK Configuration

```go
sdk.Config{
    // Required
    ControlPlaneURL: "https://acme.atol.sh", // <org-slug>.atol.sh; also the OIDC issuer + JWKS base
    KeyID:     "atol_kid_...",          // Publishable key ID from the dashboard
    SecretKey: "atol_sk_...",           // Secret key (shown once on creation)
    StoreID:         "org_01JQXYZ",          // Your org ID from the dashboard

    // Optional
    Issuer:                   "",            // Expected JWT iss claim. Defaults to ControlPlaneURL
    Audience:                 "",            // Expected JWT aud claim. When set, tokens must carry it
    JWKSUrl:                  "",            // Auto-derived: ControlPlaneURL + /.well-known/jwks.json
    ZanzibarModelPath:        "",            // Local model YAML loaded at New(); bootstrap can replace it
    BootstrapTimeout:         10 * time.Second, // Applied to Bootstrap() via context timeout
    DisableSync:              false,         // Zero value = live mutation streaming ON
    DecisionLogFlushInterval: 5 * time.Second,
    DecisionLogBufferSize:    10000,
    RequireDPoP:              false,         // true = reject Bearer tokens, mandate DPoP proofs
    Device:                   device.Config{Enabled: true}, // Inject X-Atol-Device-Id into input.device.*
}
```

`Issuer` covers the case where the control plane's network address differs
from the token issuer (e.g. Docker: `ControlPlaneURL=host.docker.internal:9080`,
`Issuer=localhost:9080`). `Device` is the `atol.sh/sdk-go/device` package.

Inject a logger to surface background failures (CRL refresh, decision log
flush, sync disconnects) — the default is a no-op logger:

```go
atol, err := sdk.New(cfg, sdk.WithLogger(zapLogger))
```

## Packages

| Package | Import | Purpose |
|---------|--------|---------|
| Root | `atol.sh/sdk-go` | `sdk.New()`, `Check()`, `Can()`, `Authorize()`, `Bootstrap()` |
| Middleware | `atol.sh/sdk-go/middleware` | HTTP, gRPC, Connect-go auth middleware |
| Testing | `atol.sh/sdk-go/atoltest` | Test engine, token factory, context builder, mock OIDC server |
| Zanzibar | `atol.sh/sdk-go/zanzibar` | Relationship engine: model, check, tuple store |
| Policy | `atol.sh/sdk-go/policy/engine` | OPA engine with `zanzibar.check()` built-in |
| Identity | `atol.sh/sdk-go/identity` | JWT claims types, JWKS fetcher |
| Device | `atol.sh/sdk-go/device` | Device-intelligence context + session drift detection |
| Encryption | `atol.sh/sdk-go/encryption` | Zero-knowledge KEK derivation + DEK wrap/unwrap |
| Bootstrap | `atol.sh/sdk-go/bootstrap` | State initialization from atol.sh |
| Decision | `atol.sh/sdk-go/decision` | Async decision log buffer + sink |
| Sync | `atol.sh/sdk-go/sync` | Live mutation streaming from atol.sh |

## Testing

The `atoltest` package provides everything you need to test code that depends on the Atol SDK — no control plane, no external services, no Docker.

```go
import "atol.sh/sdk-go/atoltest"
```

### Unit tests

Create a test engine with your authorization model, pre-populate tuples, and run checks:

```go
func TestDocumentAccess(t *testing.T) {
    engine := atoltest.NewEngine(t,
        atoltest.WithModelFile("testdata/model.yaml"),
        atoltest.WithTuples(
            atoltest.Tuple{User: "user:alice", Relation: "owner", Object: "document:doc-1"},
            atoltest.Tuple{User: "user:bob", Relation: "editor", Object: "document:doc-1"},
        ),
    )

    ctx := atoltest.Context().WithUser("alice").Build()

    allowed, err := engine.Check(ctx, "viewer", "document:doc-1")
    if err != nil {
        t.Fatal(err)
    }
    if !allowed {
        t.Error("alice should be a viewer (owner → viewer via union)")
    }
}
```

The engine returned by `NewEngine` embeds `*sdk.Atol` — all SDK methods (`Check`, `Can`, `Authorize`, `GrantAccess`, `RevokeAccess`, `RegisterMaterializer`, etc.) work directly on it. No control plane connection is needed; `GrantAccess` and `RevokeAccess` write to the local in-memory store.

### Tuple helpers

```go
// One at a time.
engine.Grant("user:alice", "editor", "document:doc-1")
engine.Revoke("user:alice", "editor", "document:doc-1")

// Bulk setup — replaces TestMain boilerplate.
engine.GrantAll([]atoltest.Tuple{
    {User: "user:alice", Relation: "owner", Object: "org:acme"},
    {User: "user:bob", Relation: "member", Object: "org:acme"},
    {User: "user:charlie", Relation: "editor", Object: "document:doc-1"},
})

// Or use GrantAccess/RevokeAccess — they work locally, no control plane needed.
engine.GrantAccess(ctx, "user:alice", "owner", "document:doc-1")
```

### Context builder

Build authenticated request contexts without hand-crafted helpers:

```go
ctx := atoltest.Context().
    WithUser("usr_123").
    WithEmail("user@example.com").
    WithOrg("acme").
    WithRoles("admin", "editor").
    WithPlan("pro").
    WithMFA().
    WithAuthMethod("passkey").
    WithIdentity("oidc://acme.atol.sh/abc", "oidc").
    Build()
```

Use `FromContext` to enrich an existing context:

```go
ctx := atoltest.FromContext(r.Context()).WithUser("alice").Build()
```

### Real JWT validation

Test tokens mint real RS256-signed JWTs that pass through the SDK's actual `TokenValidator`. The test engine runs a local JWKS server automatically.

```go
func TestHTTPHandler(t *testing.T) {
    engine := atoltest.NewEngine(t, atoltest.WithModelFile("testdata/model.yaml"))
    engine.Grant("user:alice", "editor", "document:doc-123")

    token := engine.Tokens().MintToken(
        atoltest.WithSubject("alice"),
        atoltest.WithEmail("user@example.com"),
        atoltest.WithOrgID("acme"),
        atoltest.WithRoles("admin"),
    )

    // Use the real SDK middleware — no bypass flags.
    handler := atolmw.HTTPMiddleware(engine.Atol)(myHandler(engine.Atol))

    r := httptest.NewRequest("GET", "/api/docs/doc-123", nil)
    r.Header.Set("Authorization", "Bearer "+token)
    w := httptest.NewRecorder()
    handler.ServeHTTP(w, r)

    if w.Code != http.StatusOK {
        t.Errorf("status = %d, want 200", w.Code)
    }
}
```

Token options: `WithSubject`, `WithEmail`, `WithOrgID`, `WithRoles`, `WithPlan`, `WithAuthMethod`, `WithMFA`, `WithIdentity`, `WithTrustDomain`, `WithAudience`, `WithExpiry`, `WithJTI`, `WithAuthTime`.

For strict CNSA tests, use `atoltest.NewCNSATokenFactory(t)` and
`atoltest.NewMLDSA87DPoPProver()`. The factory signs ordinary and machine
`at+jwt` tokens with separate pure ML-DSA-87 keys and serves their public
RFC 9964 JWKs at separate endpoints. Pass the prover's `JKT()` to
`WithConfirmation` or `MintMachineToken`, and enable
`WithRequiredMLDSA87()` and `WithRequiredMLDSA87Proofs()` on the validators
under test. Use an explicit replay guard when verifying machine DPoP.
The fixtures exercise token and proof verification over loopback. Configure
controlled TLS separately in tests that need to exercise the TLS profile.

### Test auth middleware

For handler tests that don't need real JWT validation, inject a principal directly:

```go
handler := atoltest.AuthMiddleware("usr_test", "test@example.com",
    atoltest.WithMiddlewareOrg("acme"),
    atoltest.WithMiddlewareRoles("admin"),
)(myHandler)
```

### Audience validation

```go
engine := atoltest.NewEngine(t,
    atoltest.WithModel(model),
    atoltest.WithTestAudience("https://api.example.com"),
)

// Tokens must include the matching audience.
token := engine.Tokens().MintToken(
    atoltest.WithSubject("alice"),
    atoltest.WithAudience("https://api.example.com"),
)
```

### Shared token factory

When multiple engines need to trust the same JWKS (e.g., testing multi-service auth):

```go
tf := atoltest.NewTokenFactory(t)

engine1 := atoltest.NewEngine(t, atoltest.WithModel(model), atoltest.WithTokenFactory(tf))
engine2 := atoltest.NewEngine(t, atoltest.WithModel(model), atoltest.WithTokenFactory(tf))

token := tf.MintToken(atoltest.WithSubject("shared-user"))
// Both engines accept this token.
```

### E2E tests (Cypress / browser)

For browser-based E2E tests that need an HTTP token endpoint, use
`NewMockOIDCServer`. It generates separate ML-DSA-87 keys for ordinary and
machine tokens. Tests mint machine tokens through `srv.TokenFactory()`.

```go
func TestLogin(t *testing.T) {
    srv := atoltest.NewMockOIDCServer(t)
    // srv.URL() → "http://127.0.0.1:<port>"
    // Endpoints:
    //   POST /oauth/token — mint separate access and ID tokens
    //   GET  /.well-known/jwks.json — ordinary public key set
    //   GET  /.well-known/machine-jwks.json — machine public key set
    //   GET  /.well-known/openid-configuration
    //   GET  /health
}
```

Set `audience` in the token request to exercise the SDK audience check. Use
`NewClassicalMockOIDCServer(t)` for a fixture that requires RS256.

The standalone server uses ML-DSA-87 by default. It advertises that
algorithm, serves an AKP public JWK, and returns separate access and ID
tokens. The access token has type `at+jwt`. Set `audience` in the request
to exercise the SDK's audience check.

```bash
go run atol.sh/sdk-go/cmd/atoltest-server -addr :3100
```

For a fixture that requires the classical JWT format, run with
`-signing-algorithm RS256`.

Your Cypress tests can then fetch tokens via HTTP:

```typescript
cy.request({
    method: 'POST',
    url: 'http://localhost:3100/oauth/token',
    body: { sub: 'e2e-user', email: 'e2e@test.example.com' },
}).then((resp) => {
    const token = resp.body.access_token;
    // Use token in Authorization header
});
```

### Engine options reference

| Option | Purpose |
|--------|---------|
| `WithModel(yaml)` | Load a Zanzibar model from bytes |
| `WithModelFile(path)` | Load a Zanzibar model from a file |
| `WithTuples(tuples...)` | Pre-populate the tuple store |
| `WithPolicy(bundle, data)` | Load an OPA policy bundle |
| `WithTestAudience(aud)` | Require JWT audience validation |
| `WithTokenFactory(tf)` | Share a JWKS across multiple engines |

## CNSA 2.0 token and proof signatures

JWT verification accepts RFC 9964 ML-DSA-87 with AKP public keys.
Set `Config.RequireMLDSA87` to enforce the algorithm for user and
machine JWTs and for presented DPoP proofs. Direct users of
`NewTokenValidator` and `NewDPoPValidator` can apply
`WithRequiredMLDSA87()` and `WithRequiredMLDSA87Proofs()`,
respectively. Require DPoP separately where bearer tokens are
disallowed. A machine JWT uses its separate configured JWKS and
still requires its bound proof and route authorization.

For a native client, supply an ML-DSA-87 key to
`NewMLDSA87DPoPSigner` to mint RFC 9449 proofs. Use the same key
for token acquisition and protected requests and bind resource
proofs to the access token. Protect the private key for the life
of the token and keep replay enforcement shared across replicas.
`NewMachineTokenClient` accepts new `atol_msk2_` secrets and previously
enrolled `atol_msk_` secrets. Both use ML-DSA-87 proofs when minting.
The signer lowercases DNS hosts, omits default ports, and excludes the
query and fragment from the proof endpoint. The path keeps its original
case. This matches Atol's canonical management proof endpoint for valid
management routes.
RFC-mandated `ath` and the JWK thumbprint use SHA-256. Each compact
JWT is limited to 24 KiB. Qualify the aggregate request-header
budget at every proxy and resource server.

New Zanzibar keyset cursors use a full SHA-384 scope commitment and preserve
the existing cursor size. The upgraded store can resume historical SHA-256
cursors under their original tenant, filter and key checks. Use the updated
Go SDK in the control-plane build and any other process that shares durable
tuple maintenance checkpoints before starting new scans.

`email.SubjectSHA384` derives a versioned `em2_` identifier from the full
domain-separated SHA-384 digest of the canonical email address. Hosted
grant and revoke calls mirror the exact subjects returned by the control
plane, including retained `em_` subjects where applicable. Local-only raw
grants write `email:em2_...`. For local checks, use the encoded subject or
a user linked to it. Raw revocation covers both formats. Treat both
identifiers as pseudonymous user data.

When the mutation client opens a new stream it suspends the previous tenant
serving lease. Use a control plane that sends the fresh challenge-bound lease
after replaying missed mutations and sending current policy and model state.
Embedded authorization requires that fresh lease during reconnect.

## CNSA 2.0 transport

Use `WithCNSATLS(caPEM, crlsPEM)` with `sdk.New` for a controlled deployment
whose Atol endpoints support TLS 1.3, ML-KEM-1024, TLS_AES_256_GCM_SHA384 and
ML-DSA-87 server authentication. Supply only its private CA certificates and
current complete CRLs signed by the issuing CAs. The SDK applies the policy
to control-plane and JWKS requests. Pass `sdk.NewCNSAHTTPClient(caPEM,
crlsPEM)` to a separately constructed service client via its HTTP client
argument. Handle the returned configuration error before making requests.

The controlled SDK profile also requires a valid SHA-512 commitment before
loading an active policy bundle at bootstrap or from live sync. It tests the
exact received archive bytes. The control plane must advertise the current
bundle contract before the SDK connects through this profile.

The client rejects unexpected negotiated algorithms, bad hostnames and
unverified certificate status before sending HTTP. It disables redirects,
proxy use and TLS resumption. Go sets the ClientHello cipher and signature
ordering, and Go 1.27 omits ML-DSA from its separate certificate-signature
preference extension. Qualify it with a server that selects the required
algorithms, such as the rustls edge, and reload trust material before CRLs
expire. Connections, including running streams, reach their deadline when
the verified certificate chain or CRL expires, or when a scheduled CRL in
the pinned bundle becomes current. The public Atol endpoints use the
public web TLS policy. See the Atol deployment guide for controlled TLS
listener and origin configuration.

## Requirements

- Go 1.27.4+
- [Atol account](https://atol.sh) (15-day free trial)

## License

Apache 2.0


### CNSA request authentication

The API key transport signs unary requests with `ATOL-HMAC-SHA384` and
uses `stream-hmac-v2` for authenticated streams. Configure the complete
issued `atol_sk_` secret, including all 64 lowercase hexadecimal
characters. A malformed secret fails before the transport sends a request.
Upgrade the SDK and Atol endpoints together. Drain open streams before
switching the origin.
