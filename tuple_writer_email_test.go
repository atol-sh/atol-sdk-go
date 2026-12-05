package sdk

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	"atol.sh/sdk-go/email"
	apiv1 "atol.sh/sdk-go/gen/go/atol/api/v1"
	"atol.sh/sdk-go/gen/go/atol/api/v1/apiv1connect"
	"atol.sh/sdk-go/zanzibar"
	"atol.sh/sdk-go/zanzibar/model"
	"atol.sh/sdk-go/zanzibar/store"
)

type emailTupleWriterClient struct {
	apiv1connect.AccessServiceClient
	granted  string
	revoked  []string
	lastUser string
}

func (c *emailTupleWriterClient) GrantAccess(_ context.Context, req *connect.Request[apiv1.GrantAccessRequest]) (*connect.Response[apiv1.GrantAccessResponse], error) {
	c.lastUser = req.Msg.GetUser()
	return connect.NewResponse(&apiv1.GrantAccessResponse{Subject: c.granted}), nil
}

func (c *emailTupleWriterClient) RevokeAccess(_ context.Context, req *connect.Request[apiv1.RevokeAccessRequest]) (*connect.Response[apiv1.RevokeAccessResponse], error) {
	c.lastUser = req.Msg.GetUser()
	return connect.NewResponse(&apiv1.RevokeAccessResponse{Subjects: c.revoked}), nil
}

func TestRemoteEmailTupleWriterMirrorsExactEffectiveSubjects(t *testing.T) {
	const address = "person@example.test"
	const raw = "email:" + address
	current, err := email.SubjectSHA384(address)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := email.Subject(address)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	engine := zanzibar.New(store.NewMemoryStore(), nil, nil)
	client := &emailTupleWriterClient{granted: "email:" + legacy, revoked: []string{"email:" + current, "email:" + legacy}}
	writer := &remoteTupleWriter{client: client, storeID: "tenant", zEngine: engine}
	rows := func() []model.Tuple {
		t.Helper()
		found, err := engine.ReadTuples(ctx, model.TupleFilter{ObjectType: "document", ObjectID: "doc"})
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if err := writer.grant(ctx, raw, "viewer", "document:doc"); err != nil {
		t.Fatal(err)
	}
	if got := rows(); client.lastUser != raw || len(got) != 1 || got[0].UserID != legacy {
		t.Fatalf("retained grant mirror = %v, want only legacy subject", got)
	}
	if err := engine.WriteRawTuple(ctx, "email:"+current, "viewer", "document:doc"); err != nil {
		t.Fatal(err)
	}
	if err := engine.WriteRawTuple(ctx, raw, "viewer", "document:doc"); err != nil {
		t.Fatal(err)
	}
	if err := writer.revoke(ctx, raw, "viewer", "document:doc"); err != nil || client.lastUser != raw || len(rows()) != 0 {
		t.Fatalf("dual revoke did not clear both server subjects: %v", err)
	}
	client.granted = ""
	if err := writer.grant(ctx, raw, "viewer", "document:doc"); err != nil || len(rows()) != 0 {
		t.Fatalf("older server grant wrote a noncanonical mirror: %v", err)
	}
	if err := engine.WriteRawTuple(ctx, raw, "viewer", "document:doc"); err != nil {
		t.Fatal(err)
	}
	client.revoked = nil
	if err := writer.revoke(ctx, raw, "viewer", "document:doc"); err != nil || len(rows()) != 0 {
		t.Fatalf("older server revoke left the predecessor mirror: %v", err)
	}
}

func TestLocalEmailTupleWriterStoresCanonicalSubject(t *testing.T) {
	const address = "person@example.test"
	const raw = "email:" + address
	const object = "document:doc"
	ctx := t.Context()
	engine := zanzibar.New(store.NewMemoryStore(), nil, nil)
	writer := &localTupleWriter{zEngine: engine}
	current, err := email.SubjectSHA384(address)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := email.Subject(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.grant(ctx, raw, "viewer", object); err != nil {
		t.Fatal(err)
	}
	rows, err := engine.ReadTuples(ctx, model.TupleFilter{ObjectType: "document", ObjectID: "doc"})
	if err != nil || len(rows) != 1 || rows[0].UserType != "email" || rows[0].UserID != current {
		t.Fatalf("local grant = %v, %v, want only current encoded subject", rows, err)
	}
	t.Run("raw revoke includes retained local subject", func(t *testing.T) {
		if err := writer.grant(ctx, "email:"+retained, "viewer", object); err != nil {
			t.Fatal(err)
		}
		if err := writer.revoke(ctx, raw, "viewer", object); err != nil {
			t.Fatal(err)
		}
		rows, err := engine.ReadTuples(ctx, model.TupleFilter{ObjectType: "document", ObjectID: "doc"})
		if err != nil || len(rows) != 0 {
			t.Fatalf("after local revoke = %v, %v, want no grants", rows, err)
		}
	})
}
