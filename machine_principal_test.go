package sdk_test

import (
	"context"
	"errors"
	"testing"

	sdk "atol.sh/sdk-go"
	"atol.sh/sdk-go/atoltest"
	"atol.sh/sdk-go/device"
)

func TestMachineContextDeniesHumanPolicyInput(t *testing.T) {
	t.Parallel()
	engine := atoltest.NewEngine(t, atoltest.WithModel(testModel))
	const resource = "document:doc-1"
	engine.Grant("user:alice", "editor", resource)

	human := sdk.ContextWithUser(context.Background(), &sdk.Principal{UserID: "alice"})
	human = device.ContextWithDevice(human, &device.DeviceContext{DeviceID: "upstream-device", Known: true})
	if ok, err := engine.Check(human, "editor", resource); !ok || err != nil {
		t.Fatalf("human check = %v, %v, want true, nil", ok, err)
	}

	machine := sdk.ContextWithMachinePrincipal(human, sdk.MachinePrincipal{ClientID: "atol_mkid_fixture"})
	downstream := device.ContextWithDevice(machine, &device.DeviceContext{DeviceID: "downstream-device", Known: true})
	for _, ctx := range []context.Context{machine, downstream} {
		if sdk.DeviceFromContext(ctx) != nil || device.DeviceFromContext(ctx) != nil {
			t.Error("machine context exposes device data")
		}
		if ok, err := engine.Check(ctx, "editor", resource); ok || err != nil {
			t.Errorf("machine check = %v, %v, want false, nil", ok, err)
		}
		if decision, err := engine.Authorize(ctx, "editor", resource); decision != nil || !errors.Is(err, sdk.ErrAccessDenied) {
			t.Errorf("machine authorize = %v, %v, want nil, access denied", decision, err)
		}
	}
}
