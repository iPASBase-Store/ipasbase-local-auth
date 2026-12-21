package ams

import (
	"encoding/base64"
	"testing"

	"howett.net/plist"
)

func TestBuildMachineAuthorizationBody(t *testing.T) {
	hardware := []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55}
	body, err := BuildMachineAuthorizationBody(MachineAuthorizationParameters{
		Hardware: hardware, Dsid: 123, MachineName: "Test Mac", SecureToken: "fixture-token", RefetchApps: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if _, err := plist.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["guid"] != "001122334455" || fields["machineName"] != "Test Mac" ||
		fields["xToken"] != "fixture-token" || fields["reason"] != "refetchApps" || fields["needDiv"] != "0" {
		t.Fatalf("machine authorization fields differ from the native contract")
	}
	if fields["ownerDsid"] != uint64(123) {
		t.Fatalf("machine authorization ownerDsid has unexpected type or value: %T", fields["ownerDsid"])
	}
	encoded, ok := fields["kbsync"].(string)
	if !ok {
		t.Fatal("machine authorization lacks kbsync")
	}
	kb, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(kb) != 212 {
		t.Fatal("machine authorization has invalid type-2 kbsync")
	}
	clear(kb)
}
