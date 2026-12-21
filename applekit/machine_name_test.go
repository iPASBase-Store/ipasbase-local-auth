package applekit

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/storekit"
	"github.com/hyperion-cs/appleseum/applekit/internal/testfixture"
)

func TestDeviceMachineNamePrefixesAndFamilies(t *testing.T) {
	seen := make(map[string]bool, len(machineNamePrefixes))
	for i, prefix := range machineNamePrefixes {
		if strings.TrimSpace(prefix) == "" || strings.TrimSpace(prefix) != prefix {
			t.Fatalf("invalid prefix at %d: %q", i, prefix)
		}
		if seen[prefix] {
			t.Fatalf("duplicate prefix %q", prefix)
		}
		seen[prefix] = true
		owner := prefix + machineNameSuffix
		if strings.EqualFold(owner, "appleseum") || strings.Contains(strings.ToLower(owner), "appleseum") {
			t.Fatalf("forbidden owner name %q", owner)
		}
	}

	uuidA := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x4c, 0xde, 0x8f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	uuidB := [16]byte{0xff, 0x23, 0x45, 0x67, 0x89, 0xab, 0x4c, 0xde, 0x8f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}

	got := deviceMachineName(uuidA, "Mac16,13")
	if got != deviceMachineName(uuidA, "Mac16,13") {
		t.Fatalf("machine name is not deterministic: %q", got)
	}
	owner, model, ok := strings.Cut(got, "’s ")
	if !ok || !strings.HasSuffix(owner, machineNameSuffix) || model != "MacBook Air" {
		t.Fatalf("unexpected machine name %q", got)
	}
	if other := deviceMachineName(uuidB, "Mac16,13"); other == got {
		t.Fatalf("distinct UUIDs produced identical machine name %q", got)
	}

	for modelId, wantFamily := range map[string]string{
		"MacBookPro18,1": "MacBook Pro",
		"Mac16,13":       "MacBook Air",
		"Mac17,5":        "MacBook Neo",
		"UnknownModel,1": "Mac",
		"":               "Mac",
	} {
		if family := deviceModelFamily(modelId); family != wantFamily {
			t.Fatalf("deviceModelFamily(%q) = %q, want %q", modelId, family, wantFamily)
		}
	}
}

func TestPrepareMachineAuthorizationUsesDeviceMachineName(t *testing.T) {
	d := testfixture.Load(t)
	localUser := d.LocalUser
	if len(localUser) != 64 {
		localUser = strings.Repeat("A", 64)
	}
	record := DeviceRecord{
		Uuid:           d.Uuid,
		LocalUser:      localUser,
		IdmsGeneration: idmsProvisioningGeneration,
		Idms:           append([]byte("IDM1"), d.Idms.Record...),
		Routing:        17_106_176,
		Settings:       DeviceSettings{Model: "Mac16,13", OsVersion: "26.5", Language: DefLanguage, Locale: DefLocale, TimeZone: DefTimeZone, ComplianceId: DefComplianceId},
	}
	store := &stubDeviceStore{record: record}
	auth, err := NewAuthenticator(AuthenticatorOptions{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	client, err := auth.OpenSession(
		Account{Email: "fixture@example.test"},
		"123456",
		SessionParameters{
			Storefront: "143441-1,29",
			Pod:        "42",
			Bag:        ServiceBag{DownloadURL: "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download"},
		},
		SessionSecrets{PasswordToken: "secret-token"},
		storekit.NewSessionHttpClient(),
	)
	if err != nil {
		t.Fatal(err)
	}

	profile, err := auth.Device()
	if err != nil {
		t.Fatal(err)
	}
	want := deviceMachineName(d.Uuid, "Mac16,13")
	if profile.MachineName != want {
		t.Fatalf("Device().MachineName = %q, want %q", profile.MachineName, want)
	}

	_, body, payload, hw, _, err := auth.prepareMachineAuthorizationWithPayload(context.Background(), client, "", "secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	defer clear(payload[:])
	if !strings.EqualFold(hex.EncodeToString(hw[:]), client.s.Account.Guid) {
		t.Fatalf("hardware mismatch")
	}
	var fields map[string]any
	if _, err := plist.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["machineName"] != want {
		t.Fatalf("machineName = %v, want %q", fields["machineName"], want)
	}

	_, customBody, customPayload, _, _, err := auth.prepareMachineAuthorizationWithPayload(context.Background(), client, "Custom Mac", "secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(customBody)
	defer clear(customPayload[:])
	var customFields map[string]any
	if _, err := plist.Unmarshal(customBody, &customFields); err != nil {
		t.Fatal(err)
	}
	if customFields["machineName"] != "Custom Mac" {
		t.Fatalf("explicit machineName = %v, want Custom Mac", customFields["machineName"])
	}

	reset, err := auth.ResetDevice()
	if err != nil {
		t.Fatal(err)
	}
	if reset.Settings != DefDeviceSettings() {
		t.Fatalf("ResetDevice().Settings = %+v, want %+v", reset.Settings, DefDeviceSettings())
	}
	owner, model, ok := strings.Cut(reset.MachineName, "’s ")
	if !ok || !strings.HasSuffix(owner, machineNameSuffix) || model != "MacBook Pro" {
		t.Fatalf("ResetDevice().MachineName = %q", reset.MachineName)
	}
}

type stubDeviceStore struct {
	record DeviceRecord
}

func (s *stubDeviceStore) Load() (DeviceRecord, error) { return s.record, nil }
func (s *stubDeviceStore) Save(record DeviceRecord) error {
	s.record = record
	return nil
}
