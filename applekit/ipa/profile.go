package ipa

import (
	"bytes"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	ProfileNone           ProvisioningProfileType = ""
	ProfileEnterprise     ProvisioningProfileType = "enterprise"
	ProfileAdHoc          ProvisioningProfileType = "ad_hoc"
	ProfileDevelopment    ProvisioningProfileType = "development"
	ProfileAppStoreUpload ProvisioningProfileType = "app_store_upload"
	ProfileTestFlight     ProvisioningProfileType = "testflight"
	ProfileUnknown        ProvisioningProfileType = "unknown"
)

const (
	maxProvisioningProfileBytes = 4_194_304
)

// ProvisioningProfileType classifies an embedded.mobileprovision profile inside an IPA.
type ProvisioningProfileType string

type parsedProfile struct {
	present              bool
	parsed               bool
	provisionsAllDevices bool
	getTaskAllow         bool
	deviceCount          int
	expiresAt            time.Time
}

type mobileProvisionPlist struct {
	ProvisionsAllDevices bool           `plist:"ProvisionsAllDevices"`
	ProvisionedDevices   []string       `plist:"ProvisionedDevices"`
	ExpirationDate       time.Time      `plist:"ExpirationDate"`
	Entitlements         map[string]any `plist:"Entitlements"`
}

func parseProvisioningProfile(raw []byte) parsedProfile {
	out := parsedProfile{present: true}
	if len(raw) == 0 {
		return out
	}
	payload, err := extractCmsEncapContent(raw)
	if err != nil || len(payload) == 0 {
		payload = slicePlistXml(raw)
	}
	if len(payload) == 0 {
		return out
	}
	var doc mobileProvisionPlist
	if _, err := plistutil.Unmarshal(payload, &doc); err != nil {
		return out
	}
	out.parsed = true
	out.provisionsAllDevices = doc.ProvisionsAllDevices
	out.deviceCount = len(doc.ProvisionedDevices)
	if !doc.ExpirationDate.IsZero() {
		out.expiresAt = doc.ExpirationDate.UTC()
	}
	if allow, ok := doc.Entitlements["get-task-allow"].(bool); ok {
		out.getTaskAllow = allow
	}
	return out
}

func slicePlistXml(raw []byte) []byte {
	start := bytes.Index(raw, []byte("<?xml"))
	if start < 0 {
		start = bytes.Index(raw, []byte("<plist"))
	}
	if start < 0 {
		return nil
	}
	endTag := []byte("</plist>")
	end := bytes.Index(raw[start:], endTag)
	if end < 0 {
		return nil
	}
	return raw[start : start+end+len(endTag)]
}

func classifyProvisioningProfile(profile parsedProfile, isAppStoreCert bool) ProvisioningProfileType {
	if !profile.present {
		return ProfileNone
	}
	if isAppStoreCert {
		return ProfileTestFlight
	}
	if !profile.parsed {
		return ProfileUnknown
	}
	if profile.provisionsAllDevices {
		return ProfileEnterprise
	}
	if profile.getTaskAllow {
		return ProfileDevelopment
	}
	if profile.deviceCount > 0 {
		return ProfileAdHoc
	}
	return ProfileAppStoreUpload
}
