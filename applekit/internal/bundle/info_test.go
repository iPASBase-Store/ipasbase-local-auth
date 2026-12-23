package bundle

import (
	"slices"
	"testing"
)

func TestDecodePlatforms(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "iphone_only",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array><key>UIDeviceFamily</key><array><integer>1</integer></array></dict></plist>`,
			want: []string{PlatformIos},
		},
		{
			name: "iphone_and_ipad",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array><key>UIDeviceFamily</key><array><integer>2</integer><integer>1</integer></array></dict></plist>`,
			want: []string{PlatformIos, PlatformIpados},
		},
		{
			name: "ipad_only",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array><key>UIDeviceFamily</key><array><integer>2</integer></array></dict></plist>`,
			want: []string{PlatformIpados},
		},
		{
			name: "iphoneos_without_family",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array></dict></plist>`,
			want: []string{PlatformIos},
		},
		{
			name: "tvos",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>AppleTVOS</string></array><key>UIDeviceFamily</key><array><integer>3</integer></array></dict></plist>`,
			want: []string{PlatformTvos},
		},
		{
			name: "watchos",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>WatchOS</string></array><key>UIDeviceFamily</key><array><integer>4</integer></array></dict></plist>`,
			want: []string{PlatformWatchos},
		},
		{
			name: "visionos",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><array><string>XROS</string></array><key>UIDeviceFamily</key><array><integer>7</integer></array></dict></plist>`,
			want: []string{PlatformVisionos},
		},
		{
			name: "dtplatform_fallback",
			body: `<plist><dict><key>DTPlatformName</key><string>appletvos</string></dict></plist>`,
			want: []string{PlatformTvos},
		},
		{
			name: "missing_platform_keys",
			body: `<plist><dict><key>CFBundleIdentifier</key><string>com.example.app</string></dict></plist>`,
			want: nil,
		},
		{
			name: "string_device_family_resilience",
			body: `<plist><dict><key>CFBundleIdentifier</key><string>com.example.app</string><key>UIDeviceFamily</key><array><string>1</string><string>bad</string><integer>2</integer></array></dict></plist>`,
			want: []string{PlatformIos, PlatformIpados},
		},
		{
			name: "scalar_supported_platform",
			body: `<plist><dict><key>CFBundleSupportedPlatforms</key><string>AppleTVOS</string></dict></plist>`,
			want: []string{PlatformTvos},
		},
		{
			name: "scalar_device_family",
			body: `<plist><dict><key>UIDeviceFamily</key><integer>3</integer></dict></plist>`,
			want: []string{PlatformTvos},
		},
		{
			name: "literal_platforms_key_ignored",
			body: `<plist><dict><key>Platforms</key><string>not-an-array</string><key>CFBundleSupportedPlatforms</key><array><string>WatchOS</string></array></dict></plist>`,
			want: []string{PlatformWatchos},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := Decode([]byte(tc.body))
			if err != nil {
				t.Fatalf("Decode failed: %v", err)
			}
			if !slices.Equal(info.Platforms, tc.want) {
				t.Fatalf("Platforms = %v, want %v", info.Platforms, tc.want)
			}
		})
	}
}

func TestMergePlatformsAndWatchAppPath(t *testing.T) {
	if got := MergePlatforms([]string{PlatformIos, PlatformIpados}, true); !slices.Equal(got, []string{PlatformIos, PlatformIpados, PlatformWatchos}) {
		t.Fatalf("MergePlatforms got %v", got)
	}
	if got := MergePlatforms([]string{PlatformIos, PlatformWatchos}, true); !slices.Equal(got, []string{PlatformIos, PlatformWatchos}) {
		t.Fatalf("MergePlatforms duplicated watchOS: %v", got)
	}
	if got := MergePlatforms(nil, false); got != nil {
		t.Fatalf("MergePlatforms(nil, false) = %v, want nil", got)
	}
	if !IsWatchAppInfo("Payload/Main.app/Watch/Companion.app/Info.plist", "Payload/Main.app/") {
		t.Fatal("expected companion Watch app Info.plist to match")
	}
	if IsWatchAppInfo("Payload/Main.app/Watch/Companion.app/PlugIns/Ext.appex/Info.plist", "Payload/Main.app/") {
		t.Fatal("expected nested Watch extension Info.plist not to match")
	}
	if IsWatchAppInfo("Payload/Main.app/Watch/.app/Info.plist", "Payload/Main.app/") {
		t.Fatal("expected empty Watch app name not to match")
	}
}
