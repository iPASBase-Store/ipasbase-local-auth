// Package bundle decodes main-app Info.plist metadata.
package bundle

import (
	"archive/zip"
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	PlatformIos      = "iOS"
	PlatformIpados   = "iPadOS"
	PlatformTvos     = "tvOS"
	PlatformWatchos  = "watchOS"
	PlatformVisionos = "visionOS"
)

var canonicalPlatforms = [...]string{
	PlatformIos,
	PlatformIpados,
	PlatformTvos,
	PlatformWatchos,
	PlatformVisionos,
}

// MainName excludes nested apps and extensions.
func MainName(path string) string {
	path, ok := strings.CutPrefix(path, "Payload/")
	if !ok {
		return ""
	}
	name, ok := strings.CutSuffix(path, ".app/Info.plist")
	if !ok || strings.Contains(name, "/") {
		return ""
	}
	return name
}

// IsWatchAppInfo reports whether path is an embedded companion Watch app Info.plist
// directly under <appPrefix>Watch/<Name>.app/Info.plist.
func IsWatchAppInfo(path, appPrefix string) bool {
	rest, ok := strings.CutPrefix(path, appPrefix+"Watch/")
	if !ok {
		return false
	}
	name, ok := strings.CutSuffix(rest, ".app/Info.plist")
	return ok && name != "" && !strings.Contains(name, "/")
}

// HasWatchApp reports whether files contain an embedded companion Watch app under appPrefix.
func HasWatchApp(files []*zip.File, appPrefix string) bool {
	return slices.ContainsFunc(files, func(f *zip.File) bool {
		return IsWatchAppInfo(f.Name, appPrefix)
	})
}

type Info struct {
	Bundle         string   `plist:"CFBundleIdentifier"`
	Version        string   `plist:"CFBundleVersion"`
	DisplayVersion string   `plist:"CFBundleShortVersionString"`
	DisplayName    string   `plist:"CFBundleDisplayName"`
	Name           string   `plist:"CFBundleName"`
	Executable     string   `plist:"CFBundleExecutable"`
	MinimumOs      string   `plist:"MinimumOSVersion"`
	Platforms      []string `plist:"-"`
}

type rawInfo struct {
	Bundle             string `plist:"CFBundleIdentifier"`
	Version            string `plist:"CFBundleVersion"`
	DisplayVersion     string `plist:"CFBundleShortVersionString"`
	DisplayName        string `plist:"CFBundleDisplayName"`
	Name               string `plist:"CFBundleName"`
	Executable         string `plist:"CFBundleExecutable"`
	MinimumOs          string `plist:"MinimumOSVersion"`
	SupportedPlatforms any    `plist:"CFBundleSupportedPlatforms"`
	DtPlatformName     any    `plist:"DTPlatformName"`
	DeviceFamily       any    `plist:"UIDeviceFamily"`
}

func Decode(data []byte) (Info, error) {
	var raw rawInfo
	_, err := plistutil.Unmarshal(data, &raw)
	info := Info{
		Bundle:         raw.Bundle,
		Version:        raw.Version,
		DisplayVersion: cmp.Or(raw.DisplayVersion, raw.Version),
		DisplayName:    raw.DisplayName,
		Name:           cmp.Or(raw.DisplayName, raw.Name),
		Executable:     raw.Executable,
		MinimumOs:      raw.MinimumOs,
	}
	if err == nil {
		info.Platforms = decodePlatforms(raw.DeviceFamily, raw.SupportedPlatforms, raw.DtPlatformName)
	}
	return info, err
}

func decodePlatforms(deviceFamily, supported, dtPlatform any) []string {
	var seen [len(canonicalPlatforms)]bool
	for _, value := range anySlice(deviceFamily) {
		switch deviceFamilyInt(value) {
		case 1:
			seen[0] = true
		case 2:
			seen[1] = true
		case 3:
			seen[2] = true
		case 4:
			seen[3] = true
		case 7:
			seen[4] = true
		}
	}
	rawPlatforms := anySlice(supported)
	if len(rawPlatforms) == 0 {
		rawPlatforms = anySlice(dtPlatform)
	}
	for _, value := range rawPlatforms {
		name, ok := value.(string)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "iphoneos", "iphonesimulator":
			if !seen[0] && !seen[1] {
				seen[0] = true
			}
		case "appletvos", "appletvsimulator":
			seen[2] = true
		case "watchos", "watchsimulator":
			seen[3] = true
		case "xros", "xrsimulator":
			seen[4] = true
		}
	}
	var out []string
	for i, name := range canonicalPlatforms {
		if seen[i] {
			out = append(out, name)
		}
	}
	return out
}

func anySlice(value any) []any {
	if value == nil {
		return nil
	}
	if items, ok := value.([]any); ok {
		return items
	}
	return []any{value}
}

func deviceFamilyInt(value any) int {
	switch v := value.(type) {
	case uint64:
		return int(v)
	case int64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return 0
}

// IsTvos reports whether decoded platforms include tvOS.
func IsTvos(platforms []string) bool {
	return slices.Contains(platforms, PlatformTvos)
}

// MergePlatforms returns base platforms in canonical order, adding watchOS when hasWatchApp is true.
func MergePlatforms(base []string, hasWatchApp bool) []string {
	var out []string
	for _, name := range canonicalPlatforms {
		if slices.Contains(base, name) || (hasWatchApp && name == PlatformWatchos) {
			out = append(out, name)
		}
	}
	return out
}
