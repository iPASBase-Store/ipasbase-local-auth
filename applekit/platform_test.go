package applekit

import (
	"slices"
	"strings"
	"testing"
)

func TestPlatformCatalogAndCompatibility(t *testing.T) {
	models, versions := DeviceModels(), MacOsVersions()
	seen := map[string]bool{}
	for i, model := range models {
		if seen[model.Id] || i > 0 && models[i-1].Year < model.Year || model.MinOs < 15 {
			t.Fatal("invalid model catalog", model)
		}
		seen[model.Id] = true
	}
	for _, id := range []string{"MacBookPro15,1", "MacBookPro16,4", "MacBookAir9,1", "Mac17,3", "Mac17,5", "Mac17,9", "Mac18,1", "Mac17,10", "Mac17,13"} {
		if !seen[id] {
			t.Fatal("supported notebook missing", id)
		}
	}
	for _, id := range []string{"MacBookAir8,2", "MacBookPro14,3", "MacBook10,1"} {
		if seen[id] {
			t.Fatal("unsupported notebook offered", id)
		}
	}
	for i := 1; i < len(versions); i++ {
		if slices.Compare(versionParts(versions[i-1].Version), versionParts(versions[i].Version)) <= 0 {
			t.Fatal("versions not newest first")
		}
	}
	for _, tc := range []struct {
		model, version string
		valid          bool
	}{
		{"MacBookAir9,1", "15.7", true}, {"MacBookAir9,1", "26.5", false},
		{"Mac17,3", "15.7", false}, {"Mac17,3", "26.5", true},
		{"Mac18,1", "26.7.5", false}, {"Mac18,1", "27.3.1", true},
		{"Mac17,11", "26.7.5", false}, {"Mac17,11", "27.3.1", true},
		{"MacBookPro16,4", "27.2", false}, {"MacBookPro18,1", "27.2", true},
		{"MacBookPro18,1\r\nInjected: true", "26.5", false},
		{"MacBookPro18,1", "99.9", false},
	} {
		d := DefDeviceSettings()
		d.Model, d.OsVersion = tc.model, tc.version
		if (d.validate() == nil) != tc.valid {
			t.Fatal("wrong compatibility decision", tc)
		}
	}
	wantDarwin := map[string]string{
		"27.3.1": "27.3.0",
		"27.2":   "27.2.0",
		"27.0.1": "27.0.0",
		"26.5":   "25.5.0",
		"15.8.5": "24.6.0",
	}
	for _, v := range versions {
		if v.Darwin == "" {
			t.Fatalf("version %s has empty Darwin", v.Version)
		}
		if want, ok := wantDarwin[v.Version]; ok {
			if v.Darwin != want {
				t.Fatalf("version %s has Darwin %q, want %q", v.Version, v.Darwin, want)
			}
			delete(wantDarwin, v.Version)
		}
		d := DefDeviceSettings()
		d.Model, d.OsVersion = "MacBookPro18,1", v.Version
		p, err := d.platform()
		if err != nil {
			t.Fatalf("platform(%s): %v", v.Version, err)
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("platform(%s).Validate(): %v", v.Version, err)
		}
		if p.Darwin != v.Darwin || p.DarwinVersion() != v.Darwin {
			t.Fatalf("platform(%s) Darwin = %q / DarwinVersion = %q, want %q", v.Version, p.Darwin, p.DarwinVersion(), v.Darwin)
		}
	}
	if len(wantDarwin) != 0 {
		t.Fatalf("missing regression macOS versions: %v", wantDarwin)
	}
	models[0].Name = "changed"
	versions[0].Build = "changed"
	versions[0].Darwin = "changed"
	if strings.Contains(DeviceModels()[0].Name, "changed") || MacOsVersions()[0].Build == "changed" || MacOsVersions()[0].Darwin == "changed" {
		t.Fatal("caller mutated shared catalog")
	}
}
