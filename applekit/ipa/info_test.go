package ipa_test

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/ipa"
	"howett.net/plist"
)

func TestInspectIpaMainBundle(t *testing.T) {
	for _, display := range []string{"", "Display &amp; Name"} {
		t.Run(display, func(t *testing.T) {
			path := writeIpa(t, []ipaEntry{
				{"Payload/Main.app/PlugIns/Nested.app/Info.plist", `<plist><dict><key>CFBundleIdentifier</key><string>test.example.nested</string><key>CFBundleVersion</key><string>99</string></dict></plist>`},
				{"Payload/Main.app/Info.plist", `<plist><dict><key>CFBundleIdentifier</key><string>test.example.main</string><key>CFBundleVersion</key><string>42</string><key>CFBundleName</key><string>Fallback</string><key>CFBundleDisplayName</key><string>` + display + `</string></dict></plist>`},
			})
			got, err := ipa.Inspect(path)
			if err != nil {
				t.Fatal(err)
			}
			name := "Fallback"
			if display != "" {
				name = "Display & Name"
			}
			if got != (ipa.Metadata{Bundle: "test.example.main", Version: "42", Name: name, DisplayVersion: "42"}) {
				t.Fatalf("wrong app metadata: %+v", got)
			}
		})
	}
}

func TestInspectIpaSeparatesDisplayVersionAndBuild(t *testing.T) {
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		for _, short := range []string{"1.4.1", ""} {
			info := map[string]string{"CFBundleIdentifier": "test.example.main", "CFBundleVersion": "2", "MinimumOSVersion": "17.5"}
			if short != "" {
				info["CFBundleShortVersionString"] = short
			}
			body, err := plist.Marshal(info, format)
			if err != nil {
				t.Fatal(err)
			}
			path := writeIpa(t, []ipaEntry{{"Payload/Main.app/Info.plist", string(body)}})
			got, err := ipa.Inspect(path)
			if err != nil {
				t.Fatal(err)
			}
			want := short
			if want == "" {
				want = "2"
			}
			if got.Version != "2" || got.DisplayVersion != want || got.MinimumOs != "17.5" {
				t.Fatalf("format=%d: build or display version lost: %+v", format, got)
			}
		}
	}
}

func TestInspectIpaRejectsInvalidMetadata(t *testing.T) {
	for name, entries := range map[string][]ipaEntry{
		"missing":      nil,
		"malformed":    {{"Payload/Main.app/Info.plist", "not a plist"}},
		"incomplete":   {{"Payload/Main.app/Info.plist", "<plist><dict/></plist>"}},
		"oversized":    {{"Payload/Main.app/Info.plist", strings.Repeat("x", 1_048_577)}},
		"empty bundle": {{"Payload/.app/Info.plist", `<plist><dict><key>CFBundleIdentifier</key><string>test.empty</string><key>CFBundleVersion</key><string>1</string></dict></plist>`}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ipa.Inspect(writeIpa(t, entries)); err == nil {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
}

type ipaEntry struct{ name, body string }

func writeIpa(t *testing.T, entries []ipaEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic.ipa")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	archive := zip.NewWriter(file)
	for _, entry := range entries {
		w, err := archive.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInspectExtractsReleaseTimePriorityAndVersionId(t *testing.T) {
	infoPlist := `<plist><dict><key>CFBundleIdentifier</key><string>test.example.main</string><key>CFBundleVersion</key><string>42</string><key>CFBundleShortVersionString</key><string>1.2.3</string><key>CFBundleExecutable</key><string>MainExec</string></dict></plist>`
	itunesMeta := `<plist><dict><key>softwareVersionExternalIdentifier</key><integer>894866021</integer></dict></plist>`
	tCodeRes := time.Date(2_025, 11, 10, 14, 30, 0, 0, time.UTC)
	tExec := time.Date(2_025, 11, 9, 12, 0, 0, 0, time.UTC)
	tInfo := time.Date(2_025, 11, 8, 10, 0, 0, 0, time.UTC)
	tPreAppStore := time.Date(1_980, 1, 1, 0, 0, 0, 0, time.UTC)

	writeTimed := func(entries []struct {
		name, body string
		mod        time.Time
	}) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "timed.ipa")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		z := zip.NewWriter(f)
		for _, e := range entries {
			h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: e.mod}
			w, err := z.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}

	got, err := ipa.Inspect(writeTimed([]struct {
		name, body string
		mod        time.Time
	}{
		{"Payload/Main.app/Info.plist", infoPlist, tInfo},
		{"Payload/Main.app/MainExec", "bin", tExec},
		{"Payload/Main.app/_CodeSignature/CodeResources", "cr", tCodeRes},
		{"iTunesMetadata.plist", itunesMeta, tInfo},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.VersionId != "894866021" || got.ReleasedAt != "2025-11-10T14:30:00Z" {
		t.Fatalf("unexpected metadata: %+v", got)
	}

	// Fallback to executable, then Info.plist; ignore pre-2008 dates.
	gotExec, err := ipa.Inspect(writeTimed([]struct {
		name, body string
		mod        time.Time
	}{
		{"Payload/Main.app/Info.plist", infoPlist, tInfo},
		{"Payload/Main.app/MainExec", "bin", tExec},
		{"Payload/Main.app/_CodeSignature/CodeResources", "cr", tPreAppStore},
	}))
	if err != nil || gotExec.ReleasedAt != "2025-11-09T12:00:00Z" {
		t.Fatalf("exec fallback failed: %+v err=%v", gotExec, err)
	}

	gotPre, err := ipa.Inspect(writeTimed([]struct {
		name, body string
		mod        time.Time
	}{
		{"Payload/Main.app/Info.plist", infoPlist, tPreAppStore},
	}))
	if err != nil || gotPre.ReleasedAt != "" {
		t.Fatalf("pre-AppStore timestamp was not ignored: %+v err=%v", gotPre, err)
	}
}

func TestInspectPrefersItunesMetadataItemName(t *testing.T) {
	infoPlist := `<plist><dict><key>CFBundleIdentifier</key><string>ru.tcsbank.TCSSME</string><key>CFBundleVersion</key><string>76717</string><key>CFBundleShortVersionString</key><string>2.84</string><key>CFBundleDisplayName</key><string>TCSSME</string></dict></plist>`

	itemIpa := writeIpa(t, []ipaEntry{
		{"Payload/Main.app/Info.plist", infoPlist},
		{"iTunesMetadata.plist", `<plist><dict><key>itemName</key><string>Tinkoff Business</string><key>playlistName</key><string>Playlist Fallback</string></dict></plist>`},
	})
	got, err := ipa.Inspect(itemIpa)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Tinkoff Business" {
		t.Fatalf("expected itemName to win, got %q", got.Name)
	}

	playlistIpa := writeIpa(t, []ipaEntry{
		{"Payload/Main.app/Info.plist", infoPlist},
		{"iTunesMetadata.plist", `<plist><dict><key>playlistName</key><string>Playlist Store Name</string></dict></plist>`},
	})
	gotPlaylist, err := ipa.Inspect(playlistIpa)
	if err != nil {
		t.Fatal(err)
	}
	if gotPlaylist.Name != "Playlist Store Name" {
		t.Fatalf("expected playlistName fallback to win, got %q", gotPlaylist.Name)
	}
}
