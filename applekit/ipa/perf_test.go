package ipa

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/zipnorm"
	"howett.net/plist"
)

func TestRefreshExpiryUpdatesFlags(t *testing.T) {
	now := time.Date(2_026, 12, 21, 12, 0, 0, 0, time.UTC)
	d := Details{
		CodeSign: CodeSignDetails{
			CertExpiresAt:    now.Add(-time.Hour).Format(time.RFC3339),
			CertExpired:      false,
			ProfileExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
			ProfileExpired:   true,
		},
	}
	d.RefreshExpiry(now)
	if !d.CodeSign.CertExpired {
		t.Fatal("expected CertExpired=true for past cert expiry")
	}
	if d.CodeSign.ProfileExpired {
		t.Fatal("expected ProfileExpired=false for future profile expiry")
	}
}

func TestRepackIpaWithHashMatchesOutputFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.ipa")
	dst := filepath.Join(dir, "dst.ipa")
	macho := testThinMacho(0, testCodeDirectory("com.example.hash", "TEAM", false), nil)
	writeFixtureZip(t, src, map[string][]byte{
		"Payload/App.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.hash</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`),
		"Payload/App.app/App":        macho,
		"iTunesMetadata.plist":       []byte(`<plist><dict><key>appleId</key><string>user@example.com</string><key>itemName</key><string>App</string></dict></plist>`),
	})

	res, err := RepackIpaWithHash(context.Background(), src, dst, RepackOptions{
		CleanMetadata: true,
		NormalizeZip:  true,
	})
	if err != nil {
		t.Fatalf("RepackIpaWithHash: %v", err)
	}
	if !res.Changed {
		t.Fatal("expected Changed=true")
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	wantSha := hex.EncodeToString(sum[:])
	if res.Sha256 != wantSha || res.Size != int64(len(raw)) {
		t.Fatalf("got (sha=%s, size=%d), want (sha=%s, size=%d)", res.Sha256, res.Size, wantSha, len(raw))
	}
}

func TestIsTailZipEntryAndVerifyMainPortableRecipe(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "main.ipa")
	info := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.main</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>Main</string></dict></plist>`)
	macho := testThinMacho(0, testCodeDirectory("com.example.main", "TEAM", false), nil)
	badManifest, err := EncodePortableManifest([]PortableSinfRecipe{
		{
			SinfPath:  "Payload/Main.app/SC_Info/Main.sinf",
			InnerKey:  bytes.Repeat([]byte{1}, 16),
			InnerIviv: bytes.Repeat([]byte{2}, 16),
			Righ:      bytes.Repeat([]byte{3}, 64),
		},
		{
			SinfPath:  "Payload/Main.app/Frameworks/Extra.framework/SC_Info/Extra.sinf",
			InnerKey:  bytes.Repeat([]byte{4}, 16),
			InnerIviv: bytes.Repeat([]byte{5}, 16),
			Righ:      bytes.Repeat([]byte{6}, 64),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureZip(t, p, map[string][]byte{
		"Payload/Main.app/Info.plist": info,
		"Payload/Main.app/Main":       macho,
		PortableManifestFilename:      badManifest,
	})
	// VerifyMainPortableRecipe must handle unencrypted main app without error (returns None).
	details, err := InspectDetails(p)
	if err != nil {
		t.Fatal(err)
	}
	if status := details.VerifyMainPortableRecipe(p); status != FairPlayVerifyNone {
		t.Fatalf("VerifyMainPortableRecipe status = %q, want %q", status, FairPlayVerifyNone)
	}
	// A zero Details (as returned after SQLite cache round-trip with empty appPrefix)
	// must still select the main app recipe via IsMainAppSinfPath rather than the first extension.
	var zeroDetails Details
	if status := zeroDetails.VerifyMainPortableRecipe(p); status != FairPlayVerifyNone {
		t.Fatalf("zero Details VerifyMainPortableRecipe status = %q, want %q", status, FairPlayVerifyNone)
	}
	if status := details.VerifyPortableRecipes(p); status != FairPlayVerifyUnavailable {
		t.Fatalf("VerifyPortableRecipes status = %q, want %q (missing framework)", status, FairPlayVerifyUnavailable)
	}
	atTail, err := isTailZipEntry(p, PortableManifestFilename)
	if err != nil {
		t.Fatalf("isTailZipEntry: %v", err)
	}
	// writeFixtureZip sorts keys or iterates map; ensure details.PortableManifestAtTail agrees with isTailZipEntry.
	if details.PortableManifestAtTail != atTail {
		t.Fatalf("PortableManifestAtTail=%v != isTailZipEntry=%v", details.PortableManifestAtTail, atTail)
	}
}

func TestIsMainAppSinfPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"Payload/App.app/SC_Info/App.sinf", true},
		{"Payload/My App.app/SC_Info/MainExec.sinf", true},
		{"Payload/App.app/PlugIns/Widget.appex/SC_Info/Widget.sinf", false},
		{"Payload/App.app/Frameworks/Lib.framework/SC_Info/Lib.sinf", false},
		{"Payload/App.app/Watch/WatchApp.app/SC_Info/WatchApp.sinf", false},
		{"Payload/App.app/AppClips/Clip.app/SC_Info/Clip.sinf", false},
		{"SC_Info/App.sinf", false},
		{"Payload/App.app/App.plist", false},
	}
	for _, tc := range cases {
		if got := IsMainAppSinfPath(tc.path); got != tc.want {
			t.Errorf("IsMainAppSinfPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDetailsCloneDeepCopiesSlicesAndClearsProbe(t *testing.T) {
	itemMatch := true
	vendorMatch := false
	orig := Details{
		Platforms:         []string{"iPhoneOS"},
		ManifestSinfPaths: []string{"Payload/App.app/SC_Info/App.sinf"},
		Sinfs: []SinfDetails{{
			Path:        "Payload/App.app/SC_Info/App.sinf",
			Righ:        []SinfRightField{{Tag: "veID", ValueDec: 1}},
			ItemMatch:   &itemMatch,
			VendorMatch: &vendorMatch,
			Raw:         []byte{1, 2, 3},
		}},
		appPrefix: "Payload/App.app/",
		mainProbe: &machoVerifyProbe{cryptId: 1},
	}

	cloned := orig.Clone()
	if cloned.appPrefix != "" || cloned.mainProbe != nil {
		t.Fatalf("expected clone to clear unexported probe state, got prefix=%q probe=%v", cloned.appPrefix, cloned.mainProbe)
	}
	cloned.Platforms[0] = "WatchOS"
	cloned.ManifestSinfPaths[0] = "changed"
	cloned.Sinfs[0].Righ[0].ValueDec = 99
	cloned.Sinfs[0].Raw[0] = 9
	*cloned.Sinfs[0].ItemMatch = false
	*cloned.Sinfs[0].VendorMatch = true

	if orig.Platforms[0] != "iPhoneOS" || orig.ManifestSinfPaths[0] != "Payload/App.app/SC_Info/App.sinf" ||
		orig.Sinfs[0].Righ[0].ValueDec != 1 || orig.Sinfs[0].Raw[0] != 1 || !*orig.Sinfs[0].ItemMatch || *orig.Sinfs[0].VendorMatch {
		t.Fatalf("mutating clone affected original: %+v", orig)
	}
}

func TestRepackTailInPlaceNormalizesTailManifest(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tail.ipa")
	info := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.tail</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`)
	macho := testThinMacho(0, testCodeDirectory("com.example.tail", "TEAM", false), nil)
	manifest, err := EncodePortableManifest([]PortableSinfRecipe{{
		SinfPath:  "Payload/App.app/SC_Info/App.sinf",
		InnerKey:  bytes.Repeat([]byte{1}, 16),
		InnerIviv: bytes.Repeat([]byte{2}, 16),
		Righ:      bytes.Repeat([]byte{3}, 64),
	}})
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	modTime := time.Date(2_026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := zipnorm.WriteFile(zw, "Payload/App.app/Info.plist", info, zip.Deflate, modTime); err != nil {
		t.Fatal(err)
	}
	if err := zipnorm.WriteFile(zw, "Payload/App.app/App", macho, zip.Deflate, modTime); err != nil {
		t.Fatal(err)
	}
	// Simulate pre-normalization Stored entry written with a trailing Data Descriptor.
	w, err := zw.CreateHeader(&zip.FileHeader{Name: PortableManifestFilename, Method: zip.Store, Modified: modTime})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	beforeStat, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if needs, err := NeedsZipNormalization(p); err != nil || !needs {
		t.Fatalf("expected NeedsZipNormalization=true before repack, got (%v, %v)", needs, err)
	}

	changed, err := RepackIpa(context.Background(), p, p, RepackOptions{NormalizeZip: true, AllowInPlace: true})
	if err != nil {
		t.Fatalf("RepackIpa: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	afterStat, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(beforeStat, afterStat) {
		t.Fatal("expected tail normalization to update file in place")
	}
	if needs, err := NeedsZipNormalization(p); err != nil || needs {
		t.Fatalf("expected NeedsZipNormalization=false after repack, got (%v, %v)", needs, err)
	}
	if atTail, err := isTailZipEntry(p, PortableManifestFilename); err != nil || !atTail {
		t.Fatalf("expected manifest at tail after repack, got (%v, %v)", atTail, err)
	}
	pm, err := ReadPortableManifest(p)
	if err != nil {
		t.Fatalf("ReadPortableManifest: %v", err)
	}
	pm.Clear()
}

func writeNormalizedIpa(t *testing.T, path string, entries []struct {
	name   string
	body   []byte
	method uint16
}) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	modTime := time.Date(2_026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, e := range entries {
		if err := zipnorm.WriteFile(zw, e.name, e.body, e.method, modTime); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTvosMetadataFixInspectionAndRepack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tvInfo := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.tv</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string><key>CFBundleSupportedPlatforms</key><array><string>AppleTVOS</string></array><key>UIDeviceFamily</key><array><integer>3</integer></array></dict></plist>`)
	iosInfo := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.ios</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array><key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array></dict></plist>`)
	tvMacho := testThinMacho(0, testCodeDirectory("com.example.tv", "TEAM", false), nil)
	iosMacho := testThinMacho(0, testCodeDirectory("com.example.ios", "TEAM", false), nil)

	metaFields := map[string]any{
		"itemId":                     int64(777),
		"appleId":                    "owner@example.com",
		"softwareSupportedDeviceIds": []any{int64(9), int64(13)},
	}
	xmlMeta, err := plist.Marshal(metaFields, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	binMeta, err := plist.Marshal(metaFields, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	cleanMeta, err := plist.Marshal(map[string]any{"itemId": int64(777)}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := EncodePortableManifest([]PortableSinfRecipe{{
		SinfPath:  "Payload/App.app/SC_Info/App.sinf",
		InnerKey:  bytes.Repeat([]byte{1}, 16),
		InnerIviv: bytes.Repeat([]byte{2}, 16),
		Righ:      bytes.Repeat([]byte{3}, 64),
	}})
	if err != nil {
		t.Fatal(err)
	}

	// XML and binary plists on tvOS are detected and fixed; corrupt plist is soft-skipped.
	for _, tc := range []struct {
		name      string
		info      []byte
		macho     []byte
		meta      []byte
		wantNeeds bool
	}{
		{"tvos-xml", tvInfo, tvMacho, xmlMeta, true},
		{"tvos-bin", tvInfo, tvMacho, binMeta, true},
		{"tvos-clean", tvInfo, tvMacho, cleanMeta, false},
		{"tvos-corrupt", tvInfo, tvMacho, []byte("not-a-plist"), false},
		{"ios-with-key", iosInfo, iosMacho, xmlMeta, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".ipa")
			writeNormalizedIpa(t, p, []struct {
				name   string
				body   []byte
				method uint16
			}{
				{"Payload/App.app/Info.plist", tc.info, zip.Deflate},
				{"Payload/App.app/App", tc.macho, zip.Deflate},
				{"iTunesMetadata.plist", tc.meta, zip.Deflate},
			})
			d, err := InspectDetails(p)
			if err != nil {
				t.Fatalf("InspectDetails: %v", err)
			}
			if d.NeedsTvosMetadataFix != tc.wantNeeds {
				t.Fatalf("Details.NeedsTvosMetadataFix = %v, want %v", d.NeedsTvosMetadataFix, tc.wantNeeds)
			}
			needPkg, err := NeedsPackageNormalization(p)
			if err != nil || needPkg != tc.wantNeeds {
				t.Fatalf("NeedsPackageNormalization = (%v, %v), want (%v, nil)", needPkg, err, tc.wantNeeds)
			}
			if tc.name == "ios-with-key" {
				orig, _ := os.ReadFile(p)
				changed, err := RepackIpa(ctx, p, p, RepackOptions{NormalizeZip: true, AllowInPlace: true})
				if err != nil || changed {
					t.Fatalf("iOS RepackIpa = (%v, %v), want (false, nil)", changed, err)
				}
				after, _ := os.ReadFile(p)
				if !bytes.Equal(orig, after) {
					t.Fatal("iOS IPA bytes changed")
				}
			}
			if tc.name == "tvos-corrupt" {
				changed, err := RepackIpa(ctx, p, p, RepackOptions{NormalizeZip: true, AllowInPlace: true})
				if err != nil || changed {
					t.Fatalf("corrupt tvOS RepackIpa (soft) = (%v, %v), want (false, nil)", changed, err)
				}
				if _, err := RepackIpa(ctx, p, p, RepackOptions{CleanMetadata: true, NormalizeZip: true}); err == nil {
					t.Fatal("expected error for corrupt plist with CleanMetadata: true")
				}
			}
		})
	}

	// Tail-in-place repack on normalized tvOS IPA with iTunesMetadata.plist + AppleseumManifest.json.
	tailPath := filepath.Join(dir, "tvos-tail.ipa")
	writeNormalizedIpa(t, tailPath, []struct {
		name   string
		body   []byte
		method uint16
	}{
		{"Payload/App.app/Info.plist", tvInfo, zip.Deflate},
		{"Payload/App.app/App", tvMacho, zip.Deflate},
		{"iTunesMetadata.plist", xmlMeta, zip.Deflate},
		{PortableManifestFilename, manifest, zip.Store},
	})
	beforeStat, err := os.Stat(tailPath)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := RepackIpa(ctx, tailPath, tailPath, RepackOptions{
		NormalizeZip: true,
		AllowInPlace: true,
	})
	if err != nil || !changed {
		t.Fatalf("tvOS tail RepackIpa = (%v, %v), want (true, nil)", changed, err)
	}
	afterStat, err := os.Stat(tailPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(beforeStat, afterStat) {
		t.Fatal("expected tvOS metadata strip to run in place via repackTailInPlace")
	}
	if needPkg, err := NeedsPackageNormalization(tailPath); err != nil || needPkg {
		t.Fatalf("NeedsPackageNormalization after fix = (%v, %v), want (false, nil)", needPkg, err)
	}
	if atTail, err := isTailZipEntry(tailPath, PortableManifestFilename); err != nil || !atTail {
		t.Fatalf("expected portable manifest at tail, got (%v, %v)", atTail, err)
	}
	// Verify account key was preserved (CleanMetadata: false) and softwareSupportedDeviceIds was removed.
	zr, err := zip.OpenReader(tailPath)
	if err != nil {
		t.Fatal(err)
	}
	var gotMeta map[string]any
	for _, f := range zr.File {
		if f.Name == "iTunesMetadata.plist" {
			raw, err := readZipBytes(f, maxItunesMetadataBytes)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := plist.Unmarshal(raw, &gotMeta); err != nil {
				t.Fatal(err)
			}
		}
	}
	zr.Close()
	if _, exists := gotMeta["softwareSupportedDeviceIds"]; exists {
		t.Fatalf("softwareSupportedDeviceIds was not removed: %#v", gotMeta)
	}
	if gotMeta["appleId"] != "owner@example.com" || gotMeta["itemId"] != uint64(777) {
		t.Fatalf("expected account and item keys preserved, got %#v", gotMeta)
	}
	ov, err := OpenSinfOverlay(tailPath, map[string][]byte{"Payload/App.app/SC_Info/App.sinf": []byte("sinf-data")})
	if err != nil {
		t.Fatalf("OpenSinfOverlay failed after tvOS tail repack: %v", err)
	}
	ov.Close()
}
