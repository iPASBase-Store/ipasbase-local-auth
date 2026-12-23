package ipa

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/fairplay"
	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"howett.net/plist"
)

func TestInspectDetailsSyntheticAppStoreAndSinfs(t *testing.T) {
	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	interKey, interCert := testIntermediateCert(t, "Apple iPhone Certification Authority", rootKey, rootCert)
	leafKey, leafCert := testLeafCert(t, "Apple iPhone OS Application Signing", interKey, interCert)

	cdPrimary := testCodeDirectory("com.example.app", "TEAM123456", true)
	cms := testSignedDataBer(t, cdPrimary, leafKey, leafCert, interCert, true)
	macho := testThinMacho(1, cdPrimary, cms)

	sinfBytes := testSinfFixture(0x12345678, 5, "buyer@example.com", 123_456_789, 42_000, 999, false, true)
	manifestPlist := `<plist version="1.0"><dict><key>SinfPaths</key><array><string>SC_Info/App.sinf</string></array><key>SinfReplicationPaths</key><array><string>Frameworks/Lib.framework/SC_Info/Lib.sinf</string></array></dict></plist>`
	itunesMeta, err := plist.Marshal(map[string]any{
		"itemId":     int64(123_456_789),
		"itemName":   "Storefront Example App",
		"vendorId":   int64(42_000),
		"artistId":   int64(123_456),
		"artistName": "Example Developer",
		"appleId":    "buyer@example.com",
	}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	ipaPath := filepath.Join(t.TempDir(), "appstore.ipa")
	writeFixtureZip(t, ipaPath, map[string][]byte{
		"Payload/App.app/Info.plist":                   []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.app</string><key>CFBundleVersion</key><string>100</string><key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleExecutable</key><string>App</string><key>CFBundleName</key><string>Example App</string></dict></plist>`),
		"Payload/App.app/App":                          macho,
		"Payload/App.app/_CodeSignature/CodeResources": []byte(`<plist><dict></dict></plist>`),
		"Payload/App.app/SC_Info/Manifest.plist":       []byte(manifestPlist),
		"Payload/App.app/SC_Info/App.sinf":             sinfBytes,
		"iTunesMetadata.plist":                         itunesMeta,
	})

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	details, err := inspectDetailsWithRoots(ipaPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if details.CodeSign.Status != CodeSignAppleAppStore {
		t.Fatalf("got code sign status %q, want %q", details.CodeSign.Status, CodeSignAppleAppStore)
	}
	if details.CodeSign.CryptId != 1 || !details.CodeSign.HasPreEncryptHashes || !details.CodeSign.HasCodeResources {
		t.Fatalf("unexpected code sign metadata: %+v", details.CodeSign)
	}
	if details.CodeSign.TeamId != "TEAM123456" || details.CodeSign.Identifier != "com.example.app" {
		t.Fatalf("unexpected identifier/team: %+v", details.CodeSign)
	}
	if details.MetadataPrivacy != MetadataAccount {
		t.Fatalf("got metadata privacy %q, want %q", details.MetadataPrivacy, MetadataAccount)
	}
	if details.ItemId != 123_456_789 {
		t.Fatalf("got ItemId %d, want 123456789", details.ItemId)
	}
	if details.ItemName != "Storefront Example App" {
		t.Fatalf("got ItemName %q, want %q", details.ItemName, "Storefront Example App")
	}
	wantCdSum := sha256.Sum256(cdPrimary)
	if wantCdHash := hex.EncodeToString(wantCdSum[:20]); details.CodeSign.CdHash != wantCdHash {
		t.Fatalf("got CdHash %q, want %q", details.CodeSign.CdHash, wantCdHash)
	}
	if details.ArtistName != "Example Developer" || details.ArtistId != 123_456 || details.ArtistUrl() != "https://apps.apple.com/developer/id123456" {
		t.Fatalf("unexpected developer metadata: name=%q id=%d url=%q", details.ArtistName, details.ArtistId, details.ArtistUrl())
	}
	if details.ManifestReplicationCount != 1 || len(details.ManifestSinfPaths) != 1 || details.ManifestSinfPaths[0] != "Payload/App.app/SC_Info/App.sinf" {
		t.Fatalf("unexpected SC_Info manifest info: %+v", details)
	}
	if len(details.Sinfs) != 1 {
		t.Fatalf("expected 1 sinf, got %d", len(details.Sinfs))
	}
	sinf := details.Sinfs[0]
	if sinf.Size != 1_048 || sinf.Format != "game" || sinf.Scheme != "itun" || sinf.UserHex != "12345678" || sinf.KeyId != 5 || sinf.Name != "buyer@example.com" {
		t.Fatalf("unexpected parsed SINF: %+v", sinf)
	}
	if sinf.SignZero || sinf.Synthetic {
		t.Fatalf("expected bound non-zero sign SINF, got signZero=%v synthetic=%v", sinf.SignZero, sinf.Synthetic)
	}
	if sinf.ItemMatch == nil || !*sinf.ItemMatch || sinf.VendorMatch == nil || !*sinf.VendorMatch {
		t.Fatalf("expected item and vendor match, got item=%v vendor=%v", sinf.ItemMatch, sinf.VendorMatch)
	}
	if len(sinf.Righ) != 11 || sinf.Righ[10].Tag != "0x7f112233" || sinf.Righ[10].Known {
		t.Fatalf("expected 11th hex-formatted righ field, got %+v", sinf.Righ)
	}
}

func TestInspectDetailsCodeSignVariantsAndPortableManifest(t *testing.T) {
	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	devLeafKey, devLeafCert := testLeafCert(t, "Apple Development: Test Developer", rootKey, rootCert)
	cd := testCodeDirectory("com.example.portable", "DEVTEAM999", false)
	cms := testSignedDataBer(t, cd, devLeafKey, devLeafCert, nil, false)
	fatMacho := testFatArm64Macho(1, cd, cms)

	portableDoc, err := json.Marshal(PortableManifest{
		Version: 1,
		Sinfs: []PortableSinfRecipe{{
			SinfPath:  "Payload/Portable.app/SC_Info/Portable.sinf",
			InnerKey:  bytes.Repeat([]byte{0x11}, 16),
			InnerIviv: bytes.Repeat([]byte{0x22}, 16),
			Righ:      make([]byte, 80),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	catalogMeta, err := plist.Marshal(map[string]any{"itemId": int64(555)}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	ipaPath := filepath.Join(t.TempDir(), "portable.ipa")
	writeFixtureZip(t, ipaPath, map[string][]byte{
		"Payload/Portable.app/Info.plist":               []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.portable</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>Portable</string></dict></plist>`),
		"Payload/Portable.app/Portable":                 fatMacho,
		"Payload/Portable.app/embedded.mobileprovision": []byte("profile"),
		"iTunesMetadata.plist":                          catalogMeta,
		PortableManifestFilename:                        portableDoc,
	})

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	details, err := inspectDetailsWithRoots(ipaPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if details.CodeSign.Status != CodeSignAppleDeveloper || !details.CodeSign.HasProvisioningProfile {
		t.Fatalf("got %+v, want apple_developer with profile", details.CodeSign)
	}
	if details.MetadataPrivacy != MetadataCatalog || details.PortableManifest != PortableValid || details.PortableRecipeCount != 1 {
		t.Fatalf("unexpected portable/catalog state: %+v", details)
	}

	// Self-signed without Apple root.
	otherPool := x509.NewCertPool()
	selfDetails, err := inspectDetailsWithRoots(ipaPath, otherPool)
	if err != nil {
		t.Fatal(err)
	}
	if selfDetails.CodeSign.Status != CodeSignSelfSigned {
		t.Fatalf("got %q without Apple root, want self_signed", selfDetails.CodeSign.Status)
	}

	// Tamper CodeDirectory without updating CMS -> invalid.
	tamperedCd := bytes.Clone(cd)
	tamperedCd[len(tamperedCd)-1] ^= 0xff
	tamperedPath := filepath.Join(t.TempDir(), "tampered.ipa")
	writeFixtureZip(t, tamperedPath, map[string][]byte{
		"Payload/Portable.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.portable</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>Portable</string></dict></plist>`),
		"Payload/Portable.app/Portable":   testThinMacho(0, tamperedCd, cms),
	})
	tampered, err := inspectDetailsWithRoots(tamperedPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if tampered.CodeSign.Status != CodeSignInvalid {
		t.Fatalf("expected tampered CodeDirectory to yield invalid, got %q", tampered.CodeSign.Status)
	}

	// Ad-hoc (empty CMS) & Unsigned.
	adhocPath := filepath.Join(t.TempDir(), "adhoc.ipa")
	writeFixtureZip(t, adhocPath, map[string][]byte{
		"Payload/Portable.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.portable</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>Portable</string></dict></plist>`),
		"Payload/Portable.app/Portable":   testThinMacho(0, cd, []byte{}),
	})
	adhoc, err := inspectDetailsWithRoots(adhocPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if adhoc.CodeSign.Status != CodeSignSelfSigned {
		t.Fatalf("expected ad-hoc empty CMS to yield self_signed, got %q", adhoc.CodeSign.Status)
	}

	unsignedPath := filepath.Join(t.TempDir(), "unsigned.ipa")
	writeFixtureZip(t, unsignedPath, map[string][]byte{
		"Payload/Portable.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.portable</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>Portable</string></dict></plist>`),
		"Payload/Portable.app/Portable":   testThinMacho(0, nil, nil),
	})
	unsigned, err := inspectDetailsWithRoots(unsignedPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if unsigned.CodeSign.Status != CodeSignUnsigned {
		t.Fatalf("expected unsigned Mach-O to yield unsigned, got %q", unsigned.CodeSign.Status)
	}
}

func TestInspectDetailsSyntheticZeroSignSinf(t *testing.T) {
	sinfBytes := testSinfFixture(0x55667788, 5, "Appleseum", 111, 222, 0, true, false)
	detail, err := parseSinfDetails("Payload/Example.app/SC_Info/Example.sinf", sinfBytes, 111, 222)
	if err != nil {
		t.Fatal(err)
	}
	if !detail.SignZero || !detail.Synthetic || detail.Size != 1_032 || detail.Name != "Appleseum" {
		t.Fatalf("unexpected synthetic sinf details: %+v", detail)
	}
}

func TestVerifyFairPlayKeyAndCodeDirectoryIntegrity(t *testing.T) {
	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	interKey, interCert := testIntermediateCert(t, "Apple iPhone Certification Authority", rootKey, rootCert)
	leafKey, leafCert := testLeafCert(t, "Apple iPhone OS Application Signing", interKey, interCert)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	infoPlist := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.verify</string><key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`)
	codeRes := []byte(`<plist><dict><key>files2</key><dict></dict></dict></plist>`)

	innerKey := [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01}
	rec1 := testSupRecord(1, 0x10)
	rec2 := testSupRecord(2, 0x20)
	plain1 := bytes.Repeat([]byte{0x41}, fairplay.PageSize)
	plain2 := bytes.Repeat([]byte{0x42}, fairplay.PageSize)

	for _, tc := range []struct {
		name     string
		fatSlice bool
		supExt   string
		supVer   byte
	}{
		{name: "v5_supf_thin", fatSlice: false, supExt: ".v5.supf", supVer: 0x05},
		{name: "v3_supf_fat", fatSlice: true, supExt: ".supf", supVer: 0x03},
		{name: "v4_supp_thin", fatSlice: false, supExt: ".v4.supp", supVer: 0x04},
		{name: "v1_supp_fat", fatSlice: true, supExt: ".supp", supVer: 0x01},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sliceOffset := uint32(0)
			if tc.fatSlice {
				sliceOffset = fairplay.PageSize
			}
			absBase := sliceOffset / fairplay.PageSize
			enc1, err := fairplay.EncryptPage(innerKey, rec1.Wrapped, rec1.Iv, absBase+1, plain1)
			if err != nil {
				t.Fatal(err)
			}
			enc2, err := fairplay.EncryptPage(innerKey, rec2.Wrapped, rec2.Iv, absBase+2, plain2)
			if err != nil {
				t.Fatal(err)
			}

			thinMacho := buildSignedVerifyMacho(t, "com.example.verify", "TEAMVERIFY", leafKey, leafCert, interCert, infoPlist, codeRes, enc1, enc2, plain1, plain2, true)
			machoBytes := thinMacho
			if tc.fatSlice {
				machoBytes = wrapFatArm64(thinMacho, sliceOffset)
			}

			var supBytes []byte
			switch tc.supExt {
			case ".v5.supf", ".supf":
				supBytes = buildFixtureSupf(tc.supVer, []testSupRec{rec1, rec2})
			case ".v4.supp", ".supp":
				recs := make([]testSupRec, int(absBase)+4)
				recs[int(absBase)+1] = rec1
				recs[int(absBase)+2] = rec2
				supBytes = buildFixtureSupp(tc.supVer, recs)
			}

			sinfPath := "Payload/App.app/SC_Info/App.sinf"
			entries := map[string][]byte{
				"Payload/App.app/Info.plist":                   infoPlist,
				"Payload/App.app/App":                          machoBytes,
				"Payload/App.app/_CodeSignature/CodeResources": codeRes,
				sinfPath: testSinfFixture(0x12345678, 5, "a@b.test", 1, 2, 0, false, false),
				"Payload/App.app/SC_Info/App" + tc.supExt: supBytes,
			}
			ipaPath := filepath.Join(t.TempDir(), tc.name+".ipa")
			writeFixtureZip(t, ipaPath, entries)

			details, err := inspectDetailsWithRoots(ipaPath, pool)
			if err != nil {
				t.Fatal(err)
			}
			if details.CodeSign.Status != CodeSignAppleAppStore || details.CodeSign.Integrity != CodeSignIntegrityValid {
				t.Fatalf("got status=%q integrity=%q, want appstore + valid", details.CodeSign.Status, details.CodeSign.Integrity)
			}
			if got := details.VerifyFairPlayKey(ipaPath, sinfPath, innerKey); got != FairPlayVerifyVerified {
				t.Fatalf("got FairPlay verify %q, want %q", got, FairPlayVerifyVerified)
			}

			badKey := innerKey
			badKey[0] ^= 0x01
			if got := details.VerifyFairPlayKey(ipaPath, sinfPath, badKey); got != FairPlayVerifyMismatch {
				t.Fatalf("got FairPlay verify with bad key %q, want %q", got, FairPlayVerifyMismatch)
			}
		})
	}

	// Test legacy (no preEncryptOffset), unavailable (no sup*), unencrypted, portable manifest, and integrity breaks.
	enc1, _ := fairplay.EncryptPage(innerKey, rec1.Wrapped, rec1.Iv, 1, plain1)
	enc2, _ := fairplay.EncryptPage(innerKey, rec2.Wrapped, rec2.Iv, 2, plain2)
	thinValid := buildSignedVerifyMacho(t, "com.example.verify", "TEAMVERIFY", leafKey, leafCert, interCert, infoPlist, codeRes, enc1, enc2, plain1, plain2, true)
	thinLegacy := buildSignedVerifyMacho(t, "com.example.verify", "TEAMVERIFY", leafKey, leafCert, interCert, infoPlist, codeRes, enc1, enc2, plain1, plain2, false)
	supV5 := buildFixtureSupf(0x05, []testSupRec{rec1, rec2})
	sinfPath := "Payload/App.app/SC_Info/App.sinf"

	legacyPath := filepath.Join(t.TempDir(), "legacy.ipa")
	writeFixtureZip(t, legacyPath, map[string][]byte{
		"Payload/App.app/Info.plist":                   infoPlist,
		"Payload/App.app/App":                          thinLegacy,
		"Payload/App.app/_CodeSignature/CodeResources": codeRes,
		sinfPath:                              testSinfFixture(0x12345678, 5, "a@b.test", 1, 2, 0, false, false),
		"Payload/App.app/SC_Info/App.v5.supf": supV5,
	})
	legacyDetails, err := inspectDetailsWithRoots(legacyPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got := legacyDetails.VerifyFairPlayKey(legacyPath, sinfPath, innerKey); got != FairPlayVerifyUnverifiableLegacy {
		t.Fatalf("legacy build got %q, want %q", got, FairPlayVerifyUnverifiableLegacy)
	}

	noSupPath := filepath.Join(t.TempDir(), "nosup.ipa")
	writeFixtureZip(t, noSupPath, map[string][]byte{
		"Payload/App.app/Info.plist":                   infoPlist,
		"Payload/App.app/App":                          thinValid,
		"Payload/App.app/_CodeSignature/CodeResources": codeRes,
		sinfPath: testSinfFixture(0x12345678, 5, "a@b.test", 1, 2, 0, false, false),
	})
	noSupDetails, err := inspectDetailsWithRoots(noSupPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got := noSupDetails.VerifyFairPlayKey(noSupPath, sinfPath, innerKey); got != FairPlayVerifyUnavailable {
		t.Fatalf("missing sup got %q, want %q", got, FairPlayVerifyUnavailable)
	}

	portableOk, _ := json.Marshal(PortableManifest{
		Version: 1,
		Sinfs: []PortableSinfRecipe{{
			SinfPath:  sinfPath,
			InnerKey:  innerKey[:],
			InnerIviv: bytes.Repeat([]byte{0x22}, 16),
			Righ:      make([]byte, 80),
		}},
	})
	portablePath := filepath.Join(t.TempDir(), "portable-verify.ipa")
	writeFixtureZip(t, portablePath, map[string][]byte{
		"Payload/App.app/Info.plist":                   infoPlist,
		"Payload/App.app/App":                          thinValid,
		"Payload/App.app/_CodeSignature/CodeResources": codeRes,
		"Payload/App.app/SC_Info/App.v5.supf":          supV5,
		PortableManifestFilename:                       portableOk,
	})
	portableDetails, err := inspectDetailsWithRoots(portablePath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got := portableDetails.VerifyPortableRecipes(portablePath); got != FairPlayVerifyVerified {
		t.Fatalf("portable verify got %q, want %q", got, FairPlayVerifyVerified)
	}

	// Simulate decrypted IPA keeping original App Store LC_CODE_SIGNATURE.
	tamperedExec := bytes.Clone(thinValid)
	tamperedExec[fairplay.PageSize+17] ^= 0xff
	execMismatchPath := filepath.Join(t.TempDir(), "decrypted.ipa")
	writeFixtureZip(t, execMismatchPath, map[string][]byte{
		"Payload/App.app/Info.plist":                   infoPlist,
		"Payload/App.app/App":                          tamperedExec,
		"Payload/App.app/_CodeSignature/CodeResources": codeRes,
	})
	execMismatch, err := inspectDetailsWithRoots(execMismatchPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if execMismatch.CodeSign.Status != CodeSignAppleAppStore || execMismatch.CodeSign.Integrity != CodeSignIntegrityExecutableMismatch {
		t.Fatalf("decrypted executable got status=%q integrity=%q", execMismatch.CodeSign.Status, execMismatch.CodeSign.Integrity)
	}

	// Tampered Info.plist -> metadata_mismatch; both -> mismatch.
	tamperedInfo := bytes.ReplaceAll(infoPlist, []byte(">1<"), []byte(">2<"))
	metaMismatchPath := filepath.Join(t.TempDir(), "meta-mismatch.ipa")
	writeFixtureZip(t, metaMismatchPath, map[string][]byte{
		"Payload/App.app/Info.plist":                   tamperedInfo,
		"Payload/App.app/App":                          thinValid,
		"Payload/App.app/_CodeSignature/CodeResources": codeRes,
	})
	metaMismatch, err := inspectDetailsWithRoots(metaMismatchPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if metaMismatch.CodeSign.Status != CodeSignAppleAppStore || metaMismatch.CodeSign.Integrity != CodeSignIntegrityMetadataMismatch {
		t.Fatalf("tampered Info.plist got status=%q integrity=%q", metaMismatch.CodeSign.Status, metaMismatch.CodeSign.Integrity)
	}

	bothMismatchPath := filepath.Join(t.TempDir(), "both-mismatch.ipa")
	writeFixtureZip(t, bothMismatchPath, map[string][]byte{
		"Payload/App.app/Info.plist":                   tamperedInfo,
		"Payload/App.app/App":                          tamperedExec,
		"Payload/App.app/_CodeSignature/CodeResources": codeRes,
	})
	bothMismatch, err := inspectDetailsWithRoots(bothMismatchPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if bothMismatch.CodeSign.Status != CodeSignAppleAppStore || bothMismatch.CodeSign.Integrity != CodeSignIntegrityMismatch {
		t.Fatalf("tampered exec+meta got status=%q integrity=%q", bothMismatch.CodeSign.Status, bothMismatch.CodeSign.Integrity)
	}
}

type testSupRec struct {
	Wrapped [16]byte
	Iv      [16]byte
}

func testSupRecord(seed, ivSeed byte) testSupRec {
	var rec testSupRec
	for i := range 16 {
		rec.Wrapped[i] = seed + byte(i)
		rec.Iv[i] = ivSeed + byte(i)
	}
	return rec
}

func buildFixtureSupf(ver byte, recs []testSupRec) []byte {
	var arch []byte
	arch = binary.BigEndian.AppendUint32(arch, cpuTypeArm64)
	arch = binary.BigEndian.AppendUint32(arch, 0)
	if ver == 0x03 {
		arch = append(arch, make([]byte, 20)...)
	}
	arch = binary.BigEndian.AppendUint32(arch, uint32(len(recs)))
	for _, r := range recs {
		arch = append(arch, r.Wrapped[:]...)
		arch = append(arch, r.Iv[:]...)
	}
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, uint32(len(arch)))
	body = append(body, arch...)
	out := []byte{ver, '5', '0', '7'}
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	return append(out, body...)
}

func buildFixtureSupp(ver byte, recs []testSupRec) []byte {
	out := []byte{ver, '5', '0', '7'}
	if ver == 0x01 {
		out = append(out, make([]byte, 20)...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(recs)))
	for _, r := range recs {
		out = append(out, r.Wrapped[:]...)
		out = append(out, r.Iv[:]...)
	}
	return out
}

func wrapFatArm64(thin []byte, offset uint32) []byte {
	fat := make([]byte, int(offset)+len(thin))
	binary.BigEndian.PutUint32(fat[0:4], fatMagic32)
	binary.BigEndian.PutUint32(fat[4:8], 1)
	binary.BigEndian.PutUint32(fat[8:12], cpuTypeArm64)
	binary.BigEndian.PutUint32(fat[16:20], offset)
	binary.BigEndian.PutUint32(fat[20:24], uint32(len(thin)))
	copy(fat[offset:], thin)
	return fat
}

func buildSignedVerifyMacho(t *testing.T, ident, team string, leafKey *rsa.PrivateKey, leaf, inter *x509.Certificate, infoPlist, codeRes, enc1, enc2, plain1, plain2 []byte, withPreEncrypt bool) []byte {
	const pageCount = 4
	t.Helper()
	sigOffset := pageCount * fairplay.PageSize

	// Build 4 pages of Mach-O before LC_CODE_SIGNATURE.
	body := make([]byte, sigOffset)
	copy(body[fairplay.PageSize:2*fairplay.PageSize], enc1)
	copy(body[2*fairplay.PageSize:3*fairplay.PageSize], enc2)
	copy(body[3*fairplay.PageSize:], bytes.Repeat([]byte{0x55}, fairplay.PageSize))

	encCmd := make([]byte, 24)
	binary.LittleEndian.PutUint32(encCmd[0:4], cmdEncryption64)
	binary.LittleEndian.PutUint32(encCmd[4:8], 24)
	binary.LittleEndian.PutUint32(encCmd[8:12], fairplay.PageSize)
	binary.LittleEndian.PutUint32(encCmd[12:16], 2*fairplay.PageSize)
	binary.LittleEndian.PutUint32(encCmd[16:20], 1)

	buildCd := func(hashType uint8, hashSize int, superLen int) []byte {
		const hdrLen = 96
		const specialSlots = 3
		identB := append([]byte(ident), 0)
		teamB := append([]byte(team), 0)
		preOff := hdrLen + len(identB) + len(teamB)
		preLen := 0
		if withPreEncrypt {
			preLen = pageCount * hashSize
		}
		specialOff := preOff + preLen
		hashOff := specialOff + specialSlots*hashSize
		cd := make([]byte, hashOff+pageCount*hashSize)
		binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDir)
		binary.BigEndian.PutUint32(cd[4:8], uint32(len(cd)))
		binary.BigEndian.PutUint32(cd[8:12], csVersionRuntime)
		binary.BigEndian.PutUint32(cd[16:20], uint32(hashOff))
		binary.BigEndian.PutUint32(cd[20:24], hdrLen)
		binary.BigEndian.PutUint32(cd[24:28], specialSlots)
		binary.BigEndian.PutUint32(cd[28:32], pageCount)
		binary.BigEndian.PutUint32(cd[32:36], uint32(sigOffset))
		cd[36] = byte(hashSize)
		cd[37] = hashType
		cd[39] = 12
		binary.BigEndian.PutUint32(cd[48:52], uint32(hdrLen+len(identB)))
		if withPreEncrypt {
			binary.BigEndian.PutUint32(cd[92:96], uint32(preOff))
		}
		copy(cd[hdrLen:], identB)
		copy(cd[hdrLen+len(identB):], teamB)

		hashSlice := func(data []byte) []byte {
			if hashType == csHashSha1 {
				s := sha1.Sum(data)
				return s[:]
			}
			s := sha256.Sum256(data)
			return s[:]
		}
		// Special slots: -1 = Info.plist, -3 = CodeResources.
		copy(cd[hashOff-1*hashSize:hashOff], hashSlice(infoPlist))
		copy(cd[hashOff-3*hashSize:hashOff-2*hashSize], hashSlice(codeRes))
		for i := range pageCount {
			page := body[i*fairplay.PageSize : (i+1)*fairplay.PageSize]
			copy(cd[hashOff+i*hashSize:], hashSlice(page))
		}
		if withPreEncrypt {
			copy(cd[preOff+1*hashSize:], hashSlice(plain1))
			copy(cd[preOff+2*hashSize:], hashSlice(plain2))
		}
		_ = superLen
		return cd
	}

	// First determine exact SuperBlob size so LC_CODE_SIGNATURE matches body page 0 before hashing.
	cdSha1Dummy := buildCd(csHashSha1, 20, 0)
	cdSha256Dummy := buildCd(csHashSha256, 32, 0)
	cmsDummy := testSignedDataBer(t, cdSha1Dummy, leafKey, leaf, inter, false)
	superLen := 12 + 3*8 + len(cdSha1Dummy) + len(cdSha256Dummy) + 8 + len(cmsDummy)

	sigCmd := make([]byte, 16)
	binary.LittleEndian.PutUint32(sigCmd[0:4], cmdCodeSignature)
	binary.LittleEndian.PutUint32(sigCmd[4:8], 16)
	binary.LittleEndian.PutUint32(sigCmd[8:12], uint32(sigOffset))
	binary.LittleEndian.PutUint32(sigCmd[12:16], uint32(superLen))

	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(hdr[0:4], machoMagic64)
	binary.LittleEndian.PutUint32(hdr[4:8], cpuTypeArm64)
	binary.LittleEndian.PutUint32(hdr[16:20], 2)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(encCmd)+len(sigCmd)))
	copy(body[0:], hdr)
	copy(body[32:], encCmd)
	copy(body[32+len(encCmd):], sigCmd)

	cdPrimary := buildCd(csHashSha1, 20, superLen)
	cdAlt := buildCd(csHashSha256, 32, superLen)
	cms := testSignedDataBerWithCdHashes(t, cdPrimary, cdAlt, leafKey, leaf, inter)

	cmsWrap := make([]byte, 8+len(cms))
	binary.BigEndian.PutUint32(cmsWrap[0:4], csMagicCmsWrapper)
	binary.BigEndian.PutUint32(cmsWrap[4:8], uint32(len(cmsWrap)))
	copy(cmsWrap[8:], cms)

	off0 := uint32(12 + 3*8)
	off1 := off0 + uint32(len(cdPrimary))
	off2 := off1 + uint32(len(cdAlt))
	superBlob := make([]byte, int(off2)+len(cmsWrap))
	binary.BigEndian.PutUint32(superBlob[0:4], csMagicSuperBlob)
	binary.BigEndian.PutUint32(superBlob[4:8], uint32(len(superBlob)))
	binary.BigEndian.PutUint32(superBlob[8:12], 3)
	binary.BigEndian.PutUint32(superBlob[12:16], csSlotCodeDir)
	binary.BigEndian.PutUint32(superBlob[16:20], off0)
	binary.BigEndian.PutUint32(superBlob[20:24], csSlotAltCodeDir)
	binary.BigEndian.PutUint32(superBlob[24:28], off1)
	binary.BigEndian.PutUint32(superBlob[28:32], csSlotCmsSignature)
	binary.BigEndian.PutUint32(superBlob[32:36], off2)
	copy(superBlob[off0:], cdPrimary)
	copy(superBlob[off1:], cdAlt)
	copy(superBlob[off2:], cmsWrap)

	// Update cmdCodeSignature size to exact superBlob length, then recompute CDs/CMS once.
	binary.LittleEndian.PutUint32(body[32+len(encCmd)+12:32+len(encCmd)+16], uint32(len(superBlob)))
	cdPrimary = buildCd(csHashSha1, 20, len(superBlob))
	cdAlt = buildCd(csHashSha256, 32, len(superBlob))
	cms = testSignedDataBerWithCdHashes(t, cdPrimary, cdAlt, leafKey, leaf, inter)
	cmsWrap = make([]byte, 8+len(cms))
	binary.BigEndian.PutUint32(cmsWrap[0:4], csMagicCmsWrapper)
	binary.BigEndian.PutUint32(cmsWrap[4:8], uint32(len(cmsWrap)))
	copy(cmsWrap[8:], cms)
	off1 = off0 + uint32(len(cdPrimary))
	off2 = off1 + uint32(len(cdAlt))
	superBlob = make([]byte, int(off2)+len(cmsWrap))
	binary.BigEndian.PutUint32(superBlob[0:4], csMagicSuperBlob)
	binary.BigEndian.PutUint32(superBlob[4:8], uint32(len(superBlob)))
	binary.BigEndian.PutUint32(superBlob[8:12], 3)
	binary.BigEndian.PutUint32(superBlob[12:16], csSlotCodeDir)
	binary.BigEndian.PutUint32(superBlob[16:20], off0)
	binary.BigEndian.PutUint32(superBlob[20:24], csSlotAltCodeDir)
	binary.BigEndian.PutUint32(superBlob[24:28], off1)
	binary.BigEndian.PutUint32(superBlob[28:32], csSlotCmsSignature)
	binary.BigEndian.PutUint32(superBlob[32:36], off2)
	copy(superBlob[off0:], cdPrimary)
	copy(superBlob[off1:], cdAlt)
	copy(superBlob[off2:], cmsWrap)

	return append(body, superBlob...)
}

func testSignedDataBerWithCdHashes(t *testing.T, primaryCd, altCd []byte, leafKey *rsa.PrivateKey, leaf, inter *x509.Certificate) []byte {
	t.Helper()
	sumPrimary := sha256.Sum256(primaryCd)
	sumAlt := sha256.Sum256(altCd)
	mdAttr, err := asn1.Marshal(struct {
		Oid asn1.ObjectIdentifier
		Set []asn1.RawValue `asn1:"set"`
	}{
		Oid: oidMessageDigest,
		Set: []asn1.RawValue{{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: sumPrimary[:]}},
	})
	if err != nil {
		t.Fatal(err)
	}
	type cdHashEntry struct {
		DigestAlgo asn1.ObjectIdentifier
		Digest     []byte
	}
	e1, _ := asn1.Marshal(cdHashEntry{DigestAlgo: oidSha256, Digest: sumPrimary[:]})
	e2, _ := asn1.Marshal(cdHashEntry{DigestAlgo: oidSha256, Digest: sumAlt[:]})
	cd2Attr, err := asn1.Marshal(struct {
		Oid asn1.ObjectIdentifier
		Set []asn1.RawValue `asn1:"set"`
	}{
		Oid: oidAppleCdHashes2,
		Set: []asn1.RawValue{{FullBytes: e1}, {FullBytes: e2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signedSet := encodeTestBerTlv(0x31, append(mdAttr, cd2Attr...))
	digest := sha256.Sum256(signedSet)
	sig, err := rsa.SignPKCS1v15(rand.Reader, leafKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signedAttrs := append([]byte{0xa0}, signedSet[1:]...)
	ias, _ := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{Issuer: asn1.RawValue{FullBytes: leaf.RawIssuer}, Serial: leaf.SerialNumber})
	algSha256, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSha256, Parameters: asn1.NullRawValue})
	algSig, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSha256WithRsa, Parameters: asn1.NullRawValue})
	ver1, _ := asn1.Marshal(1)
	sigOctet, _ := asn1.Marshal(sig)
	siBody := bytes.Join([][]byte{ver1, ias, algSha256, signedAttrs, algSig, sigOctet}, nil)
	signerInfoSeq := encodeTestBerTlv(0x30, siBody)
	signerInfosSet := encodeTestBerTlv(0x31, signerInfoSeq)
	certsTag := encodeTestBerTlv(0xa0, append(bytes.Clone(leaf.Raw), inter.Raw...))
	digestAlgs := encodeTestBerTlv(0x31, algSha256)
	dataOid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 7, 1})
	encap := encodeTestBerTlv(0x30, dataOid)
	sdBody := bytes.Join([][]byte{ver1, digestAlgs, encap, certsTag, signerInfosSet}, nil)
	ctOid, _ := asn1.Marshal(oidSignedData)
	return encodeTestBerTlv(0x30, append(ctOid, encodeTestBerTlv(0xa0, encodeTestBerTlv(0x30, sdBody))...))
}

func writeFixtureZip(t *testing.T, dst string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func testCodeDirectory(ident, team string, withPreEncrypt bool) []byte {
	const headerLen = 96
	identBytes := append([]byte(ident), 0)
	teamBytes := append([]byte(team), 0)
	preOff := uint32(0)
	preLen := 0
	hashOff := headerLen + len(identBytes) + len(teamBytes)
	if withPreEncrypt {
		preOff = uint32(hashOff)
		preLen = 32
		hashOff += preLen
	}
	cd := make([]byte, hashOff+32)
	binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDir)
	binary.BigEndian.PutUint32(cd[4:8], uint32(len(cd)))
	binary.BigEndian.PutUint32(cd[8:12], csVersionRuntime)
	binary.BigEndian.PutUint32(cd[16:20], uint32(hashOff))
	binary.BigEndian.PutUint32(cd[20:24], headerLen)
	binary.BigEndian.PutUint32(cd[28:32], 1)
	cd[36] = 32
	cd[37] = 2
	cd[39] = 12
	binary.BigEndian.PutUint32(cd[48:52], uint32(headerLen+len(identBytes)))
	binary.BigEndian.PutUint32(cd[92:96], preOff)
	copy(cd[headerLen:], identBytes)
	copy(cd[headerLen+len(identBytes):], teamBytes)
	return cd
}

func testThinMacho(cryptId uint32, cd, cms []byte) []byte {
	var cmds []byte
	encCmd := make([]byte, 24)
	binary.LittleEndian.PutUint32(encCmd[0:4], cmdEncryption64)
	binary.LittleEndian.PutUint32(encCmd[4:8], 24)
	binary.LittleEndian.PutUint32(encCmd[16:20], cryptId)
	cmds = append(cmds, encCmd...)
	ncmds := uint32(1)

	var superBlob []byte
	var sigOffset uint32
	if cd != nil {
		ncmds++
		cmsWrap := make([]byte, 8+len(cms))
		binary.BigEndian.PutUint32(cmsWrap[0:4], csMagicCmsWrapper)
		binary.BigEndian.PutUint32(cmsWrap[4:8], uint32(len(cmsWrap)))
		copy(cmsWrap[8:], cms)
		off0 := uint32(12 + 2*8)
		off1 := off0 + uint32(len(cd))
		superBlob = make([]byte, int(off1)+len(cmsWrap))
		binary.BigEndian.PutUint32(superBlob[0:4], csMagicSuperBlob)
		binary.BigEndian.PutUint32(superBlob[4:8], uint32(len(superBlob)))
		binary.BigEndian.PutUint32(superBlob[8:12], 2)
		binary.BigEndian.PutUint32(superBlob[12:16], csSlotCodeDir)
		binary.BigEndian.PutUint32(superBlob[16:20], off0)
		binary.BigEndian.PutUint32(superBlob[20:24], csSlotCmsSignature)
		binary.BigEndian.PutUint32(superBlob[24:28], off1)
		copy(superBlob[off0:], cd)
		copy(superBlob[off1:], cmsWrap)

		sigCmd := make([]byte, 16)
		sigOffset = uint32(32 + len(cmds) + 16 + 128)
		binary.LittleEndian.PutUint32(sigCmd[0:4], cmdCodeSignature)
		binary.LittleEndian.PutUint32(sigCmd[4:8], 16)
		binary.LittleEndian.PutUint32(sigCmd[8:12], sigOffset)
		binary.LittleEndian.PutUint32(sigCmd[12:16], uint32(len(superBlob)))
		cmds = append(cmds, sigCmd...)
	}

	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(hdr[0:4], machoMagic64)
	binary.LittleEndian.PutUint32(hdr[16:20], ncmds)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(cmds)))
	out := append(hdr, cmds...)
	if superBlob != nil {
		pad := make([]byte, int(sigOffset)-len(out))
		out = append(out, pad...)
		out = append(out, superBlob...)
	}
	return out
}

func testFatArm64Macho(cryptId uint32, cd, cms []byte) []byte {
	const offset = 4_096
	thin := testThinMacho(cryptId, cd, cms)
	fat := make([]byte, offset+len(thin))
	binary.BigEndian.PutUint32(fat[0:4], fatMagic32)
	binary.BigEndian.PutUint32(fat[4:8], 1)
	binary.BigEndian.PutUint32(fat[8:12], cpuTypeArm64)
	binary.BigEndian.PutUint32(fat[16:20], offset)
	binary.BigEndian.PutUint32(fat[20:24], uint32(len(thin)))
	copy(fat[offset:], thin)
	return fat
}

func testSinfFixture(user, keyId uint32, name string, song, veId, tran uint32, zeroSign, extraRigh bool) []byte {
	box := func(tag string, data []byte) []byte {
		out := binary.BigEndian.AppendUint32(nil, uint32(8+len(data)))
		out = append(out, tag...)
		return append(out, data...)
	}
	pair := func(tag []byte, val uint32) []byte {
		var p [8]byte
		copy(p[:4], tag)
		binary.BigEndian.PutUint32(p[4:8], val)
		return p[:]
	}
	var righ []byte
	for _, item := range []struct {
		t string
		v uint32
	}{
		{"veID", veId}, {"plat", 0}, {"aver", 0x01010100}, {"tran", tran}, {"sing", 0},
		{"song", song}, {"tool", 0x50363131}, {"medi", 0x80}, {"mode", 0}, {"hi32", 3},
	} {
		righ = append(righ, pair([]byte(item.t), item.v)...)
	}
	if extraRigh {
		righ = append(righ, pair([]byte{0x7f, 0x11, 0x22, 0x33}, 0xffffffef)...)
	}
	var userB, keyB [4]byte
	binary.BigEndian.PutUint32(userB[:], user)
	binary.BigEndian.PutUint32(keyB[:], keyId)
	var nameB [256]byte
	copy(nameB[:], name)
	privLen := 440
	if extraRigh {
		privLen = 448
	}
	var scheme []byte
	scheme = append(scheme, box("user", userB[:])...)
	scheme = append(scheme, box("key ", keyB[:])...)
	scheme = append(scheme, box("iviv", bytes.Repeat([]byte{0xaa}, 16))...)
	scheme = append(scheme, box("righ", righ)...)
	scheme = append(scheme, box("name", nameB[:])...)
	scheme = append(scheme, box("priv", bytes.Repeat([]byte{0xbb}, privLen))...)

	signData := bytes.Repeat([]byte{0xcc}, 128)
	if zeroSign {
		signData = make([]byte, 128)
	}
	var outer []byte
	outer = append(outer, box("frma", []byte("game"))...)
	outer = append(outer, box("schm", []byte{0, 0, 0, 0, 'i', 't', 'u', 'n', 0, 0, 0, 0})...)
	outer = append(outer, box("schi", scheme)...)
	outer = append(outer, box("sign", signData)...)
	return box("sinf", outer)
}

func testCaCert(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2_048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test Org"}},
		NotBefore:             now,
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func testIntermediateCert(t *testing.T, cn string, parentKey *rsa.PrivateKey, parent *x509.Certificate) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2_048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Apple Inc."}},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func testLeafCert(t *testing.T, cn string, parentKey *rsa.PrivateKey, parent *x509.Certificate) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2_048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Apple Inc."}},
		NotBefore:    now,
		NotAfter:     now.Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func testSignedDataBer(t *testing.T, cd []byte, leafKey *rsa.PrivateKey, leaf, inter *x509.Certificate, useIndefiniteBer bool) []byte {
	t.Helper()
	sum := sha256.Sum256(cd)
	mdAttr, err := asn1.Marshal(struct {
		Oid asn1.ObjectIdentifier
		Set []asn1.RawValue `asn1:"set"`
	}{
		Oid: oidMessageDigest,
		Set: []asn1.RawValue{{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: sum[:]}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signedSet := encodeTestBerTlv(0x31, mdAttr)
	digest := sha256.Sum256(signedSet)
	sig, err := rsa.SignPKCS1v15(rand.Reader, leafKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signedAttrs := append([]byte{0xa0}, signedSet[1:]...)

	ias, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{
		Issuer: asn1.RawValue{FullBytes: leaf.RawIssuer},
		Serial: leaf.SerialNumber,
	})
	if err != nil {
		t.Fatal(err)
	}
	algSha256, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSha256, Parameters: asn1.NullRawValue})
	algSig, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSha256WithRsa, Parameters: asn1.NullRawValue})
	ver1, _ := asn1.Marshal(1)
	sigOctet, _ := asn1.Marshal(sig)

	siBody := bytes.Join([][]byte{ver1, ias, algSha256, signedAttrs, algSig, sigOctet}, nil)
	signerInfoSeq := encodeTestBerTlv(0x30, siBody)
	signerInfosSet := encodeTestBerTlv(0x31, signerInfoSeq)

	var certsRaw []byte
	certsRaw = append(certsRaw, leaf.Raw...)
	if inter != nil {
		certsRaw = append(certsRaw, inter.Raw...)
	}
	certsTag := encodeTestBerTlv(0xa0, certsRaw)
	digestAlgs := encodeTestBerTlv(0x31, algSha256)
	dataOid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 7, 1})
	encap := encodeTestBerTlv(0x30, dataOid)
	sdBody := bytes.Join([][]byte{ver1, digestAlgs, encap, certsTag, signerInfosSet}, nil)

	sdSeq := encodeTestBerTlv(0x30, sdBody)
	if useIndefiniteBer {
		sdSeq = append([]byte{0x30, 0x80}, append(sdBody, 0x00, 0x00)...)
	}
	ctOid, _ := asn1.Marshal(oidSignedData)
	sdWrap := encodeTestBerTlv(0xa0, sdSeq)
	if useIndefiniteBer {
		sdWrap = append([]byte{0xa0, 0x80}, append(sdSeq, 0x00, 0x00)...)
	}
	ciBody := append(ctOid, sdWrap...)
	if useIndefiniteBer {
		return append([]byte{0x30, 0x80}, append(ciBody, 0x00, 0x00)...)
	}
	return encodeTestBerTlv(0x30, ciBody)
}

func encodeTestBerTlv(tag byte, content []byte) []byte {
	l := len(content)
	var hdr []byte
	switch {
	case l < 0x80:
		hdr = []byte{tag, byte(l)}
	case l <= 0xff:
		hdr = []byte{tag, 0x81, byte(l)}
	default:
		hdr = []byte{tag, 0x82, byte(l >> 8), byte(l)}
	}
	return append(hdr, content...)
}

func TestCodeLimit64NotOverwrittenByExecSegLimit(t *testing.T) {
	cd := make([]byte, 96)
	binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDir)
	binary.BigEndian.PutUint32(cd[4:8], uint32(len(cd)))
	binary.BigEndian.PutUint32(cd[8:12], 0x20400)
	binary.BigEndian.PutUint32(cd[32:36], 8_192)
	cd[39] = 12
	binary.BigEndian.PutUint64(cd[56:64], 16_384)
	binary.BigEndian.PutUint64(cd[72:80], 4_096) // execSegLimit must not overwrite codeLimit64

	parsed, ok := parseCodeDirectory(cd)
	if !ok {
		t.Fatal("parseCodeDirectory returned false")
	}
	if parsed.codeLimit != 16_384 {
		t.Fatalf("codeLimit = %d, want 16384", parsed.codeLimit)
	}
}

func TestInspectDetailsItemIdCdHashAndManifestTail(t *testing.T) {
	const pageCount = 4
	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	interKey, interCert := testIntermediateCert(t, "Apple iPhone Certification Authority", rootKey, rootCert)
	leafKey, leafCert := testLeafCert(t, "Apple iPhone OS Application Signing", interKey, interCert)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	infoPlist := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.store</string><key>CFBundleVersion</key><string>10</string><key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`)
	codeRes := []byte(`<plist><dict><key>files2</key><dict></dict></dict></plist>`)

	// Build thin Mach-O with primary SHA-1 + alt SHA-256 CodeDirectory and verified oidAppleCdHashes2.
	sigOffset := pageCount * fairplay.PageSize
	body := make([]byte, sigOffset)
	encCmd := make([]byte, 24)
	binary.LittleEndian.PutUint32(encCmd[0:4], cmdEncryption64)
	binary.LittleEndian.PutUint32(encCmd[4:8], 24)
	binary.LittleEndian.PutUint32(encCmd[8:12], fairplay.PageSize)
	binary.LittleEndian.PutUint32(encCmd[12:16], 2*fairplay.PageSize)
	binary.LittleEndian.PutUint32(encCmd[16:20], 0)

	buildCd := func(hashType uint8, hashSize int) []byte {
		const hdrLen = 96
		const specialSlots = 3
		identB := []byte("com.example.store\x00")
		teamB := []byte("TEAMSTORE\x00")
		hashOff := hdrLen + len(identB) + len(teamB) + specialSlots*hashSize
		cd := make([]byte, hashOff+pageCount*hashSize)
		binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDir)
		binary.BigEndian.PutUint32(cd[4:8], uint32(len(cd)))
		binary.BigEndian.PutUint32(cd[8:12], csVersionRuntime)
		binary.BigEndian.PutUint32(cd[16:20], uint32(hashOff))
		binary.BigEndian.PutUint32(cd[20:24], hdrLen)
		binary.BigEndian.PutUint32(cd[24:28], specialSlots)
		binary.BigEndian.PutUint32(cd[28:32], pageCount)
		binary.BigEndian.PutUint32(cd[32:36], uint32(sigOffset))
		cd[36] = byte(hashSize)
		cd[37] = hashType
		cd[39] = 12
		binary.BigEndian.PutUint32(cd[48:52], uint32(hdrLen+len(identB)))
		copy(cd[hdrLen:], identB)
		copy(cd[hdrLen+len(identB):], teamB)
		return cd
	}

	cdPrimary := buildCd(csHashSha1, 20)
	cdAlt := buildCd(csHashSha256, 32)
	cms := testSignedDataBerWithCdHashes(t, cdPrimary, cdAlt, leafKey, leafCert, interCert)

	cmsWrap := make([]byte, 8+len(cms))
	binary.BigEndian.PutUint32(cmsWrap[0:4], csMagicCmsWrapper)
	binary.BigEndian.PutUint32(cmsWrap[4:8], uint32(len(cmsWrap)))
	copy(cmsWrap[8:], cms)

	off0 := uint32(12 + 3*8)
	off1 := off0 + uint32(len(cdPrimary))
	off2 := off1 + uint32(len(cdAlt))
	superBlob := make([]byte, int(off2)+len(cmsWrap))
	binary.BigEndian.PutUint32(superBlob[0:4], csMagicSuperBlob)
	binary.BigEndian.PutUint32(superBlob[4:8], uint32(len(superBlob)))
	binary.BigEndian.PutUint32(superBlob[8:12], 3)
	binary.BigEndian.PutUint32(superBlob[12:16], csSlotCodeDir)
	binary.BigEndian.PutUint32(superBlob[16:20], off0)
	binary.BigEndian.PutUint32(superBlob[20:24], csSlotAltCodeDir)
	binary.BigEndian.PutUint32(superBlob[24:28], off1)
	binary.BigEndian.PutUint32(superBlob[28:32], csSlotCmsSignature)
	binary.BigEndian.PutUint32(superBlob[32:36], off2)
	copy(superBlob[off0:], cdPrimary)
	copy(superBlob[off1:], cdAlt)
	copy(superBlob[off2:], cmsWrap)

	sigCmd := make([]byte, 16)
	binary.LittleEndian.PutUint32(sigCmd[0:4], cmdCodeSignature)
	binary.LittleEndian.PutUint32(sigCmd[4:8], 16)
	binary.LittleEndian.PutUint32(sigCmd[8:12], uint32(sigOffset))
	binary.LittleEndian.PutUint32(sigCmd[12:16], uint32(len(superBlob)))

	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(hdr[0:4], machoMagic64)
	binary.LittleEndian.PutUint32(hdr[4:8], cpuTypeArm64)
	binary.LittleEndian.PutUint32(hdr[16:20], 2)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(encCmd)+len(sigCmd)))
	copy(body[0:], hdr)
	copy(body[32:], encCmd)
	copy(body[32+len(encCmd):], sigCmd)
	macho := append(body, superBlob...)

	portableDoc, err := json.Marshal(PortableManifest{
		Version: 1,
		Sinfs: []PortableSinfRecipe{{
			SinfPath:  "Payload/App.app/SC_Info/App.sinf",
			InnerKey:  bytes.Repeat([]byte{0x11}, 16),
			InnerIviv: bytes.Repeat([]byte{0x22}, 16),
			Righ:      make([]byte, 80),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	writeOrderedZip := func(dst string, entries []struct {
		name string
		body []byte
	}) {
		t.Helper()
		f, err := os.Create(dst)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for _, e := range entries {
			w, err := zw.Create(e.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Case 1: AppleseumManifest.json at tail, no iTunesMetadata.plist -> ItemId=0, AltCdHash, PortableManifestAtTail=true.
	tailPath := filepath.Join(t.TempDir(), "tail.ipa")
	writeOrderedZip(tailPath, []struct {
		name string
		body []byte
	}{
		{"Payload/App.app/Info.plist", infoPlist},
		{"Payload/App.app/App", macho},
		{"Payload/App.app/_CodeSignature/CodeResources", codeRes},
		{PortableManifestFilename, portableDoc},
	})
	dTail, err := inspectDetailsWithRoots(tailPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if dTail.ItemId != 0 {
		t.Fatalf("got ItemId %d without iTunesMetadata.plist, want 0", dTail.ItemId)
	}
	wantAltSum := sha256.Sum256(cdAlt)
	if wantAlt := hex.EncodeToString(wantAltSum[:20]); dTail.CodeSign.CdHash != wantAlt {
		t.Fatalf("got CdHash %q, want alt CodeDirectory hash %q", dTail.CodeSign.CdHash, wantAlt)
	}
	if !dTail.PortableManifestAtTail {
		t.Fatal("expected PortableManifestAtTail=true")
	}

	// Case 2: AppleseumManifest.json before CodeResources -> PortableManifestAtTail=false.
	nonTailPath := filepath.Join(t.TempDir(), "nontail.ipa")
	writeOrderedZip(nonTailPath, []struct {
		name string
		body []byte
	}{
		{"Payload/App.app/Info.plist", infoPlist},
		{"Payload/App.app/App", macho},
		{PortableManifestFilename, portableDoc},
		{"Payload/App.app/_CodeSignature/CodeResources", codeRes},
	})
	dNonTail, err := inspectDetailsWithRoots(nonTailPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if dNonTail.PortableManifestAtTail {
		t.Fatal("expected PortableManifestAtTail=false")
	}
}

func testLeafCertWithOids(t *testing.T, cn string, parentKey *rsa.PrivateKey, parent *x509.Certificate, criticalOids []asn1.ObjectIdentifier) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2_048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	var exts []pkix.Extension
	for _, oid := range criticalOids {
		exts = append(exts, pkix.Extension{
			Id:       oid,
			Critical: true,
			Value:    []byte{0x05, 0x00},
		})
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(7),
		Subject:         pkix.Name{CommonName: cn, Organization: []string{"Example Org"}},
		NotBefore:       now,
		NotAfter:        now.Add(12 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func testCmsEncapSignedData(t *testing.T, payload []byte, leafKey *rsa.PrivateKey, leaf *x509.Certificate) []byte {
	t.Helper()
	dataOid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 7, 1})
	// Split into two constructed OCTET STRING chunks to verify BER concatenation too.
	mid := len(payload) / 2
	chunk1 := encodeTestBerTlv(0x04, payload[:mid])
	chunk2 := encodeTestBerTlv(0x04, payload[mid:])
	constructedOctet := append([]byte{0x24, 0x80}, append(append(chunk1, chunk2...), 0x00, 0x00)...)
	encap := encodeTestBerTlv(0x30, append(dataOid, encodeTestBerTlv(0xa0, constructedOctet)...))
	ver1, _ := asn1.Marshal(1)
	algSha256, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSha256, Parameters: asn1.NullRawValue})
	digestAlgs := encodeTestBerTlv(0x31, algSha256)
	certsTag := encodeTestBerTlv(0xa0, leaf.Raw)
	sum := sha256.Sum256(payload)
	mdAttr, _ := asn1.Marshal(struct {
		Oid asn1.ObjectIdentifier
		Set []asn1.RawValue `asn1:"set"`
	}{
		Oid: oidMessageDigest,
		Set: []asn1.RawValue{{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: sum[:]}},
	})
	signedSet := encodeTestBerTlv(0x31, mdAttr)
	digest := sha256.Sum256(signedSet)
	sig, err := rsa.SignPKCS1v15(rand.Reader, leafKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	ias, _ := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{Issuer: asn1.RawValue{FullBytes: leaf.RawIssuer}, Serial: leaf.SerialNumber})
	algSig, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSha256WithRsa, Parameters: asn1.NullRawValue})
	sigOctet, _ := asn1.Marshal(sig)
	siBody := bytes.Join([][]byte{ver1, ias, algSha256, append([]byte{0xa0}, signedSet[1:]...), algSig, sigOctet}, nil)
	signerInfosSet := encodeTestBerTlv(0x31, encodeTestBerTlv(0x30, siBody))
	sdBody := bytes.Join([][]byte{ver1, digestAlgs, encap, certsTag, signerInfosSet}, nil)
	ctOid, _ := asn1.Marshal(oidSignedData)
	return encodeTestBerTlv(0x30, append(ctOid, encodeTestBerTlv(0xa0, encodeTestBerTlv(0x30, sdBody))...))
}

func TestCodeSignAppleCriticalOidsAndRoots(t *testing.T) {
	httpPool, err := httpx.AppleRootPool()
	if err != nil {
		t.Fatal(err)
	}
	csPool, err := appleCodeSignRoots()
	if err != nil {
		t.Fatal(err)
	}
	if csPool == httpPool || csPool.Equal(httpPool) {
		t.Fatal("appleCodeSignRoots must extend httpx.AppleRootPool without mutating it")
	}
	for _, item := range []struct {
		name string
		raw  []byte
	}{
		{"apple-root-g2.pem", appleRootG2},
		{"apple-root-g3.pem", appleRootG3},
	} {
		block, _ := pem.Decode(item.raw)
		if block == nil {
			t.Fatalf("failed to decode %s", item.name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse %s: %v", item.name, err)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: csPool, CurrentTime: cert.NotBefore.Add(time.Hour)}); err != nil {
			t.Fatalf("%s did not verify against appleCodeSignRoots: %v", item.name, err)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: httpPool, CurrentTime: cert.NotBefore.Add(time.Hour)}); err == nil {
			t.Fatalf("%s unexpectedly verified against httpx.AppleRootPool", item.name)
		}
	}

	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	interKey, interCert := testIntermediateCert(t, "Apple Worldwide Developer Relations Certification Authority", rootKey, rootCert)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	// Apple Distribution leaf cert with critical 1.2.840.113635.100.6.1.4 & .7 must pass.
	distKey, distCert := testLeafCertWithOids(t, "Apple Distribution: Example Org", interKey, interCert, []asn1.ObjectIdentifier{
		{1, 2, 840, 113_635, 100, 6, 1, 4},
		{1, 2, 840, 113_635, 100, 6, 1, 7},
	})
	cd := testCodeDirectory("com.example.dist", "TEAMDIST", false)
	cmsDist := testSignedDataBer(t, cd, distKey, distCert, interCert, false)
	distPath := filepath.Join(t.TempDir(), "dist.ipa")
	writeFixtureZip(t, distPath, map[string][]byte{
		"Payload/App.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.dist</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`),
		"Payload/App.app/App":        testThinMacho(0, cd, cmsDist),
	})
	details, err := inspectDetailsWithRoots(distPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if details.CodeSign.Status != CodeSignAppleDeveloper {
		t.Fatalf("got %q with Apple critical marker OIDs, want %q", details.CodeSign.Status, CodeSignAppleDeveloper)
	}
	if details.CodeSign.CertExpiresAt == "" || details.CodeSign.CertExpired {
		t.Fatalf("expected valid future CertExpiresAt, got %q expired=%v", details.CodeSign.CertExpiresAt, details.CodeSign.CertExpired)
	}

	// Non-Apple unknown critical OID must still fail verification -> self_signed.
	badKey, badCert := testLeafCertWithOids(t, "Apple Distribution: Bad Critical", interKey, interCert, []asn1.ObjectIdentifier{
		{1, 2, 3, 4, 5, 6, 7},
	})
	cmsBad := testSignedDataBer(t, cd, badKey, badCert, interCert, false)
	badPath := filepath.Join(t.TempDir(), "badcrit.ipa")
	writeFixtureZip(t, badPath, map[string][]byte{
		"Payload/App.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.dist</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`),
		"Payload/App.app/App":        testThinMacho(0, cd, cmsBad),
	})
	badDetails, err := inspectDetailsWithRoots(badPath, pool)
	if err != nil {
		t.Fatal(err)
	}
	if badDetails.CodeSign.Status != CodeSignSelfSigned {
		t.Fatalf("got %q with non-Apple critical OID, want %q", badDetails.CodeSign.Status, CodeSignSelfSigned)
	}
}

func TestProvisioningProfileParsingAndExpiry(t *testing.T) {
	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	interKey, interCert := testIntermediateCert(t, "Apple WWDR", rootKey, rootCert)
	devKey, devCert := testLeafCert(t, "Apple Distribution: Example", interKey, interCert)
	storeKey, storeCert := testLeafCert(t, "Apple iPhone OS Application Signing", interKey, interCert)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	cd := testCodeDirectory("com.example.prof", "TEAMPROF", false)
	cmsDev := testSignedDataBer(t, cd, devKey, devCert, interCert, false)
	cmsStore := testSignedDataBer(t, cd, storeKey, storeCert, interCert, false)
	infoPlist := []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.prof</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`)

	makeProfilePlist := func(doc map[string]any) []byte {
		raw, err := plist.Marshal(doc, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	futureExp := time.Date(2_030, 1, 15, 12, 0, 0, 0, time.UTC)
	pastExp := time.Date(2_020, 1, 15, 12, 0, 0, 0, time.UTC)
	checkAt := time.Date(2_026, 12, 7, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name        string
		cms         []byte
		profileRaw  []byte
		wantStatus  CodeSignStatus
		wantType    ProvisioningProfileType
		wantDevices int
		wantProfExp bool
		wantCertExp bool
		now         time.Time
	}{
		{
			name:        "enterprise_cms",
			cms:         cmsDev,
			profileRaw:  testCmsEncapSignedData(t, makeProfilePlist(map[string]any{"ProvisionsAllDevices": true, "ExpirationDate": futureExp, "Entitlements": map[string]any{"get-task-allow": false}}), devKey, devCert),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileEnterprise,
			wantDevices: 0,
			now:         checkAt,
		},
		{
			name:        "adhoc_plain_plist",
			cms:         cmsDev,
			profileRaw:  makeProfilePlist(map[string]any{"ProvisionedDevices": []string{"u1", "u2", "u3"}, "ExpirationDate": futureExp, "Entitlements": map[string]any{"get-task-allow": false}}),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileAdHoc,
			wantDevices: 3,
			now:         checkAt,
		},
		{
			name:        "development_cms",
			cms:         cmsDev,
			profileRaw:  testCmsEncapSignedData(t, makeProfilePlist(map[string]any{"ProvisionedDevices": []string{"u1"}, "ExpirationDate": futureExp, "Entitlements": map[string]any{"get-task-allow": true}}), devKey, devCert),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileDevelopment,
			wantDevices: 1,
			now:         checkAt,
		},
		{
			name:        "app_store_upload_cms",
			cms:         cmsDev,
			profileRaw:  testCmsEncapSignedData(t, makeProfilePlist(map[string]any{"ExpirationDate": futureExp, "Entitlements": map[string]any{"get-task-allow": false}}), devKey, devCert),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileAppStoreUpload,
			wantDevices: 0,
			now:         checkAt,
		},
		{
			name:        "testflight_appstore_cert_with_profile",
			cms:         cmsStore,
			profileRaw:  testCmsEncapSignedData(t, makeProfilePlist(map[string]any{"ExpirationDate": futureExp, "Entitlements": map[string]any{"beta-reports-active": true}}), storeKey, storeCert),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileTestFlight,
			wantDevices: 0,
			now:         checkAt,
		},
		{
			name:        "unparseable_profile_unknown",
			cms:         cmsDev,
			profileRaw:  []byte("not a valid profile"),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileUnknown,
			wantDevices: 0,
			now:         checkAt,
		},
		{
			name:        "expired_profile_and_cert",
			cms:         cmsDev,
			profileRaw:  makeProfilePlist(map[string]any{"ProvisionsAllDevices": true, "ExpirationDate": pastExp}),
			wantStatus:  CodeSignAppleDeveloper,
			wantType:    ProfileEnterprise,
			wantProfExp: true,
			wantCertExp: true,
			now:         devCert.NotAfter.Add(time.Hour),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), tc.name+".ipa")
			writeFixtureZip(t, p, map[string][]byte{
				"Payload/App.app/Info.plist":               infoPlist,
				"Payload/App.app/App":                      testThinMacho(0, cd, tc.cms),
				"Payload/App.app/embedded.mobileprovision": tc.profileRaw,
			})
			got, err := inspectDetailsAt(p, pool, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			cs := got.CodeSign
			if cs.Status != tc.wantStatus || cs.ProfileType != tc.wantType || cs.ProfileDeviceCount != tc.wantDevices || cs.ProfileExpired != tc.wantProfExp || cs.CertExpired != tc.wantCertExp {
				t.Fatalf("unexpected CodeSign: %+v", cs)
			}
		})
	}
}

func TestCodeSignDetailsInstallability(t *testing.T) {
	cases := []struct {
		name string
		cs   CodeSignDetails
		want CodeSignInstallability
	}{
		{
			name: "app_store_valid",
			cs:   CodeSignDetails{Status: CodeSignAppleAppStore, Integrity: CodeSignIntegrityValid},
			want: CodeSignInstallOk,
		},
		{
			name: "app_store_broken_exec",
			cs:   CodeSignDetails{Status: CodeSignAppleAppStore, Integrity: CodeSignIntegrityExecutableMismatch},
			want: CodeSignInstallInvalid,
		},
		{
			name: "enterprise_valid",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileEnterprise},
			want: CodeSignInstallWarning,
		},
		{
			name: "ad_hoc_valid",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileAdHoc, ProfileDeviceCount: 12},
			want: CodeSignInstallWarning,
		},
		{
			name: "development_valid",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileDevelopment},
			want: CodeSignInstallWarning,
		},
		{
			name: "testflight_valid",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileTestFlight},
			want: CodeSignInstallWarning,
		},
		{
			name: "app_store_upload_blocked",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileAppStoreUpload},
			want: CodeSignInstallInvalid,
		},
		{
			name: "developer_missing_profile_blocked",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid},
			want: CodeSignInstallInvalid,
		},
		{
			name: "developer_profile_expired_blocked",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileEnterprise, ProfileExpired: true},
			want: CodeSignInstallInvalid,
		},
		{
			name: "developer_cert_expired_blocked",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityValid, HasProvisioningProfile: true, ProfileType: ProfileEnterprise, CertExpired: true},
			want: CodeSignInstallInvalid,
		},
		{
			name: "developer_broken_integrity_blocked",
			cs:   CodeSignDetails{Status: CodeSignAppleDeveloper, Integrity: CodeSignIntegrityMetadataMismatch, HasProvisioningProfile: true, ProfileType: ProfileEnterprise},
			want: CodeSignInstallInvalid,
		},
		{
			name: "self_signed_blocked",
			cs:   CodeSignDetails{Status: CodeSignSelfSigned, Integrity: CodeSignIntegrityValid},
			want: CodeSignInstallInvalid,
		},
		{
			name: "invalid_blocked",
			cs:   CodeSignDetails{Status: CodeSignInvalid},
			want: CodeSignInstallInvalid,
		},
		{
			name: "unsigned_blocked",
			cs:   CodeSignDetails{Status: CodeSignUnsigned},
			want: CodeSignInstallInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cs.Installability(); got != tc.want {
				t.Fatalf("Installability() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInspectDetailsDetectsPlatformsAndCompanionWatchApp(t *testing.T) {
	macho := testThinMacho(0, testCodeDirectory("com.example.plat", "TEAM", false), nil)

	tvPath := filepath.Join(t.TempDir(), "tv.ipa")
	writeFixtureZip(t, tvPath, map[string][]byte{
		"Payload/TVApp.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.tv</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>TVApp</string><key>CFBundleSupportedPlatforms</key><array><string>AppleTVOS</string></array><key>UIDeviceFamily</key><array><integer>3</integer></array></dict></plist>`),
		"Payload/TVApp.app/TVApp":      macho,
	})
	tvDetails, err := InspectDetails(tvPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(tvDetails.Platforms) != 1 || tvDetails.Platforms[0] != "tvOS" {
		t.Fatalf("got tvOS platforms %v, want [tvOS]", tvDetails.Platforms)
	}

	watchCompanionPath := filepath.Join(t.TempDir(), "companion.ipa")
	writeFixtureZip(t, watchCompanionPath, map[string][]byte{
		"Payload/Main.app/Info.plist":                       []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.main</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>Main</string><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array><key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array></dict></plist>`),
		"Payload/Main.app/Main":                             macho,
		"Payload/Main.app/Watch/Companion.app/Info.plist":   []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.main.watch</string></dict></plist>`),
	})
	companionDetails, err := InspectDetails(watchCompanionPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"iOS", "iPadOS", "watchOS"}
	if !slices.Equal(companionDetails.Platforms, want) {
		t.Fatalf("got companion platforms %v, want %v", companionDetails.Platforms, want)
	}
}

func TestInspectDetailsRecognizesTvosAndXrosAppStoreCerts(t *testing.T) {
	rootKey, rootCert := testCaCert(t, "Test Apple Root CA")
	interKey, interCert := testIntermediateCert(t, "Apple Worldwide Developer Relations Certification Authority", rootKey, rootCert)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	for _, tc := range []struct {
		name string
		cn   string
		oids []asn1.ObjectIdentifier
		want CodeSignStatus
		inst CodeSignInstallability
	}{
		{
			name: "tvos_store_oid_and_cn",
			cn:   "Apple TVOS Application Signing",
			oids: []asn1.ObjectIdentifier{oidAppleTvosStoreCert},
			want: CodeSignAppleAppStore,
			inst: CodeSignInstallOk,
		},
		{
			name: "xros_store_oid_and_cn",
			cn:   "Apple XROS Application Signing",
			oids: []asn1.ObjectIdentifier{oidAppleXrosStoreCert},
			want: CodeSignAppleAppStore,
			inst: CodeSignInstallOk,
		},
		{
			name: "dev_distribution_oid",
			cn:   "Apple Distribution: Example Org",
			oids: []asn1.ObjectIdentifier{{1, 2, 840, 113_635, 100, 6, 1, 4}},
			want: CodeSignAppleDeveloper,
			inst: CodeSignInstallInvalid,
		},
		{
			name: "dev_iphone_developer_oid",
			cn:   "iPhone Developer: Example",
			oids: []asn1.ObjectIdentifier{{1, 2, 840, 113_635, 100, 6, 1, 2}},
			want: CodeSignAppleDeveloper,
			inst: CodeSignInstallInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leafKey, leafCert := testLeafCertWithOids(t, tc.cn, interKey, interCert, tc.oids)
			if got := isAppStoreLeaf(leafCert); got != (tc.want == CodeSignAppleAppStore) {
				t.Fatalf("isAppStoreLeaf(%s) = %v, want %v", tc.name, got, tc.want == CodeSignAppleAppStore)
			}
			cd := testCodeDirectory("com.example.cert", "TEAMCERT", false)
			cms := testSignedDataBer(t, cd, leafKey, leafCert, interCert, false)
			ipaPath := filepath.Join(t.TempDir(), tc.name+".ipa")
			writeFixtureZip(t, ipaPath, map[string][]byte{
				"Payload/App.app/Info.plist": []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.cert</string><key>CFBundleVersion</key><string>1</string><key>CFBundleExecutable</key><string>App</string></dict></plist>`),
				"Payload/App.app/App":        testThinMacho(0, cd, cms),
			})
			details, err := inspectDetailsWithRoots(ipaPath, pool)
			if err != nil {
				t.Fatal(err)
			}
			if details.CodeSign.Status != tc.want {
				t.Fatalf("status = %q, want %q", details.CodeSign.Status, tc.want)
			}
			if got := (CodeSignDetails{Status: details.CodeSign.Status}).Installability(); got != tc.inst {
				t.Fatalf("Installability(%s) = %q, want %q", details.CodeSign.Status, got, tc.inst)
			}
		})
	}
}
