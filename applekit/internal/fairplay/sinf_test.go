package fairplay

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"encoding/binary"
	"testing"
)

func syntheticSinf(t *testing.T, m *Model, key [16]byte, rights []byte) []byte {
	t.Helper()
	var inner []byte
	var err error
	var name [256]byte
	copy(name[:], "synthetic-app")
	for _, field := range []struct {
		tag  string
		data []byte
	}{
		{"key ", key[:]}, {"iviv", bytes.Repeat([]byte{1}, 16)},
		{"tmpr", bytes.Repeat([]byte{2}, 16)}, {"righ", rights}, {"name", name[:]},
	} {
		inner, err = appendAtom(inner, field.tag, field.data)
		if err != nil {
			t.Fatal(err)
		}
	}
	outerIv := bytes.Repeat([]byte{3}, 16)
	seed := md5.Sum(append(append([]byte(nil), []byte("synthetic-app")...), outerIv...))
	header := [16]byte{'i', 't', 'u', 'n', 0, 0, 0, 12, 'v', 'e', 'r', 's', 0, 0, 0, 1}
	for i := range header {
		header[i] ^= seed[i]
	}
	block, err := aes.NewCipher(m.cipherKey[:])
	if err != nil {
		t.Fatal(err)
	}
	var iv [16]byte
	block.Encrypt(iv[:], header[:])
	private, err := m.EncodePrivate(inner, iv)
	if err != nil {
		t.Fatal(err)
	}
	var user, selector [4]byte
	binary.BigEndian.PutUint32(user[:], m.User)
	binary.BigEndian.PutUint32(selector[:], m.Key)
	var scheme []byte
	for _, field := range []struct {
		tag  string
		data []byte
	}{
		{"user", user[:]}, {"key ", selector[:]},
		{"iviv", outerIv}, {"righ", rights},
		{"name", name[:]}, {"priv", private},
	} {
		scheme, err = appendAtom(scheme, field.tag, field.data)
		if err != nil {
			t.Fatal(err)
		}
	}
	body, err := appendAtom(nil, "schi", scheme)
	if err != nil {
		t.Fatal(err)
	}
	root, err := appendAtom(nil, "sinf", body)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSinfTamperedRightsAndIviv(t *testing.T) {
	m := testModel(t)
	defer m.Clear()
	var targetKey [16]byte
	copy(targetKey[:], "target-key-16byt")
	result := syntheticSinf(t, m, targetKey, bytes.Repeat([]byte{4}, 80))

	// The encrypted private body cannot validate against altered rights or outer iviv.
	for _, targetTag := range []string{"righ", "iviv"} {
		bad := bytes.Clone(result)
		parsed, _ := ParseSinf(bad)
		for _, item := range parsed.scheme {
			if item.tag == targetTag {
				bad[item.start+8] ^= 1
				break
			}
		}
		parsed, err := ParseSinf(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parsed.ContentKey(m); err == nil {
			t.Fatalf("altered %s accepted", targetTag)
		}
	}
}

func TestExtractRecipeAndSynthesizeSinfRoundTrip(t *testing.T) {
	const (
		targetDsid  uint64 = 0x11223344_aabbccdd
		targetUser  uint32 = 0xaabbccdd
		targetKeyId uint32 = 9_876_543
	)
	sourceModel := testModel(t)
	defer sourceModel.Clear()

	var appKey [16]byte
	copy(appKey[:], "fairplay-app-key")
	rights := make([]byte, 80)
	copy(rights[0:4], "tran")
	binary.BigEndian.PutUint32(rights[4:8], 0x11223344)
	copy(rights[8:12], "hi32")
	binary.BigEndian.PutUint32(rights[12:16], 0x55667788)
	copy(rights[16:20], "song")
	binary.BigEndian.PutUint32(rights[20:24], 1_234_567)

	srcRaw := syntheticSinf(t, sourceModel, appKey, rights)
	srcSinf, err := ParseSinf(srcRaw)
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := srcSinf.ExtractRecipe(sourceModel)
	if err != nil {
		t.Fatal(err)
	}
	defer recipe.Clear()

	if recipe.InnerKey != appKey {
		t.Fatalf("unexpected extracted inner key: got %x want %x", recipe.InnerKey, appKey)
	}
	if binary.BigEndian.Uint32(recipe.Righ[4:8]) != 0 || binary.BigEndian.Uint32(recipe.Righ[12:16]) != 0 {
		t.Fatal("expected ExtractRecipe to clear tran and hi32 in recipe.Righ")
	}

	var targetModelKey [16]byte
	copy(targetModelKey[:], "target-model-key")

	synthesized, err := SynthesizeSinf(recipe, targetDsid, targetUser, targetKeyId, targetModelKey, "")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSinf(synthesized)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(parsed.Field("user")) != targetUser {
		t.Fatalf("unexpected target user field")
	}
	if binary.BigEndian.Uint32(parsed.Field("key ")) != targetKeyId {
		t.Fatalf("unexpected target key field")
	}
	outRigh := parsed.Field("righ")
	if binary.BigEndian.Uint32(outRigh[4:8]) != 0 {
		t.Fatalf("expected tran=0 in synthesized SINF, got %x", outRigh[4:8])
	}
	if binary.BigEndian.Uint32(outRigh[12:16]) != uint32(targetDsid>>32) {
		t.Fatalf("expected hi32=%x, got %x", uint32(targetDsid>>32), outRigh[12:16])
	}
	for _, outer := range parsed.outer {
		if outer.tag == "sign" {
			sign := parsed.raw[outer.start+8 : outer.end]
			if len(sign) != 128 || !allZero(sign) {
				t.Fatalf("expected 128-byte zero sign, got len=%d", len(sign))
			}
		}
	}
	targetModel := NewIdentityModel(targetUser, targetKeyId, targetModelKey)
	defer targetModel.Clear()
	gotKey, err := parsed.ContentKey(targetModel)
	if err != nil || gotKey != appKey {
		t.Fatalf("target ContentKey failed: key=%x err=%v", gotKey, err)
	}

	wrongModel := NewIdentityModel(targetUser, targetKeyId, [16]byte{0xff})
	defer wrongModel.Clear()
	if _, err := parsed.ContentKey(wrongModel); err == nil {
		t.Fatal("expected wrong model key to be rejected")
	}
}

func TestCleanRighInsertsHi32WhenMissingFor64BitDsid(t *testing.T) {
	// 80-byte righ without hi32 ending with opaque 8-byte trailer (like Pobeda).
	righ := make([]byte, 80)
	tags := []string{"veID", "plat", "aver", "tran", "sing", "song", "tool", "medi", "mode"}
	for i, tag := range tags {
		copy(righ[i*8:i*8+4], tag)
	}
	binary.BigEndian.PutUint32(righ[3*8+4:3*8+8], 0xdeadbeef)
	copy(righ[72:76], []byte{0x8a, 0x34, 0x79, 0x5b})
	binary.BigEndian.PutUint32(righ[76:80], 0xffffffef)

	cleaned, err := CleanRigh(righ, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleaned) != 80 {
		t.Fatalf("CleanRigh(dsid=0) len = %d, want 80", len(cleaned))
	}
	if binary.BigEndian.Uint32(cleaned[3*8+4:3*8+8]) != 0 {
		t.Fatal("expected tran to be zeroed")
	}

	// 32-bit target DSID keeps 80 bytes without inserting hi32.
	low32, err := CleanRigh(cleaned, 0x12345678)
	if err != nil {
		t.Fatal(err)
	}
	if len(low32) != 80 {
		t.Fatalf("CleanRigh(32-bit dsid) len = %d, want 80", len(low32))
	}

	// 64-bit target DSID inserts hi32 right after mode and before 8a34795b.
	withHi, err := CleanRigh(cleaned, 0x00000004_12345678)
	if err != nil {
		t.Fatal(err)
	}
	if len(withHi) != 88 {
		t.Fatalf("CleanRigh(64-bit dsid) len = %d, want 88", len(withHi))
	}
	if string(withHi[72:76]) != "hi32" || binary.BigEndian.Uint32(withHi[76:80]) != 4 {
		t.Fatalf("unexpected hi32 slot: tag=%q val=%x", string(withHi[72:76]), withHi[76:80])
	}
	if !bytes.Equal(withHi[80:84], []byte{0x8a, 0x34, 0x79, 0x5b}) || binary.BigEndian.Uint32(withHi[84:88]) != 0xffffffef {
		t.Fatalf("expected opaque tail preserved after hi32, got %x", withHi[80:88])
	}

	// Full SynthesizeSinf round-trip using 80-byte recipe + 64-bit target DSID.
	var appKey, innerIviv, modelKey [16]byte
	copy(appKey[:], "fairplay-app-key")
	copy(innerIviv[:], "inner-iviv-16by!")
	copy(modelKey[:], "target-model-key")
	sinfRaw, err := SynthesizeSinf(SinfRecipe{
		InnerKey:  appKey,
		InnerIviv: innerIviv,
		Righ:      cleaned,
	}, 0x00000004_12345678, 0x12345678, 7, modelKey, "")
	if err != nil {
		t.Fatalf("SynthesizeSinf: %v", err)
	}
	parsed, err := ParseSinf(sinfRaw)
	if err != nil {
		t.Fatalf("ParseSinf: %v", err)
	}
	tm := NewIdentityModel(0x12345678, 7, modelKey)
	defer tm.Clear()
	gotKey, err := parsed.ContentKey(tm)
	if err != nil || gotKey != appKey {
		t.Fatalf("ContentKey = (%x, %v), want %x", gotKey, err, appKey)
	}
}
