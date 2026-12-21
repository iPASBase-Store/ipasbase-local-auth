package sidb

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"math/rand"
	"testing"
)

func TestBuildSidbContainerRoundTripAndRejectCorruption(t *testing.T) {
	hardware := [6]byte{0x02, 0x19, 0x28, 0x37, 0x46, 0x55}
	tree := minimalSidbTreeForTest(t, hardware)
	defer clear(tree)

	container, layout, err := BuildContainer(hardware, tree, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(container)
	if layout.PayloadBytes != len(tree) || layout.CodecBytes < 14 || layout.SelectedSlot < 0 || layout.SelectedSlot >= layout.SelectorModulus {
		t.Fatalf("invalid generated SIDB layout: %+v", layout)
	}

	source, decodedLayout, err := DeriveOuter(container, hardware)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(source)
	decoded, err := DecodeWithSource(container, source, decodedLayout.CodecBytes, decodedLayout.SelectedSlot)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(decoded)
	if !bytes.Equal(decoded, tree) {
		t.Fatal("generated SIDB did not recover the supplied tree")
	}

	changed := bytes.Clone(decoded)
	changed[len(changed)-1] ^= 1
	defer clear(changed)
	resealed, err := ResealWithSource(container, source, decodedLayout.CodecBytes, decodedLayout.SelectedSlot, changed)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(resealed)
	redecoded, err := DecodeWithSource(resealed, source, decodedLayout.CodecBytes, decodedLayout.SelectedSlot)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(redecoded)
	if !bytes.Equal(redecoded, changed) {
		t.Fatal("resealed SIDB did not recover the updated body")
	}

	corrupted := bytes.Clone(resealed)
	corrupted[len(corrupted)-1] ^= 1
	defer clear(corrupted)
	corruptSource, corruptLayout, err := DeriveOuter(corrupted, hardware)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(corruptSource)
	if _, err := DecodeWithSource(corrupted, corruptSource, corruptLayout.CodecBytes, corruptLayout.SelectedSlot); err == nil {
		t.Fatal("corrupted SIDB authentication tag was accepted")
	}
}

func minimalSidbTreeForTest(t *testing.T, hardware [6]byte) []byte {
	t.Helper()
	root := RootCursor(hardware)
	tree := make([]byte, 32)
	lengthWord := uint32(5<<27) | 20
	for index := range 4 {
		shift := uint(24 - 8*index)
		tree[root+index] = byte(lengthWord>>shift) ^ TreeMaskByte(root+index)
	}
	for index := range 2 {
		offset := root + 14 + index
		tree[offset] = TreeMaskByte(offset)
	}
	if _, err := ParseTree(tree, root); err != nil {
		clear(tree)
		t.Fatalf("build minimal SIDB tree: %v", err)
	}
	return tree
}

func TestGenerateCodecAndDeriveRoundTrip(t *testing.T) {
	hardware := [6]byte{0x02, 0x19, 0x28, 0x37, 0x46, 0x55}
	codec, generatedSource, generatedLayout, err := GenerateCodec(hardware, rand.New(rand.NewSource(1)))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(codec)
	defer clear(generatedSource)

	if len(codec) != generatedLayout.CodecBytes || generatedLayout.CodecBytes < 14 {
		t.Fatalf("unexpected generated codec length: %d (layout=%+v)", len(codec), generatedLayout)
	}
	if generatedLayout.SelectedSlot < 0 || generatedLayout.SelectedSlot >= generatedLayout.SelectorModulus {
		t.Fatalf("invalid generated selected slot: %+v", generatedLayout)
	}

	// Build a minimal 32-byte aligned synthetic container with the generated codec.
	container := make([]byte, 4+len(codec)+32+trailerBytes)
	binary.BigEndian.PutUint32(container[:4], ContainerVersion)
	copy(container[4:], codec)
	defer clear(container)

	derivedSource, derivedLayout, err := DeriveOuter(container, hardware)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(derivedSource)

	if !bytes.Equal(derivedSource, generatedSource) {
		t.Fatal("derived source differs from generated source")
	}
	if derivedLayout.CodecBytes != generatedLayout.CodecBytes ||
		derivedLayout.PayloadBytes != 32 ||
		derivedLayout.SelectedSlot != generatedLayout.SelectedSlot ||
		derivedLayout.RootCursor != generatedLayout.RootCursor {
		t.Fatalf("layout mismatch: derived=%+v generated=%+v", derivedLayout, generatedLayout)
	}

	// Wrong hardware must fail or produce a different source.
	wrongHardware := [6]byte{0x02, 0x19, 0x28, 0x37, 0x46, 0x56}
	if wrongSource, _, err := DeriveOuter(container, wrongHardware); err == nil {
		defer clear(wrongSource)
		if bytes.Equal(wrongSource, generatedSource) {
			t.Fatal("wrong hardware reproduced the same selection source")
		}
	}

	// Truncated or wrong-version containers must be rejected.
	if _, _, err := DeriveOuter(container[:16], hardware); err == nil {
		t.Fatal("accepted truncated container")
	}
	badVersion := bytes.Clone(container)
	badVersion[3] ^= 1
	if _, _, err := DeriveOuter(badVersion, hardware); err == nil {
		t.Fatal("accepted container with unsupported version")
	}
}

func TestRootCursorRangeAndDeterminism(t *testing.T) {
	for seed := range 32 {
		hw := [6]byte{byte(seed), byte(seed * 3), byte(seed * 7), byte(seed + 11), byte(seed * 13), byte(seed ^ 0x5a)}
		first := RootCursor(hw)
		second := RootCursor(hw)
		if first != second {
			t.Fatalf("non-deterministic RootCursor for %x: %d != %d", hw, first, second)
		}
		if first < 1 || first > 12 {
			t.Fatalf("RootCursor out of [1, 12] range for %x: %d", hw, first)
		}
	}
}

func TestExtractAccountKeysRoundTrip(t *testing.T) {
	const (
		wantUser  uint32 = 0x12345678
		wantKeyId uint32 = 777_123
	)
	hardware := [6]byte{0x02, 0x19, 0x28, 0x37, 0x46, 0x55}
	wantModelKey := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	classKey, err := ClassKey(hardware, wantUser, wantKeyId)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(classKey[:])
	clear(classKey[:])
	if err != nil {
		t.Fatal(err)
	}
	var enc [16]byte
	block.Encrypt(enc[:], wantModelKey[:])

	var keyValue [16]byte
	for word := range 4 {
		v := binary.BigEndian.Uint32(enc[4*word:])
		binary.BigEndian.PutUint32(keyValue[4*word:], (v-wordBias)*wordScaleInv)
	}

	rng := rand.New(rand.NewSource(7))
	fields := AccountFields{
		UserId:   wantUser,
		KeyId:    wantKeyId,
		KeyValue: keyValue,
		Random:   make([]byte, 16),
		RandomId: 1,
	}
	rng.Read(fields.Guid[:])
	rng.Read(fields.DeviceValue[:])
	rng.Read(fields.KeySignature[:])
	rng.Read(fields.Integrity[:])
	rng.Read(fields.Random)

	tree, err := BuildAccountTree(hardware, fields, rng)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(tree)

	container, _, err := BuildContainer(hardware, tree, rng)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(container)

	source, decLayout, err := DeriveOuter(container, hardware)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(source)

	decoded, err := DecodeWithSource(container, source, decLayout.CodecBytes, decLayout.SelectedSlot)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(decoded)

	user, keys, err := ExtractAccountKeys(decoded, hardware)
	if err != nil {
		t.Fatal(err)
	}
	if user != wantUser {
		t.Fatalf("user mismatch: got %#x, want %#x", user, wantUser)
	}
	if len(keys) != 1 || keys[0].KeyId != wantKeyId || keys[0].ModelKey != wantModelKey {
		t.Fatalf("extracted keys mismatch: got %+v", keys)
	}
}
