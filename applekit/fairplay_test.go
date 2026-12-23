package applekit

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"net/http"
	"testing"
)

func buildTestSinf(user, keyId uint32, modelKey [16]byte, name string, righ, innerKey, innerIviv, tmpr []byte) []byte {
	var nameBuf [256]byte
	copy(nameBuf[:], name)
	var outerIviv [16]byte
	copy(outerIviv[:], []byte("0123456789abcdef"))

	h := md5.New()
	h.Write([]byte(name))
	h.Write(outerIviv[:])
	md := h.Sum(nil)

	var hdr [16]byte
	copy(hdr[:], "itun\x00\x00\x00\x0cvers\x00\x00\x00\x01")
	for i := range hdr {
		hdr[i] ^= md[i]
	}
	block, _ := aes.NewCipher(modelKey[:])
	var calcIv [16]byte
	block.Encrypt(calcIv[:], hdr[:])

	var inner []byte
	for _, spec := range []struct {
		tag  string
		data []byte
	}{
		{"key ", innerKey},
		{"iviv", innerIviv},
		{"tmpr", tmpr},
		{"righ", righ},
		{"name", nameBuf[:]},
	} {
		inner = binary.BigEndian.AppendUint32(inner, uint32(len(spec.data)+8))
		inner = append(inner, spec.tag...)
		inner = append(inner, spec.data...)
	}

	trailer := len(inner) % aes.BlockSize
	bodyLen := len(inner) - trailer
	logical := make([]byte, 16+bodyLen+trailer)
	copy(logical[:16], calcIv[:])
	cipher.NewCBCEncrypter(block, calcIv[:]).CryptBlocks(logical[16:16+bodyLen], inner[:bodyLen])

	var userBytes, keyBytes [4]byte
	binary.BigEndian.PutUint32(userBytes[:], user)
	binary.BigEndian.PutUint32(keyBytes[:], keyId)

	var schi []byte
	for _, spec := range []struct {
		tag  string
		data []byte
	}{
		{"user", userBytes[:]},
		{"key ", keyBytes[:]},
		{"iviv", outerIviv[:]},
		{"righ", righ},
		{"name", nameBuf[:]},
		{"priv", logical},
	} {
		schi = binary.BigEndian.AppendUint32(schi, uint32(len(spec.data)+8))
		schi = append(schi, spec.tag...)
		schi = append(schi, spec.data...)
	}

	var outer []byte
	for _, spec := range []struct {
		tag  string
		data []byte
	}{
		{"frma", []byte("apph")},
		{"schm", []byte("\x00\x00\x00\x00itun\x00\x00\x00\x00")},
		{"schi", schi},
		{"sign", make([]byte, 128)},
	} {
		outer = binary.BigEndian.AppendUint32(outer, uint32(len(spec.data)+8))
		outer = append(outer, spec.tag...)
		outer = append(outer, spec.data...)
	}

	var sinf []byte
	sinf = binary.BigEndian.AppendUint32(sinf, uint32(len(outer)+8))
	sinf = append(sinf, "sinf"...)
	sinf = append(sinf, outer...)
	return sinf
}

func TestFairPlayKeySelectionAndVerifyPriv(t *testing.T) {
	const (
		user  uint32 = 0x12345678
		keyId uint32 = 350
	)
	keys := []FairPlayKey{
		{KeyId: 100, ModelKey: [16]byte{1}},
		{KeyId: 350, ModelKey: [16]byte{2}},
		{KeyId: 200, ModelKey: [16]byte{3}},
	}
	if got, ok := SelectDecryptKey(keys, 200); !ok || got.KeyId != 200 {
		t.Fatalf("SelectDecryptKey(200) = (%+v, %t)", got, ok)
	}
	if _, ok := SelectDecryptKey(keys, 999); ok {
		t.Fatal("SelectDecryptKey(999) unexpectedly matched")
	}
	if got, ok := SelectSynthesizeKey(keys); !ok || got.KeyId != 350 {
		t.Fatalf("SelectSynthesizeKey = (%+v, %t)", got, ok)
	}
	if _, ok := SelectSynthesizeKey(nil); ok {
		t.Fatal("SelectSynthesizeKey(nil) unexpectedly matched")
	}

	modelKey := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 1, 2, 3, 4, 5, 6, 7, 8}
	righ := make([]byte, 80)
	copy(righ[:4], "tool")
	rawSinf := buildTestSinf(user, keyId, modelKey, "Appleseum", righ, bytes.Repeat([]byte{0xaa}, 16), bytes.Repeat([]byte{0xbb}, 16), bytes.Repeat([]byte{0xcc}, 16))

	gotUser, gotKeyId, err := SinfSelector(rawSinf)
	if err != nil || gotUser != user || gotKeyId != keyId {
		t.Fatalf("SinfSelector(valid) = (0x%x, %d, %v), want (0x%x, %d, nil)", gotUser, gotKeyId, err, user, keyId)
	}
	if _, _, err := SinfSelector([]byte("invalid")); err == nil {
		t.Fatal("SinfSelector(invalid) unexpectedly succeeded")
	}

	ok, err := VerifySinfPriv(rawSinf, user, keyId, modelKey)
	if err != nil || !ok {
		t.Fatalf("VerifySinfPriv(valid) = (%t, %v), want true", ok, err)
	}

	wrongKey := modelKey
	wrongKey[0] ^= 0xff
	ok, err = VerifySinfPriv(rawSinf, user, keyId, wrongKey)
	if err != nil || ok {
		t.Fatalf("VerifySinfPriv(wrongKey) = (%t, %v), want false", ok, err)
	}

	ok, err = VerifySinfPriv(rawSinf, user+1, keyId, modelKey)
	if err != nil || ok {
		t.Fatalf("VerifySinfPriv(wrongUser) = (%t, %v), want false", ok, err)
	}

	tampered := bytes.Clone(rawSinf)
	tampered[len(tampered)-150] ^= 1
	ok, err = VerifySinfPriv(tampered, user, keyId, modelKey)
	if err != nil || ok {
		t.Fatalf("VerifySinfPriv(tampered) = (%t, %v), want false", ok, err)
	}
}

func TestClassifyMachineAuthorizationError(t *testing.T) {
	if err := classifyMachineAuthorizationError(http.StatusUnauthorized, nil); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired for 401, got %v", err)
	}
	if err := classifyMachineAuthorizationError(http.StatusOK, map[string]any{"failureType": "2015"}); !errors.Is(err, ErrMachineAuthorizationLimit) {
		t.Fatalf("expected ErrMachineAuthorizationLimit for failureType 2015, got %v", err)
	}
	if err := classifyMachineAuthorizationError(http.StatusOK, map[string]any{
		"failureType":     "9999",
		"customerMessage": "You have authorized 5 computers for this Apple Account.",
	}); !errors.Is(err, ErrMachineAuthorizationLimit) {
		t.Fatalf("expected ErrMachineAuthorizationLimit from customerMessage, got %v", err)
	}
	if err := classifyMachineAuthorizationError(http.StatusOK, nil); err != nil {
		t.Fatalf("unexpected error on empty OK plist: %v", err)
	}
}

func TestMachineAuthorizationKeybag(t *testing.T) {
	want := []byte{1, 2, 3, 4}
	got, err := machineAuthorizationKeybag(map[string]any{"keybag": want, "status": int64(0)})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("expected keybag bytes, got (%v, %v)", got, err)
	}
	for _, status := range []any{int64(0), uint64(0)} {
		if _, err := machineAuthorizationKeybag(map[string]any{"status": status}); !errors.Is(err, ErrAccountDrmKeysAbsent) {
			t.Fatalf("expected ErrAccountDrmKeysAbsent for status %T(%v), got %v", status, status, err)
		}
	}
	for _, fields := range []map[string]any{{"status": int64(1)}, {}} {
		if _, err := machineAuthorizationKeybag(fields); err == nil || errors.Is(err, ErrAccountDrmKeysAbsent) {
			t.Fatalf("expected non-absent error for %v, got %v", fields, err)
		}
	}
}
