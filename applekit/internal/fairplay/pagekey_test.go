package fairplay

import (
	"bytes"
	"testing"
)

func TestPageEncryptDecryptRoundTripAndSensitivity(t *testing.T) {
	workKey := [16]byte{0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f}
	wrapped := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	iv := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	plain := make([]byte, PageSize)
	for i := range plain {
		plain[i] = byte((i*7 + 3) & 0xff)
	}

	cipherPage, err := EncryptPage(workKey, wrapped, iv, 4, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cipherPage, plain) {
		t.Fatal("expected ciphertext to differ from plaintext")
	}

	decrypted, err := DecryptPage(workKey, wrapped, iv, 4, cipherPage)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatal("decrypted page does not match original plaintext")
	}

	// Wrong page index must produce wrong plaintext.
	wrongIdx, err := DecryptPage(workKey, wrapped, iv, 5, cipherPage)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wrongIdx, plain) {
		t.Fatal("expected wrong page index to fail decryption")
	}

	// 1-bit flip in workKey must produce wrong plaintext.
	badKey := workKey
	badKey[0] ^= 0x01
	wrongKey, err := DecryptPage(badKey, wrapped, iv, 4, cipherPage)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wrongKey, plain) {
		t.Fatal("expected wrong workKey to fail decryption")
	}

	// Invalid page size must error.
	if _, err := DecryptPage(workKey, wrapped, iv, 4, cipherPage[:128]); err == nil {
		t.Fatal("expected error for non-page-sized ciphertext")
	}
}
