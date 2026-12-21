package fairplay

import (
	"bytes"
	"testing"
)

func testModel(t *testing.T) *Model {
	t.Helper()
	var cipherKey [16]byte
	for i := range cipherKey {
		cipherKey[i] = byte(i*7 + 1)
	}
	return NewIdentityModel(0x12345678, 5, cipherKey)
}

func TestPrivateRoundtripWithAndWithoutTrailer(t *testing.T) {
	m := testModel(t)
	defer m.Clear()
	if m.User != 0x12345678 || m.Key != 5 {
		t.Fatal("model selector changed")
	}
	for _, trailer := range []int{0, 8} {
		plain := make([]byte, 48+trailer)
		for i := 0; i < 48; i++ {
			plain[i] = byte(i*3 + 7)
		}
		var iv [16]byte
		for i := range iv {
			iv[i] = byte(i*9 + 4)
		}
		record, err := m.EncodePrivate(plain, iv)
		if err != nil {
			t.Fatal(err)
		}
		got, gotIv, err := m.DecodePrivate(record)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plain) || gotIv != iv || len(record) != len(plain)+16 {
			t.Fatal("private record roundtrip failed")
		}
		clear(got)
		clear(plain)
	}
}

func TestPrivateRejectsMalformedRecordAndTrailer(t *testing.T) {
	m := testModel(t)
	defer m.Clear()
	if _, _, err := m.DecodePrivate(make([]byte, 49)); err == nil {
		t.Fatal("unsupported record length accepted")
	}
	bad := make([]byte, 56)
	bad[len(bad)-1] = 1
	if _, _, err := m.DecodePrivate(bad); err == nil {
		t.Fatal("nonzero trailer accepted")
	}
}
