package keybag

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func decodeHex(t *testing.T, dst []byte, encoded string) {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) != len(dst) {
		t.Fatalf("invalid %d-byte hex fixture", len(dst))
	}
	copy(dst, raw)
}

func TestSyntheticStagesAndControls(t *testing.T) {
	seedCases := []struct {
		payload string
		hw      string
		dsid    uint64
		blk0    string
		seedOut string
	}{
		{
			payload: "4d180f615944da45892df436d98fa51d2568cc191fa80036e17fbe021e6b8790ed095b8a705f856732e839cf07671416a16a87da",
			hw:      "a79ffb8e01a0",
			dsid:    123_456_789,
			blk0:    "a2b49060bd67d4e1690a7bffa6c5aa99",
			seedOut: "5f2c5e1b9755b4bd8782ea9cdb9d3f83",
		},
		{
			payload: "57bab87273f1598bfecb39e71e366994b458ec855b90234076e79b0b613164a5369c847d956c03cd5b64037f83b4e42b48c1fe15",
			hw:      "2826269dce72",
			dsid:    987_654_321,
			blk0:    "6475b416ded8c8a8b73dedb22125ff3c",
			seedOut: "75177ef89956970645e7a3f447862942",
		},
		{
			payload: "2bb04885b1eaecd1a08c9b70add2118c52ce2126ddb4e4d53d8280b1144fbc15a942c1f813ac30d41838b3a4dd8c3b5193053e0a",
			hw:      "a0127a832d0e",
			dsid:    42,
			blk0:    "d7a836f4490a3cebd4c67944b21eef28",
			seedOut: "333046f7b5a2617ec19491a36b0ead90",
		},
	}
	for i, tc := range seedCases {
		var p [52]byte
		var hw [6]byte
		var wantBlk, wantSeed [16]byte
		decodeHex(t, p[:], tc.payload)
		decodeHex(t, hw[:], tc.hw)
		decodeHex(t, wantBlk[:], tc.blk0)
		decodeHex(t, wantSeed[:], tc.seedOut)

		gotBlk, err := DeriveHardwareSeed(p, hw)
		if err != nil {
			t.Fatalf("case %d DeriveHardwareSeed error: %v", i, err)
		}
		if gotBlk != wantBlk {
			t.Fatalf("case %d blk0 mismatch: %x != %s", i, gotBlk, tc.blk0)
		}
		gotSeed, err := DeriveSeed(p, hw, tc.dsid)
		if err != nil {
			t.Fatalf("case %d DeriveSeed error: %v", i, err)
		}
		if gotSeed != wantSeed {
			t.Fatalf("case %d seedOut mismatch: %x != %s", i, gotSeed, tc.seedOut)
		}
	}

	sessionKeyCases := []struct {
		in  string
		out string
	}{
		{"8b9f9ba0483b77515e7604fae46b915a", "671dd070642b6cd515ce1b97a573e3db"},
		{"eed3458028cb208fca429814b4381d2b", "dcbc2aa0eed9b5db022e16d5323aed3c"},
		{"c250a23a7fc26ea2c78ef051898cb35e", "65782257b7659d3e94ac5c50c11fe7c8"},
	}
	for i, tc := range sessionKeyCases {
		var in, want [16]byte
		decodeHex(t, in[:], tc.in)
		decodeHex(t, want[:], tc.out)
		got := DeriveSessionKey(in)
		if got != want {
			t.Fatalf("session key case %d mismatch: %x != %s", i, got, tc.out)
		}
	}

	bodyDecryptCases := []struct {
		key string
		ct  string
		pt  string
	}{
		{
			key: "55bef55f5330ed86e1007eb112b42063",
			ct:  "3a280ef9406e46d9883cee8f7342bc26",
			pt:  "3f79d56191e5abb2a36aa8d64b161b3d",
		},
		{
			key: "016e681d0ed5d7874484488798b143da",
			ct:  "d0a40d171cc6a6169edd552540ff363602c0d2a94851e269e8248a57c5311a9782cf74e7305d72267578f07b797502ab",
			pt:  "816f7d8da7aac46b0dcbf7c78d0cdd40d4a2149269dbda61f82298e86f281746f79763b704a185892a0848ef6fdbb27a",
		},
		{
			key: "af64851c9e03a567312daef578c68e93",
			ct:  "449bfd011982e472d611c5445d380d74d5b35e16cb6b68f278794142470925b018e72cdcb86cb9d6f581c1dfa5c72e46f24a0edf32c3b7f09f4f1aaa1435f152b3275521bae4c677062cb5e7a6e3ecb8",
			pt:  "9b90e1551ff47f235201fb177fb3898c5b525d9b5749a5f2de3f048391f59cda6435bff7bd6a44fe09358cc24d186d24a57a17552310e874fe1f717b36d69226ec54de430cde082641c9224203763d14",
		},
	}
	for i, tc := range bodyDecryptCases {
		var key [16]byte
		decodeHex(t, key[:], tc.key)
		ct, err := hex.DecodeString(tc.ct)
		if err != nil {
			t.Fatal(err)
		}
		wantPt, err := hex.DecodeString(tc.pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecryptBody(key, ct)
		if err != nil {
			t.Fatalf("body decrypt case %d error: %v", i, err)
		}
		if !bytes.Equal(got, wantPt) {
			t.Fatalf("body decrypt case %d mismatch: %x != %s", i, got, tc.pt)
		}
	}

	var p [52]byte
	var hw [6]byte
	if _, err := Import([]byte{0, 1, 2}, p, hw, 1); err == nil {
		t.Fatal("truncated keybag accepted")
	}
	badHdr := make([]byte, 24)
	if _, err := Import(badHdr, p, hw, 1); err == nil {
		t.Fatal("invalid header keybag accepted")
	}
	unaligned := append([]byte{0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}, make([]byte, 17)...)
	if _, err := Import(unaligned, p, hw, 1); err == nil {
		t.Fatal("unaligned keybag ciphertext accepted")
	}
}

func TestImportSyntheticRoundTrip(t *testing.T) {
	const dsid uint64 = 123_456_789
	var payload [52]byte
	decodeHex(t, payload[:], "4d180f615944da45892df436d98fa51d2568cc191fa80036e17fbe021e6b8790ed095b8a705f856732e839cf07671416a16a87da")
	var hardware [6]byte
	decodeHex(t, hardware[:], "a79ffb8e01a0")

	seed, err := DeriveSeed(payload, hardware, dsid)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey := DeriveSessionKey(seed)

	innerSidb := append(bytes.Clone(cryptoParams.InnerVersion[:]), []byte("synthetic-sidb")...)
	rawLen := 1 + 4 + 4 + 4 + len(innerSidb) + 20
	padLen := (aes.BlockSize - rawLen%aes.BlockSize) % aes.BlockSize
	plain := make([]byte, rawLen+padLen)
	plain[0] = byte(padLen)
	copy(plain[1:5], cryptoParams.InnerHeader[:])
	binary.BigEndian.PutUint32(plain[9:13], uint32(len(innerSidb)))
	copy(plain[13:13+len(innerSidb)], innerSidb)
	mac := hmac.New(sha1.New, cryptoParams.HmacSha1Key[:])
	mac.Write(plain[1 : 13+len(innerSidb)])
	copy(plain[13+len(innerSidb):rawLen], mac.Sum(nil))

	block, err := aes.NewCipher(sessionKey[:])
	if err != nil {
		t.Fatal(err)
	}
	// Use arbitrary session bytes at keybag[4:8] to ensure they are not hard-coded.
	kb := make([]byte, 8+len(plain))
	copy(kb[:4], cryptoParams.OuterHeader[:])
	copy(kb[4:8], []byte{0x11, 0x22, 0x33, 0x44})
	cipher.NewCBCEncrypter(block, cryptoParams.BodyIv[:]).CryptBlocks(kb[8:], plain)

	got, err := Import(kb, payload, hardware, dsid)
	if err != nil {
		t.Fatalf("synthetic Import failed: %v", err)
	}
	if !bytes.Equal(got, innerSidb) {
		t.Fatalf("synthetic Import mismatch: got %x, want %x", got, innerSidb)
	}

	badVersion := bytes.Clone(kb)
	badVersion[3] ^= 1
	if _, err := Import(badVersion, payload, hardware, dsid); err == nil {
		t.Fatal("unsupported outer version accepted")
	}
	tampered := bytes.Clone(kb)
	tampered[len(tampered)-1] ^= 1
	if _, err := Import(tampered, payload, hardware, dsid); err == nil {
		t.Fatal("tampered keybag accepted")
	}
	for _, idx := range []int{4, 20} {
		wrongPayload := payload
		wrongPayload[idx] ^= 1
		if _, err := Import(kb, wrongPayload, hardware, dsid); err == nil {
			t.Fatalf("wrong kbsync payload[%d] accepted", idx)
		}
	}
	wrongHardware := hardware
	wrongHardware[0] ^= 1
	if _, err := Import(kb, payload, wrongHardware, dsid); err == nil {
		t.Fatal("wrong hardware identity accepted")
	}
	if _, err := Import(kb, payload, hardware, dsid+1); err == nil {
		t.Fatal("wrong DSID accepted")
	}
}
