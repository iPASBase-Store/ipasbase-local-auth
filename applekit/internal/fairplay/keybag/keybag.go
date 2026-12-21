// Package keybag implements FairPlay Store keybag decryption and authentication.
package keybag

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"embed"
	"encoding/binary"
	"errors"

	"github.com/hyperion-cs/appleseum/applekit/internal/cryptoutil"
)

type kdfParameters struct {
	Init0      [6]byte
	ConstTail  [8]byte
	WorkHead   [64]byte
	WorkMid    [64]byte
	WorkTail   [64]byte
	SrcMask32  [32]byte
	SrcTail200 [200]byte
	Suffix7    [7]byte
	Md5Mask    [16]byte
}

type cryptoParameters struct {
	SessionKey   [16]byte
	BodyIv       [16]byte
	HmacSha1Key  [16]byte
	InnerHeader  [4]byte
	InnerVersion [4]byte
	OuterHeader  [4]byte
}

//go:embed assets/*.bin
var embeddedAssets embed.FS

var (
	kdfParams       = cryptoutil.ReadAsset[kdfParameters](embeddedAssets, "assets/kdf.bin")
	cryptoParams    = cryptoutil.ReadAsset[cryptoParameters](embeddedAssets, "assets/crypto.bin")
	sessionKeyBlock = cryptoutil.Aes128(cryptoParams.SessionKey)
)

// DecryptBody decrypts the Store keybag body using the derived 16-byte AES-128 session key.
func DecryptBody(sessionKey [16]byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("keybag: ciphertext must be a non-empty multiple of 16 bytes")
	}
	block, err := aes.NewCipher(sessionKey[:])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, cryptoParams.BodyIv[:]).CryptBlocks(plain, ciphertext)
	return plain, nil
}

func authenticateInnerSidb(plain []byte) ([]byte, error) {
	if len(plain) < 33 {
		return nil, errors.New("keybag: inner container framing is truncated")
	}
	padLen := int(plain[0])
	if !bytes.Equal(plain[1:5], cryptoParams.InnerHeader[:]) {
		return nil, errors.New("keybag: invalid inner container header")
	}
	if binary.BigEndian.Uint32(plain[5:9]) != 0 {
		return nil, errors.New("keybag: invalid inner reserved field")
	}
	bodyLen := int(binary.BigEndian.Uint32(plain[9:13]))
	if bodyLen < 4 || len(plain) < 33+padLen || len(plain)-33-padLen != bodyLen {
		return nil, errors.New("keybag: invalid inner body or padding length")
	}
	digestEnd := 13 + bodyLen + 20
	for _, b := range plain[digestEnd : digestEnd+padLen] {
		if b != 0 {
			return nil, errors.New("keybag: inner container padding is nonzero")
		}
	}
	mac := hmac.New(sha1.New, cryptoParams.HmacSha1Key[:])
	mac.Write(plain[1 : 13+bodyLen])
	expected := mac.Sum(nil)
	defer clear(expected)
	if !hmac.Equal(expected, plain[13+bodyLen:digestEnd]) {
		return nil, errors.New("keybag: inner container HMAC-SHA1 verification failed")
	}
	sidb := bytes.Clone(plain[13 : 13+bodyLen])
	if !bytes.Equal(sidb[:4], cryptoParams.InnerVersion[:]) {
		clear(sidb)
		return nil, errors.New("keybag: unexpected SC Info.sidb format version")
	}
	return sidb, nil
}

// Import decrypts and authenticates an Apple Store keybag using the session's
// 52-byte kbsync payload, 6-byte hardware identifier, and account DSID,
// returning the raw 0x0007000b SC Info.sidb container.
func Import(keybag []byte, payload [52]byte, hardware [6]byte, dsid uint64) ([]byte, error) {
	if len(keybag) < 8 {
		return nil, errors.New("keybag: framing is truncated")
	}
	if !bytes.Equal(keybag[:4], cryptoParams.OuterHeader[:]) {
		return nil, errors.New("keybag: unsupported outer keybag header")
	}
	ciphertext := keybag[8:]
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("keybag: ciphertext length is not a multiple of 16 bytes")
	}

	seed, err := DeriveSeed(payload, hardware, dsid)
	if err != nil {
		return nil, err
	}
	defer clear(seed[:])

	sessionKey := DeriveSessionKey(seed)
	defer clear(sessionKey[:])

	plain, err := DecryptBody(sessionKey, ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	return authenticateInnerSidb(plain)
}
