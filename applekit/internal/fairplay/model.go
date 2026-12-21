// Package fairplay implements FairPlay enrollment model and SINF license handling.
package fairplay

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

const (
	tableSize = 16 * 256
)

// Model contains the account's FairPlay private-record transform. Its source
// must be authenticated enrollment state; a SINF alone cannot create a model.
// Model is immutable after parsing and can be shared between goroutines.
type Model struct {
	User uint32
	Key  uint32

	cipherKey [16]byte
	whitening [16]byte
	decode    [tableSize]byte
	encode    [tableSize]byte
}

func initIdentityTables(m *Model) {
	for row := range 16 {
		for index := range 256 {
			m.decode[row*256+index] = byte(index)
			m.encode[row*256+index] = byte(index)
		}
	}
}

// NewIdentityModel constructs an identity-table Model with the given user, key, and AES cipher key.
func NewIdentityModel(user, key uint32, cipherKey [16]byte) *Model {
	m := &Model{
		User:      user,
		Key:       key,
		cipherKey: cipherKey,
	}
	initIdentityTables(m)
	return m
}

// Clear removes the secret transform from the model. Callers must ensure no
// concurrent operation uses the model while it is cleared.
func (m *Model) Clear() {
	if m != nil {
		*m = Model{}
	}
}

// DecodePrivate returns the inner atom stream and the logical CBC IV. The
// returned bytes contain the application's content key and must be cleared
// after use. The eight-byte zero trailer is retained when present.
func (m *Model) DecodePrivate(record []byte) ([]byte, [16]byte, error) {
	var iv [16]byte
	if m == nil || len(record) < 48 {
		return nil, iv, errors.New("fairplay: invalid private record")
	}
	trailer := (len(record) - 16) % aes.BlockSize
	if trailer != 0 && trailer != 8 {
		return nil, iv, errors.New("fairplay: unsupported private trailer")
	}
	if !allZero(record[len(record)-trailer:]) {
		return nil, iv, errors.New("fairplay: nonzero private trailer")
	}
	logical := make([]byte, len(record)-trailer)
	for i, value := range record[:len(logical)] {
		row := i % aes.BlockSize
		logical[i] = m.decode[row*256+int(value^m.whitening[row])]
	}
	copy(iv[:], logical[:16])
	block, err := aes.NewCipher(m.cipherKey[:])
	if err != nil {
		clear(logical)
		return nil, iv, err
	}
	plain := make([]byte, len(logical)-16+trailer)
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plain[:len(logical)-16], logical[16:])
	clear(logical)
	return plain, iv, nil
}

// EncodePrivate is the inverse transform of DecodePrivate for a supplied
// plaintext and logical IV. The plaintext and IV remain the caller's secret.
func (m *Model) EncodePrivate(plain []byte, iv [16]byte) ([]byte, error) {
	if m == nil || len(plain) < 32 {
		return nil, errors.New("fairplay: invalid private plaintext")
	}
	trailer := len(plain) % aes.BlockSize
	if trailer != 0 && trailer != 8 {
		return nil, errors.New("fairplay: unsupported plaintext trailer")
	}
	if !allZero(plain[len(plain)-trailer:]) {
		return nil, errors.New("fairplay: nonzero plaintext trailer")
	}
	bodySize := len(plain) - trailer
	logical := make([]byte, 16+bodySize)
	copy(logical[:16], iv[:])
	block, err := aes.NewCipher(m.cipherKey[:])
	if err != nil {
		clear(logical)
		return nil, err
	}
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(logical[16:], plain[:bodySize])
	record := make([]byte, len(logical)+trailer)
	for i, value := range logical {
		row := i % aes.BlockSize
		record[i] = m.encode[row*256+int(value)] ^ m.whitening[row]
	}
	clear(logical)
	return record, nil
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}
