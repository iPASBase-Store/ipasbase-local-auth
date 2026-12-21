package fairplay

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

const (
	// PageSize is the FairPlay Mach-O encrypted page size in bytes.
	PageSize = 4_096
)

const (
	uint32LowMask = 0xffff
)

var (
	roundSelectors = [4][4][2]int{
		{{0, 1}, {2, 3}, {4, 5}, {6, 7}},
		{{2, 1}, {0, 3}, {4, 7}, {6, 5}},
		{{2, 0}, {4, 1}, {6, 3}, {7, 5}},
		{{1, 2}, {4, 0}, {7, 3}, {5, 6}},
	}
	roundConstants = [4]uint32{0x68547c2e, 0x7e05e1de, 0xd495038b, 0x0ab24add}
	finalSelectors = [4][4]int{{0, 1, 2, 3}, {0, 2, 4, 6}, {0, 3, 5, 7}, {4, 5, 6, 7}}
	finalConstants = [4]uint32{0x5b7198c7, 0xeb5de22c, 0x0f8aa8fa, 0xf6e1bb3f}
)

// DerivePageKey computes the 16-byte AES-128 key for one 4096-byte FairPlay page
// from the app's 16-byte inner work key, the SUPF/SUPP wrapped record, and the page index.
func DerivePageKey(workKey, wrapped [16]byte, absPageIndex uint32) ([16]byte, error) {
	var pageKey [16]byte
	block, err := aes.NewCipher(workKey[:])
	if err != nil {
		return pageKey, err
	}

	var pageOffset [8]byte
	binary.BigEndian.PutUint64(pageOffset[:], uint64(absPageIndex)*PageSize)

	var s0, s1, s2 [16]byte
	copy(s0[:8], wrapped[8:16])
	copy(s0[8:], pageOffset[:])
	s1 = wrapped
	copy(s2[:8], pageOffset[:])
	copy(s2[8:], wrapped[:8])

	var e0, e1, e2 [16]byte
	block.Encrypt(e0[:], s0[:])
	block.Encrypt(e1[:], s1[:])
	block.Encrypt(e2[:], s2[:])

	a := unpackWords(e0)
	b := unpackWords(e1)
	c := unpackWords(e2)

	mixed := mixWords(xorWords(mixWords(xorWords(mixWords(a), b)), c))
	for i := range 8 {
		binary.BigEndian.PutUint16(pageKey[i*2:(i+1)*2], mixed[i])
	}
	clear(s0[:])
	clear(s1[:])
	clear(s2[:])
	clear(e0[:])
	clear(e1[:])
	clear(e2[:])
	return pageKey, nil
}

// DecryptPage decrypts one 4096-byte Mach-O page using the derived FairPlay page key and IV.
func DecryptPage(workKey, wrapped, iv [16]byte, absPageIndex uint32, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != PageSize {
		return nil, errors.New("fairplay: invalid page size")
	}
	pageKey, err := DerivePageKey(workKey, wrapped, absPageIndex)
	if err != nil {
		return nil, err
	}
	defer clear(pageKey[:])

	block, err := aes.NewCipher(pageKey[:])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, PageSize)
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plain, ciphertext)
	return plain, nil
}

// EncryptPage encrypts one 4096-byte Mach-O page using the derived FairPlay page key and IV.
func EncryptPage(workKey, wrapped, iv [16]byte, absPageIndex uint32, plaintext []byte) ([]byte, error) {
	if len(plaintext) != PageSize {
		return nil, errors.New("fairplay: invalid page size")
	}
	pageKey, err := DerivePageKey(workKey, wrapped, absPageIndex)
	if err != nil {
		return nil, err
	}
	defer clear(pageKey[:])

	block, err := aes.NewCipher(pageKey[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, PageSize)
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(out, plaintext)
	return out, nil
}

func unpackWords(raw [16]byte) [8]uint16 {
	var out [8]uint16
	for i := range 8 {
		out[i] = binary.BigEndian.Uint16(raw[i*2 : (i+1)*2])
	}
	return out
}

func xorWords(a, b [8]uint16) [8]uint16 {
	var out [8]uint16
	for i := range 8 {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func mixWords(state [8]uint16) [8]uint16 {
	src := state
	for r := range 4 {
		var dst [8]uint16
		for j, pair := range roundSelectors[r] {
			mixed := uint32(src[pair[0]]) + uint32(src[pair[1]])
			square := uint64(mixed) * uint64(mixed)
			x := uint32(square) ^ (mixed >> 16) ^ roundConstants[j]
			dst[j*2] = uint16(x & uint32LowMask)
			dst[j*2+1] = uint16(x >> 16)
		}
		src = dst
	}
	var dst [8]uint16
	for j, quartet := range finalSelectors {
		a := (uint32(src[quartet[1]]) << 16) | uint32(src[quartet[0]])
		b := (uint32(src[quartet[3]]) << 16) | uint32(src[quartet[2]])
		mixed := uint64(a + b)
		square := mixed * mixed
		x := uint32(square) ^ uint32(square>>32) ^ finalConstants[j]
		dst[j*2] = uint16(x & uint32LowMask)
		dst[j*2+1] = uint16(x >> 16)
	}
	return xorWords(state, dst)
}
