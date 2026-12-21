package sidb

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

var bodyBlockMask = func() [16]byte {
	var mask [16]byte
	for i := range mask {
		mask[i] = bodyCrypto.OutputMask[i] ^ bodyCrypto.InputChainXor[i]
	}
	return mask
}()

func xorBlocks(buf []byte, mask [16]byte) {
	for i := range buf {
		buf[i] ^= mask[i%16]
	}
}

func DeriveBodyKey(source []byte, slot int) ([16]byte, error) {
	var bodyKey [16]byte
	if len(source) < 48 || len(source) > 32+16*18 || (len(source)-32)%16 != 0 ||
		slot < 0 || slot >= (len(source)-32)/16 {
		return bodyKey, errors.New("sidb: invalid source geometry")
	}
	buf := make([]byte, 16*(slot+1))
	defer clear(buf)
	for i := range buf {
		buf[i] = source[32+i] ^ 0x1b
	}
	cipher.NewCBCEncrypter(stateBlock, bodyCrypto.StateIv[:]).CryptBlocks(buf, buf)
	selectionBlock.Encrypt(bodyKey[:], buf[len(buf)-16:])
	return bodyKey, nil
}

func DecodeWithSource(container, source []byte, codecBytes, slot int) ([]byte, error) {
	if codecBytes < 14 || codecBytes > 373 || len(container) < 4+codecBytes+16+16 ||
		binary.BigEndian.Uint32(container[:4]) != ContainerVersion ||
		len(source) < 48 || len(source) > 32+16*18 || (len(source)-32)%16 != 0 ||
		slot < 0 || slot >= (len(source)-32)/16 ||
		slot != int(container[4+codecBytes-1])%((len(source)-32)/16) {
		return nil, errors.New("sidb: invalid source geometry")
	}
	body := container[4+codecBytes : len(container)-16]
	if len(body) == 0 || len(body) > maxPayloadBytes || len(body)%16 != 0 {
		return nil, errors.New("sidb: invalid body geometry")
	}

	expectedTag, err := AuthenticationTag(source, container[:len(container)-16])
	if err != nil {
		return nil, err
	}
	valid := subtle.ConstantTimeCompare(expectedTag[:], container[len(container)-16:]) == 1
	clear(expectedTag[:])
	if !valid {
		return nil, errors.New("sidb: authentication failed")
	}

	bodyKey, err := DeriveBodyKey(source, slot)
	if err != nil {
		return nil, err
	}
	defer clear(bodyKey[:])
	bodyCipher, err := aes.NewCipher(bodyKey[:])
	if err != nil {
		return nil, err
	}
	decoded := make([]byte, len(body))
	cipher.NewCBCDecrypter(bodyCipher, bodyCrypto.InputChainXor[:]).CryptBlocks(decoded, body)
	xorBlocks(decoded, bodyBlockMask)
	return decoded, nil
}

func AuthenticationTag(source, authenticated []byte) ([16]byte, error) {
	var tag [16]byte
	if len(source) < 16 {
		return tag, errors.New("sidb: invalid SIDB authentication source")
	}
	var authKey [16]byte
	for i := range authKey {
		authKey[i] = source[i] ^ 0x1b
	}
	authCipher, err := aes.NewCipher(authKey[:])
	clear(authKey[:])
	if err != nil {
		return tag, err
	}
	digest := md5.Sum(authenticated)
	authCipher.Encrypt(tag[:], digest[:])
	clear(digest[:])
	return tag, nil
}
