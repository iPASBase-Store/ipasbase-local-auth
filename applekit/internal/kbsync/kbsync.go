// Package kbsync derives hardware/DSID keybag sync packets for legacy and Store transactions.
package kbsync

import (
	"embed"
	"encoding/binary"
	"fmt"
)

//go:embed assets
var formatAssets embed.FS

// Accept six raw bytes or a 24-byte block with a little-endian length prefix of six.
func normalizeHw(hw []byte) ([6]byte, error) {
	switch len(hw) {
	case 6:
		return [6]byte(hw), nil
	case 24:
		n := binary.LittleEndian.Uint32(hw)
		if n != 6 {
			return [6]byte{}, fmt.Errorf("kbsync: serialized hardware length must be 6, got %d", n)
		}
		return [6]byte(hw[4:10]), nil
	default:
		return [6]byte{}, fmt.Errorf("kbsync: hardware id must be 6 raw bytes or a 24-byte serialized block, got %d", len(hw))
	}
}

// Derive computes the 196-byte kbsync blob for the given hardware id and DSID.
func Derive(hw []byte, dsid uint64) ([]byte, error) {
	h, err := normalizeHw(hw)
	if err != nil {
		return nil, err
	}
	message, nonce := bodyInputs()
	defer clear(message[:])
	defer clear(nonce[:])
	key := deriveBodyKey(h, nonce, dsid)
	defer clear(key[:])
	blob := sealBody(message, nonce, key)
	return blob[:], nil
}

// DeriveMachineAuthorize computes the Store keybag sync profile requested by
// machine authorization with transaction type 2.
func DeriveMachineAuthorize(hw []byte, dsid uint64) ([]byte, error) {
	blob, payload, err := DeriveMachineAuthorizeWithPayload(hw, dsid)
	clear(payload[:])
	return blob, err
}

// DeriveMachineAuthorizeWithPayload computes the type-2 Store kbsync packet
// and also returns the 52-byte random payload needed for keybag import.
func DeriveMachineAuthorizeWithPayload(hw []byte, dsid uint64) ([]byte, [52]byte, error) {
	var empty [52]byte
	h, err := normalizeHw(hw)
	if err != nil {
		return nil, empty, err
	}
	message, nonce, payload := storeBodyInputs(2)
	defer clear(message[:])
	defer clear(nonce[:])
	key := deriveBodyKey(h, nonce, dsid)
	defer clear(key[:])
	blob := sealStoreBody(message, nonce, key)
	return blob[:], payload, nil
}
