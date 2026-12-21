package kbsync

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"

	"github.com/hyperion-cs/appleseum/applekit/internal/cryptoutil"
)

const (
	scalarPayloadBits        = 27
	scalarPayloadMask uint32 = 0x07ffffff
)

func bodyInputs() ([144]byte, [12]byte) {
	var message [144]byte
	payload, nonce := assembleInputs(message[:0], bodyFraming.Header, bodyFraming.Tags[:], nil)
	clear(payload[:])
	return message, nonce
}

// Store provisioning uses the same encrypted packet as a download kbsync,
// with one additional field and a 156-byte message. These constants match
// the current native StoreAgent profile.
func storeBodyInputs(transaction uint32) ([156]byte, [12]byte, [52]byte) {
	tags := [...]uint32{
		bodyFraming.Tags[0], bodyFraming.Tags[1], bodyFraming.Tags[2],
		bodyFraming.Tags[3], 0xb4f8409a, bodyFraming.Tags[4],
	}
	header := bodyFraming.Header
	header[0], header[1], header[2], header[23] = 6, 8, 1, 0x74
	binary.BigEndian.PutUint32(header[16:20], transaction)
	var message [156]byte
	payload, nonce := assembleInputs(message[:0], header, tags[:], &transaction)
	return message, nonce, payload
}

func assembleInputs(dst []byte, header [24]byte, tags []uint32, transaction *uint32) ([52]byte, [12]byte) {
	var payload [52]byte
	var suffix [16]byte
	var nonce [12]byte
	randomNonzero(payload[:])
	randomNonzero(suffix[:])
	randomNonzero(nonce[:])
	defer clear(suffix[:])
	binary.BigEndian.PutUint32(payload[:4], binary.BigEndian.Uint32(payload[:4])/2+1)

	values := make([][]byte, 0, len(tags))
	values = append(values, []byte{2}, payload[:], []byte{1}, []byte{1})
	if transaction != nil {
		values = append(values, []byte{0, 0, 0, 1})
	}
	values = append(values, []byte{0, 0, 0, 2})

	out := append(dst, header[:]...)
	out = append(out, 1)
	out = appendScalar(out, uint32(len(values)))
	for i, value := range values {
		out = binary.BigEndian.AppendUint32(out, tags[i])
		out = appendScalar(out, uint32(len(value)))
		out = append(out, value...)
	}
	_ = append(out, suffix[:]...)
	return payload, nonce
}

func randomNonzero(dst []byte) {
	rand.Read(dst)
	for i := range dst {
		for dst[i] == 0 {
			rand.Read(dst[i : i+1])
		}
	}
}

func appendScalar(dst []byte, value uint32) []byte {
	var noise [4]byte
	rand.Read(noise[:])
	return binary.BigEndian.AppendUint32(dst, encodeScalar(value, binary.LittleEndian.Uint32(noise[:])))
}

func encodeScalar(value, noise uint32) uint32 {
	width := max(1, bits.Len32(value))
	valueMask := uint32(1)<<width - 1
	return uint32(width)<<scalarPayloadBits | noise&scalarPayloadMask&^valueMask | value
}

var bodyFraming = cryptoutil.ReadAsset[struct {
	Header [24]byte
	Tags   [5]uint32
}](formatAssets, "assets/body-framing.bin")
