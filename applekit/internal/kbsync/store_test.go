package kbsync

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"reflect"
	"testing"
)

type storePacketShape struct {
	header [24]byte
	tags   [6]uint32
	sizes  [6]uint32
	values [6]uint32 // zero for the 52-byte random field
}

func expectedStorePacketShape(transaction uint32) storePacketShape {
	shape := storePacketShape{
		header: [24]byte{6, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x74},
		tags:   [6]uint32{0x184be410, 0x92da105c, 0x1b94cbe1, 0xe403dd27, 0xb4f8409a, 0x48223fa7},
		sizes:  [6]uint32{1, 52, 1, 1, 4, 4},
		values: [6]uint32{2, 0, 1, 1, 1, 2},
	}
	binary.BigEndian.PutUint32(shape.header[16:20], transaction)
	return shape
}

func authenticateStorePacket(packet []byte, hardware [6]byte, dsid uint64) ([16]byte, bool) {
	if len(packet) != 212 || binary.BigEndian.Uint32(packet[:4]) != 0x00040003 {
		return [16]byte{}, false
	}
	var nonce [12]byte
	copy(nonce[:], packet[4:16])
	key := deriveBodyKey(hardware, nonce, dsid)
	macKey := key
	subtle.XORBytes(macKey[:], macKey[:], bodyFormat.MacMask[:])
	tag := hmac.New(sha1.New, macKey[:])
	tag.Write(packet[:192])
	if !hmac.Equal(tag.Sum(nil), packet[192:]) {
		return [16]byte{}, false
	}
	return key, true
}

func inspectStorePacket(t *testing.T, packet []byte, hardware [6]byte, dsid uint64) storePacketShape {
	t.Helper()
	key, ok := authenticateStorePacket(packet, hardware, dsid)
	if !ok {
		t.Fatal("invalid Store kbsync envelope or MAC")
	}
	block, _ := aes.NewCipher(key[:])
	cleartext := make([]byte, 176)
	cipher.NewCBCDecrypter(block, bodyFormat.Cipher.Iv[:]).CryptBlocks(cleartext, packet[16:192])
	if binary.BigEndian.Uint32(cleartext[:4]) != 156 || !bytes.Equal(cleartext[160:], make([]byte, 16)) {
		t.Fatal("invalid Store kbsync cleartext geometry")
	}
	message := cleartext[4:160]
	var shape storePacketShape
	copy(shape.header[:], message[:24])
	if message[24] != 1 || decodeStoreScalar(message[25:29]) != 6 {
		t.Fatal("invalid Store kbsync field count")
	}
	cursor := 29
	for field := range shape.tags {
		if cursor+8 > len(message)-16 {
			t.Fatal("truncated Store kbsync field")
		}
		shape.tags[field] = binary.BigEndian.Uint32(message[cursor:])
		shape.sizes[field] = decodeStoreScalar(message[cursor+4 : cursor+8])
		cursor += 8
		if cursor+int(shape.sizes[field]) > len(message)-16 {
			t.Fatal("invalid Store kbsync field size")
		}
		if shape.sizes[field] == 4 && field != 1 {
			shape.values[field] = binary.BigEndian.Uint32(message[cursor:])
		} else if shape.sizes[field] == 1 {
			shape.values[field] = uint32(message[cursor])
		}
		cursor += int(shape.sizes[field])
	}
	if cursor != len(message)-16 {
		t.Fatal("Store kbsync has unexpected fields")
	}
	return shape
}

func decodeStoreScalar(data []byte) uint32 {
	encoded := binary.BigEndian.Uint32(data)
	width := encoded >> scalarPayloadBits
	if width == 0 || width > 31 {
		return 0xffffffff
	}
	return encoded & ((uint32(1) << width) - 1)
}

func TestMachineAuthorizeKbsyncProfile(t *testing.T) {
	const dsid = ^uint64(1)
	hardware := [6]byte{0, 0x11, 0x22, 0x33, 0x44, 0x55}
	generated, err := DeriveMachineAuthorize(hardware[:], dsid)
	if err != nil {
		t.Fatal(err)
	}
	gotShape := inspectStorePacket(t, generated, hardware, dsid)
	wantShape := expectedStorePacketShape(2)
	if !reflect.DeepEqual(gotShape, wantShape) {
		t.Fatalf("machine authorization profile differs from expected: got %+v, want %+v", gotShape, wantShape)
	}
	if _, ok := authenticateStorePacket(generated, hardware, dsid-1); ok {
		t.Fatal("machine authorization packet lost DSID binding")
	}
	otherHardware := hardware
	otherHardware[0] ^= 1
	if _, ok := authenticateStorePacket(generated, otherHardware, dsid); ok {
		t.Fatal("machine authorization packet lost hardware binding")
	}
	tampered := bytes.Clone(generated)
	tampered[len(tampered)-1] ^= 1
	if _, ok := authenticateStorePacket(tampered, hardware, dsid); ok {
		t.Fatal("machine authorization packet accepted tampered MAC")
	}
}
