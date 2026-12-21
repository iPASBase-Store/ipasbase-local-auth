package keybag

import (
	"crypto/md5"
	"encoding/binary"
	"math/bits"
)

// DeriveHardwareSeed derives the 16-byte hardware-bound seed block from the
// 52-byte kbsync payload and 6-byte hardware identifier.
func DeriveHardwareSeed(payload [52]byte, hardware [6]byte) ([16]byte, error) {
	var buf14 [14]byte
	defer clear(buf14[:])
	for i := range 6 {
		buf14[i] = ((kdfParams.Init0[i] ^ hardware[i] ^ 0xaf) + byte(4*(i/2)-12)) ^ 0xaf ^ payload[4+i]
	}
	for i := 6; i < 14; i++ {
		buf14[i] = kdfParams.ConstTail[i-6] ^ payload[4+i]
	}
	rawBlk := deriveHardwareBlock(buf14, kdfParams.WorkHead, kdfParams.WorkMid, kdfParams.WorkTail)
	defer clear(rawBlk[:])
	var out [16]byte
	for i := range out {
		out[i] = rawBlk[i] ^ 0xaf
	}
	return out, nil
}

// DeriveSeed derives the 16-byte MD5-mixed keybag seed for session key expansion.
func DeriveSeed(payload [52]byte, hardware [6]byte, dsid uint64) ([16]byte, error) {
	var out [16]byte
	blk0, err := DeriveHardwareSeed(payload, hardware)
	if err != nil {
		return out, err
	}
	defer clear(blk0[:])

	var msg [263]byte
	defer clear(msg[:])
	binary.BigEndian.PutUint64(msg[:8], dsid)
	copy(msg[8:24], blk0[:])
	for i := range 32 {
		msg[24+i] = payload[20+i] ^ kdfParams.SrcMask32[i]
	}
	copy(msg[56:256], kdfParams.SrcTail200[:])
	copy(msg[256:263], kdfParams.Suffix7[:])

	digest := md5.Sum(msg[:])
	defer clear(digest[:])
	for i := range out {
		out[i] = digest[i] ^ kdfParams.Md5Mask[i]
	}
	return out, nil
}

// DeriveSessionKey derives the 16-byte AES-128 body decryption key from the seed.
func DeriveSessionKey(seed [16]byte) [16]byte {
	var masked, out [16]byte
	for i := range masked {
		masked[i] = seed[i] ^ 0xaf
	}
	sessionKeyBlock.Encrypt(out[:], masked[:])
	clear(masked[:])
	return out
}

func maj8(a, b, c byte) byte { return (a & b) | (c & (a | b)) }
func cube8(x byte) byte      { return x * x * x }
func xorRot8(v, r byte) byte { r &= 7; return (v << r) ^ (v >> ((8 - r) & 7)) }

func deriveHardwareBlock(buf14 [14]byte, head, mid, tail [64]byte) [16]byte {
	var buf [319]byte
	for i := range buf {
		buf[i] = buf14[i%14]
	}
	for k := range uint32(1_276) {
		i := k % 319
		a := bits.RotateLeft8(buf[(k-13)%319], -5)
		b := bits.RotateLeft8(buf[(k-57)%319], -3)
		d := bits.RotateLeft8(buf[(k-155)%319], -1)
		buf[i] = (((a ^ buf[i]) ^ 0x52) + (b ^ 0x75) - (d ^ 0x57)) ^ 0x2f
	}
	for i := range buf {
		buf[i] ^= 0x2f
	}

	hd := func(i byte) byte { return head[i&0x3f] }
	md := func(i byte) byte { return mid[i&0x3f] }
	tl := func(i byte) byte { return tail[i&0x3f] }

	tail[0x34] = ((bits.RotateLeft8(buf[0xa3], 7) ^ 0xc0) + 0xc6) ^ 0x67
	mid[0x24] = md(buf[0x5c]) + 0x45
	buf[0x40] = 0xef

	v0 := maj8(tl(buf[0x5d]), head[0x0c], head[0x0b]) ^ 0xab
	v1 := (tl(buf[0x34]) & 0xf2) * head[0x2f]
	v2 := maj8((md(buf[0xcf])+0x47)^0xff, maj8(md(buf[0xbd]), head[0x21], 0x2d), head[0x18]) + 0x8c
	v3 := maj8(md(buf[0xaa]), head[0x09], 0x73)
	buf[0x2e] -= hd(^md(buf[0x5b]))

	v4 := maj8(xorRot8(0x04, buf[0xc7]), tl(buf[0xe1]), 0xbd) + 0x8c
	mid[0x0a] = 0x17 + head[0x21]/5 + ((md(buf[0xc3]) | 0x20) & 0x30)
	v5 := bits.RotateLeft8(buf[0x09], 1) ^ 1
	v6 := 0x8c - hd((tl(buf[0x54])^0x40)*(hd(buf[0xcc])^0x40))
	tail[0x2d] = 0xb3 - head[0x21]

	buf[0x8c] ^= ((buf[0xd4] ^ 0x80) / 3) * hd(hd(buf[0xbb])^0x40)
	buf[0xe8] = ((tl(v4) | (mid[0x24] & 0x7e)) &^ (mid[0x24] & 0x81)) + 0x73

	v7 := ((tl(buf[0xaf]) >> 1) & 0x62) | (tl(buf[0xee]) & 0x90) | 0x09
	v8 := (^head[0x3a] & 0x41) | (head[0x3a] & v4 & 0x47) | ((0x73 - hd(v3+0x21)) & 0xb8)
	buf[0xa4] += ((0x91 - hd(buf[0x79])) &^ tl(buf[0x59])) + 1
	buf[0xaf] = buf[0x99]*buf[0x99] + buf[0x59]
	buf[0xb2] ^= (head[0x3d] & (buf[0x65] ^ 0xa0)) | (buf[0x65] & 0x20)

	v9 := ((md(buf[0x58]) + 0x6f) & 0xeb) +
		((0x1e - ((buf[0x5b] ^ 0x2f) & 0x1f) - ((tl(buf[0x1d]) ^ 0xaf) & 0x1f)) & 0x14) +
		(0xd9 ^ ((hd(v0^0x02) ^ 0x4c) >> 1)) - 0x73
	sq := maj8(md(buf[0xd4]), buf[0x14]^0x80, head[0x0b])
	tail[0x1a] = sq * sq
	v10 := (head[0x33] / 5) * 0x5f
	buf[0x59] += maj8(hd(v8), v2, head[0x02]) * 3

	m := (md(v4) & 0x8c) | (md(buf[0x3c]) & 0x73)
	buf[0x42] = (((m & 0xfd) | v0) &^ (m & 0x02)) ^ 0x82
	mid[0x21] = (tl(buf[0x85]) & 0xd9) ^ 0x79
	mid[0x27] = 0xcb
	buf[0x26] ^= 0xfb
	buf[0xea] -= ((tl(buf[0x71]) ^ 0x24) * 0x64) & 0xa4

	mid[0x1a] = ^v5
	v11 := xorRot8(tl(buf[0xcf]), md(buf[0xf0])) + v2
	buf[0x5f] = ((((tl(mid[0x1a]) ^ 0xaf) >> 1) & 0x66) ^ 0xc7) ^ (md(buf[0x29]) & 0x08)
	tail[0x18] = 0xf0

	mid[0x2d] = maj8(tl(v0^0x02), v8, head[0x2b]) / 5
	h1, h2 := hd(buf[0x6e]), hd(md(v0^0x02))
	mid[0x3e] = (((h1 | h2 | (buf[0xdd] ^ 0x80)) ^ 0x1e) & 0xdf) | ((h2 & (h1 | buf[0xdd])) & 0x20)

	buf[0x7f] ^= maj8(0x5c, tl(buf[0xa9])&md(v7+0x33), head[0x00])
	tail[0x2a] = v7*0x7c + 0xe4
	mid[0x26] = (((buf[0x4f] & 0x11) ^ 0x80) | ((md(buf[0xe3]) >> 1) & 0x66)) + 0x23
	mid[0x2c] = 0x74 - xorRot8(md(buf[0xce])/5, -head[0x33])
	buf[0xe3] += tl(buf[0x49])

	v12 := cube8(maj8(buf[0x73]^0x80, hd(buf[0xf8]), 0x33)) ^ (0x1c - v5)
	v13 := hd(buf[0xec]) - 0x4c
	tail[0x14] = buf[0x39] ^ 0x80
	tail[0x06] = 3 * (md(buf[0x5d]) / 3)

	v14 := cube8(hd(v1) ^ buf[0x01] ^ 0x80)
	tail[0x11] = xorRot8((3*buf[0xd1])^0x80, -hd(buf[0xf5])) ^ 0xe8
	buf[0x6a] -= (((hd(v6) ^ 0x4c) & 0xe1) ^ 0x20) + 0x80

	s := (md(v10) & 0xf1) | ((v13 ^ 0x08) & 0x0e)
	tail[0x0c] = ((maj8(tl(v14), v9, mid[0x2c]) &^ head[0x23]) | (s & head[0x23])) + 0x9f

	old3a := buf[0x3a]
	buf[0x3a] = xorRot8(maj8(tl(buf[0x5e]), buf[0x85]^0x80, head[0x18]), -((2*v11)&6)) ^ 0x80
	tail[0x23] = 0x43

	out := [16]byte{
		v13 + (buf[0xbd] << 1) - 0x10,
		v4 + 0x18,
		(head[0x00] ^ 0x2b) + 0x35,
		v3 - 0x07,
		old3a - 0x4b,
		(v6 ^ 0x42) + 0x18,
		v11 + 0x35,
		v9 + 0x18,
		hd(buf[0x41])*0x48 + v14 + 0x8a,
		v8 + 0x6b,
		0xfd,
		0xfd - (cube8(buf[0xdd]) << 6),
		v12 + 0x1c,
		v10 + (v0 ^ 0x02) + 0xa9,
		0xfd,
		v1 + v7 + 0x9c,
	}
	for i := range out {
		out[i] ^= 0x2f
	}
	for i := range 64 {
		out[i%16] ^= mid[i] ^ tail[i]
	}
	for i := range 319 {
		out[i%16] ^= buf[i]
	}
	for i := range 256 {
		b0 := out[i&15]
		b1 := bits.RotateLeft8(out[(i+9)&15], 1)
		b2 := bits.RotateLeft8(out[(i+11)&15], 6)
		b3 := bits.RotateLeft8(out[(i+15)&15], 5)
		out[i&15] = b0 ^ b1 ^ b2 ^ b3 ^ 0x41
	}
	return out
}
