package sidb

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math/bits"
)

var sidbTagNames = [44]string{
	"sean", "vers", "grup", "head", "guid", "user", "sess", "key ",
	"valu", "type", "salt", "iviv", "sign", "tail", "itgr", "rand",
	"usag", "flur", "dong", "dval", "dtyp", "dsal", "dgui", "rbag",
	"time", "cfid", "poli", "leew", "dirs", "dstg", "filt", "base",
	"suff", "poli", "rtal", "rori", "rwri", "gval", "dval", "qhtz",
	"hi32", "drml", "mpos", "dmid",
}

func TagCodebook(hardware [6]byte) (map[uint32]string, error) {
	sequence, err := TagCodes(hardware)
	if err != nil {
		return nil, err
	}
	codes := make(map[uint32]string, len(sidbTagNames))
	for index, name := range sidbTagNames {
		raw := sequence[index]
		if _, exists := codes[raw]; exists {
			return nil, errors.New("sidb: ambiguous SIDB tag codebook")
		}
		codes[raw] = name
	}
	return codes, nil
}

func TagCodes(hardware [6]byte) ([44]uint32, error) {
	var codes [44]uint32
	var state [256]byte
	defer clear(state[:])
	for position := range state {
		quotient, remainder := position/6, position%6
		shift := ((quotient ^ ((quotient & 2) << 1)) + 5*quotient*remainder) & 7
		state[position] = bits.RotateLeft8(hardware[remainder], shift)
	}
	rounds := 2_569 + 256*int(hardware[3]%7)
	for step := range rounds {
		TagMix(&state, byte(step))
	}
	var iv [16]byte
	for i := range iv {
		iv[i] = byte(i)
	}
	cipher.NewCBCEncrypter(tagBlock, iv[:]).CryptBlocks(state[:], state[:])
	for index := range codes {
		codes[index] = binary.BigEndian.Uint32(state[4*index:])*0x75f58395 + 0x84bed201
	}
	return codes, nil
}

func TagMix(state *[256]byte, i byte) {
	switch state[i] & 3 {
	case 0:
		x, y := uint32(state[i]), uint32(state[byte(5*int(i)+8)])
		x2, y2 := x*x, y*y
		polynomial := y + 231*x*y2 + x2*y2*y + 11*x2*x*y2*y2*y + 117*x2*x2*x
		remainder := uint32(int32(polynomial) % 599)
		state[i] = tagData.Subst[byte(129*remainder+201)] ^ 0x1b
	case 1:
		x := uint32(state[i])<<8 | uint32(state[i+3])
		y := uint32(state[i+5])<<8 | uint32(state[i+9])
		x2, y2 := x*x, y*y
		polynomial := uint32(0x7e0d) + 0xf707*x*y2*y2*y + 0xa14b*x2*x2*x*y
		state[i] = byte(int32(polynomial) % 0xf6eb)
	case 2:
		state[i] = 21 - 5*(tagData.Subst[state[i]]^0x1b)
		state[i] = (state[i] ^ state[i+11]) + 1
		fallthrough
	case 3:
		state[i] = bits.RotateLeft8(state[i], -int(state[i+1]))
		word := uint32(state[i])<<24 | uint32(state[i+17])<<16 |
			uint32(state[byte(2*int(i))])<<8 | uint32(state[byte(int(i)*int(i)+17)])
		x := word + ((word << 3) ^ (word >> 5))
		y, z := x>>8, x>>16
		y2, z2 := y*y, z*z
		state[i] = byte(x*x*x + y2*y2*y + z2*z2*z2*z + z)
	}
}
