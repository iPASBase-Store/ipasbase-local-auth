package sidb

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	wordScale    = uint32(0xa46fd0ff)
	wordScaleInv = uint32(0x01ef2eff)
	wordBias     = uint32(0xfe063531)
)

type Node struct {
	Offset, Length, Children int
}

type TaggedNode struct {
	Node
	Tag string
	Id  uint32
}

// TreeMaskByte returns the tree-node byte mask at the given decoded body offset.
func TreeMaskByte(offset int) byte {
	return tagData.NodeMask[(offset+12)%16]
}

func RawWord(body []byte, offset int) uint32 {
	var word [4]byte
	for i := range word {
		word[i] = body[offset+i] ^ TreeMaskByte(offset+i)
	}
	return binary.BigEndian.Uint32(word[:])
}

func decodeMaskedWord(body []byte, offset int) uint32 {
	return RawWord(body, offset)*wordScale + wordBias
}

func Number(body []byte, offset, size, prefixBits int) uint32 {
	var encoded [4]byte
	for i := range size {
		encoded[4-size+i] = body[offset+i] ^ TreeMaskByte(offset+i)
	}
	word := binary.BigEndian.Uint32(encoded[:])
	width := word >> uint(size*8-prefixBits)
	if width == 0 {
		width = uint32(size * 8)
	}
	if width >= 32 {
		return word
	}
	return word & ((1 << width) - 1)
}

// ParseTree validates every node before a selected route is inspected.
// A node length includes its 20-byte header; children fill its remaining bytes.
func ParseTree(body []byte, rootCursor int) ([]Node, error) {
	if rootCursor < 0 || rootCursor > len(body)-20 {
		return nil, errors.New("sidb: invalid SIDB tree root")
	}
	nodes := make([]Node, 0, 16)
	var parse func(offset, end, depth int) (int, error)
	parse = func(offset, end, depth int) (int, error) {
		if depth > 32 || len(nodes) >= 4_096 || offset < 0 || end > len(body) ||
			offset > end-20 {
			return 0, errors.New("sidb: invalid SIDB tree geometry")
		}
		length := int(Number(body, offset, 4, 5))
		if length < 20 || length > end-offset {
			return 0, fmt.Errorf("sidb: invalid SIDB node length at %d", offset)
		}
		limit := offset + length
		children := int(Number(body, offset+14, 2, 4))
		if children > 4_096-len(nodes)-1 {
			return 0, errors.New("sidb: too many SIDB children")
		}
		nodes = append(nodes, Node{Offset: offset, Length: length, Children: children})
		cursor := offset + 20
		if children == 0 {
			return limit, nil
		}
		for range children {
			var err error
			cursor, err = parse(cursor, limit, depth+1)
			if err != nil {
				return 0, err
			}
		}
		if cursor != limit {
			return 0, errors.New("sidb: SIDB children do not fill parent")
		}
		return limit, nil
	}
	end, err := parse(rootCursor, len(body), 1)
	if err != nil {
		return nil, err
	}
	if len(body)-end > 15 {
		return nil, errors.New("sidb: excessive SIDB tree padding")
	}
	return nodes, nil
}

func Version(body []byte, node TaggedNode) (uint32, error) {
	if node.Children != 0 || node.Length != 36 {
		return 0, errors.New("sidb: invalid SIDB version leaf")
	}
	var version uint32
	for i := range 4 {
		version = version<<8 | Number(body, node.Offset+20+4*i, 4, 5)&0xff
	}
	if version != 0x10001 && version != 0x10002 {
		return 0, errors.New("sidb: unsupported SIDB version")
	}
	return version, nil
}
