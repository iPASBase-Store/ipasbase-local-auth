package sidb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

func ResealWithSource(container, source []byte, codecBytes, slot int, decoded []byte) ([]byte, error) {
	if _, err := DecodeWithSource(container, source, codecBytes, slot); err != nil {
		return nil, err
	}
	if len(decoded) != len(container)-4-codecBytes-16 || len(decoded)%16 != 0 {
		return nil, errors.New("sidb: invalid replacement body geometry")
	}
	encoded, err := EncodeBodyWithSource(source, slot, decoded)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	out := bytes.Clone(container)
	copy(out[4+codecBytes:len(out)-16], encoded)
	tag, err := AuthenticationTag(source, out[:len(out)-16])
	if err != nil {
		clear(out)
		return nil, err
	}
	copy(out[len(out)-16:], tag[:])
	clear(tag[:])
	return out, nil
}

func EncodeBodyWithSource(source []byte, slot int, decoded []byte) ([]byte, error) {
	if len(decoded) == 0 || len(decoded) > maxPayloadBytes || len(decoded)%16 != 0 {
		return nil, errors.New("sidb: invalid body geometry")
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
	body := bytes.Clone(decoded)
	xorBlocks(body, bodyBlockMask)
	cipher.NewCBCEncrypter(bodyCipher, bodyCrypto.InputChainXor[:]).CryptBlocks(body, body)
	return body, nil
}

// GenerateCodec finds a bounded outer codec and corresponding source state.
func GenerateCodec(hardware [6]byte, random io.Reader) ([]byte, []byte, Layout, error) {
	if random == nil {
		random = rand.Reader
	}
	var lastErr error
	for range maxCodecGenerationTries {
		stream := make([]byte, maxCodecBytes)
		if _, err := io.ReadFull(random, stream); err != nil {
			clear(stream)
			return nil, nil, Layout{}, fmt.Errorf("sidb: read codec randomness: %w", err)
		}
		source, layout, err := deriveFromCodec(stream, hardware, 0)
		if err == nil {
			codec := bytes.Clone(stream[:layout.CodecBytes])
			clear(stream)
			return codec, source, layout, nil
		}
		clear(source)
		clear(stream)
		lastErr = err
	}
	return nil, nil, Layout{}, fmt.Errorf("sidb: generate codec after %d attempts: %w", maxCodecGenerationTries, lastErr)
}

// BuildContainer writes a SIDB container around an already encoded logical
// tree. It creates a fresh target-specific outer codec, encrypts the tree, and
// authenticates the container.
func BuildContainer(hardware [6]byte, logicalTree []byte, random io.Reader) ([]byte, Layout, error) {
	if len(logicalTree) == 0 || len(logicalTree) > maxPayloadBytes || len(logicalTree)%16 != 0 {
		return nil, Layout{}, errors.New("sidb: invalid SIDB logical tree geometry")
	}
	rootCursor := RootCursor(hardware)
	if _, err := ParseTree(logicalTree, rootCursor); err != nil {
		return nil, Layout{}, fmt.Errorf("sidb: invalid SIDB logical tree: %w", err)
	}
	codec, source, layout, err := GenerateCodec(hardware, random)
	if err != nil {
		return nil, Layout{}, err
	}
	defer clear(codec)
	defer clear(source)

	body, err := EncodeBodyWithSource(source, layout.SelectedSlot, logicalTree)
	if err != nil {
		return nil, Layout{}, err
	}
	defer clear(body)
	container := make([]byte, 4+len(codec)+len(body)+16)
	binary.BigEndian.PutUint32(container[:4], ContainerVersion)
	copy(container[4:], codec)
	copy(container[4+len(codec):], body)
	tag, err := AuthenticationTag(source, container[:len(container)-16])
	if err != nil {
		clear(container)
		return nil, Layout{}, err
	}
	copy(container[len(container)-16:], tag[:])
	clear(tag[:])

	derived, verifiedLayout, err := DeriveOuter(container, hardware)
	if err != nil {
		clear(container)
		return nil, Layout{}, fmt.Errorf("sidb: verify generated SIDB outer codec: %w", err)
	}
	defer clear(derived)
	if !bytes.Equal(source, derived) || verifiedLayout.SelectedSlot != layout.SelectedSlot {
		clear(container)
		return nil, Layout{}, errors.New("sidb: generated SIDB outer codec changed on decode")
	}
	decoded, err := DecodeWithSource(container, derived, verifiedLayout.CodecBytes, verifiedLayout.SelectedSlot)
	if err != nil {
		clear(container)
		return nil, Layout{}, fmt.Errorf("sidb: verify generated SIDB body: %w", err)
	}
	defer clear(decoded)
	if !bytes.Equal(decoded, logicalTree) {
		clear(container)
		return nil, Layout{}, errors.New("sidb: generated SIDB body changed on decode")
	}
	if _, err := ParseTree(decoded, verifiedLayout.RootCursor); err != nil {
		clear(container)
		return nil, Layout{}, fmt.Errorf("sidb: generated SIDB tree failed verification: %w", err)
	}
	verifiedLayout.PayloadBytes = len(body)
	return container, verifiedLayout, nil
}

// AccountFields are the fields of one SIDB account/key record.
type AccountFields struct {
	UserId       uint32
	KeyId        uint32
	Guid         [8]byte
	DeviceValue  [56]byte
	KeyValue     [16]byte
	KeySignature [128]byte
	Integrity    [20]byte
	Random       []byte
	RandomId     uint32
}

type sidbWriteNode struct {
	tag      int
	id       uint32
	rawId    bool
	payload  []byte
	children []sidbWriteNode
}

// BuildAccountTree serializes one account/key tree for BuildContainer.
func BuildAccountTree(hardware [6]byte, fields AccountFields, random io.Reader) ([]byte, error) {
	if random == nil {
		return nil, errors.New("sidb: missing SIDB tree randomness")
	}
	if len(fields.Random) != 14 && len(fields.Random) != 16 {
		return nil, errors.New("sidb: unsupported SIDB random field length")
	}
	if fields.KeyId >= 1<<27 || fields.RandomId >= 1<<27 {
		return nil, errors.New("sidb: node ID exceeds scalar width")
	}
	codes, err := TagCodes(hardware)
	if err != nil {
		return nil, err
	}
	userWord := (fields.UserId - wordBias) * wordScaleInv
	version := func(value byte) []byte {
		data := make([]byte, 16)
		for i, b := range []byte{0, 1, 0, value} {
			binary.BigEndian.PutUint32(data[4*i:], uint32(b))
		}
		return data
	}
	typeValue := make([]byte, 4)
	binary.BigEndian.PutUint32(typeValue, 110)
	root := sidbWriteNode{tag: 0, id: 1, children: []sidbWriteNode{
		{tag: 1, id: 1, payload: version(1)},
		{tag: 2, id: 1, children: []sidbWriteNode{
			{tag: 3, id: 1, children: []sidbWriteNode{
				{tag: 4, id: 1, payload: fields.Guid[:]},
			}},
			{tag: 5, id: userWord, rawId: true, children: []sidbWriteNode{
				{tag: 19, id: 1, payload: fields.DeviceValue[:]},
				{tag: 1, id: 1, payload: version(2)},
				{tag: 7, id: fields.KeyId, children: []sidbWriteNode{
					{tag: 8, id: 1, payload: fields.KeyValue[:]},
					{tag: 9, id: 1, payload: typeValue},
					{tag: 12, id: 1, payload: fields.KeySignature[:]},
				}},
			}},
			{tag: 13, id: 1, children: []sidbWriteNode{
				{tag: 14, id: 1, payload: fields.Integrity[:]},
				{tag: 15, id: fields.RandomId, payload: fields.Random},
			}},
		}},
	}}
	var encode func(sidbWriteNode) ([]byte, error)
	encode = func(node sidbWriteNode) ([]byte, error) {
		content := append([]byte(nil), node.payload...)
		defer clear(content)
		for _, child := range node.children {
			part, err := encode(child)
			if err != nil {
				return nil, err
			}
			content = append(content, part...)
			clear(part)
		}
		length := 20 + len(content)
		if length > maxPayloadBytes || len(node.children) > 15 {
			return nil, errors.New("sidb: SIDB tree node exceeds supported geometry")
		}
		out := make([]byte, length)
		var ok bool
		defer func() {
			if !ok {
				clear(out)
			}
		}()
		if _, err := io.ReadFull(random, out); err != nil {
			return nil, fmt.Errorf("sidb: SIDB tree randomness: %w", err)
		}
		if err := writeScalar(out[:4], uint32(length), 5); err != nil {
			return nil, err
		}
		binary.BigEndian.PutUint32(out[4:8], codes[node.tag])
		if node.rawId {
			binary.BigEndian.PutUint32(out[8:12], node.id)
		} else if err := writeScalar(out[8:12], node.id, 5); err != nil {
			return nil, err
		}
		if err := writeScalar(out[14:16], uint32(len(node.children)), 4); err != nil {
			return nil, err
		}
		if node.tag == 1 || node.tag == 9 {
			for offset := 0; offset < len(node.payload); offset += 4 {
				value := binary.BigEndian.Uint32(node.payload[offset:])
				if err := writeScalar(out[20+offset:24+offset], value, 5); err != nil {
					return nil, err
				}
			}
			copy(out[20+len(node.payload):], content[len(node.payload):])
		} else {
			copy(out[20:], content)
		}
		ok = true
		return out, nil
	}
	unmasked, err := encode(root)
	if err != nil {
		return nil, err
	}
	defer clear(unmasked)
	cursor := RootCursor(hardware)
	total := (cursor + len(unmasked) + 15) &^ 15
	if total > maxPayloadBytes {
		return nil, errors.New("sidb: SIDB tree body exceeds supported geometry")
	}
	body := make([]byte, total)
	if _, err := io.ReadFull(random, body); err != nil {
		clear(body)
		return nil, fmt.Errorf("sidb: SIDB body randomness: %w", err)
	}
	for i, value := range unmasked {
		offset := cursor + i
		body[offset] = value ^ TreeMaskByte(offset)
	}
	if _, err := ParseTree(body, cursor); err != nil {
		clear(body)
		return nil, fmt.Errorf("sidb: generated SIDB account tree: %w", err)
	}
	return body, nil
}

func writeScalar(dst []byte, value uint32, prefixBits uint) error {
	width := bits.Len32(value)
	if width == 0 {
		width = 1
	}
	if width > len(dst)*8-int(prefixBits) {
		return errors.New("sidb: scalar exceeds encoded width")
	}
	shift := uint(len(dst)*8) - prefixBits
	var word uint32
	for _, b := range dst {
		word = word<<8 | uint32(b)
	}
	prefixMask := ((uint32(1) << prefixBits) - 1) << shift
	valueMask := (uint32(1) << uint(width)) - 1
	word = word &^ (prefixMask | valueMask)
	word |= uint32(width)<<shift | value
	for i := len(dst) - 1; i >= 0; i-- {
		dst[i] = byte(word)
		word >>= 8
	}
	return nil
}
