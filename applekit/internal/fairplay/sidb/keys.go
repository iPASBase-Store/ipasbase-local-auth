package sidb

import (
	"cmp"
	"crypto/aes"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"slices"
)

const (
	classModulus = uint32(32_767)
)

func classPower(base uint32, exponent uint32) uint16 {
	result := uint32(1)
	for exponent != 0 {
		if exponent&1 != 0 {
			result = result * base % classModulus
		}
		base = base * base % classModulus
		exponent >>= 1
	}
	return uint16(result)
}

func classDistanceWeight(left, right [3]uint16) uint32 {
	var norm uint32
	for i := range left {
		delta := (uint32(left[i]) + classModulus - uint32(right[i])) % classModulus
		norm += delta * delta
	}
	return uint32(classPower(norm%classModulus, 45))
}

func classWorkspaceWord(seed uint16) uint32 {
	exponent := uint32(seed)%classModulus + 1
	baseSeed := uint32(seed) % classModulus
	var product, current [9]uint16
	for i := range product {
		product[i] = classPower((exponent+uint32(i))%classModulus, exponent)
		current[i] = uint16(baseSeed)
	}
	for column := range 3 {
		for row := range 3 {
			position := row*3 + column
			var force uint32
			for other := range 3 {
				if other == row {
					continue
				}
				left := [3]uint16{product[row*3], product[row*3+1], product[row*3+2]}
				right := [3]uint16{product[other*3], product[other*3+1], product[other*3+2]}
				weight := classDistanceWeight(left, right)
				delta := uint32(product[other*3+column]) - uint32(product[position])
				force += delta * weight
			}
			driftExponent := uint32(product[position]) + baseSeed + uint32(current[position])
			drift := uint32(classPower(5, driftExponent%150))
			forward := (force + drift + baseSeed) % classModulus
			current[position] = uint16((forward + uint32(current[position])) % classModulus)
			product[position] = uint16((uint32(product[position]) + uint32(current[position])) % classModulus)
		}
	}
	return uint32(product[0]) + uint32(product[8]) +
		(uint32(product[1])+uint32(product[3]))<<8 +
		(uint32(product[2])+uint32(product[4])+uint32(product[6]))<<16 +
		(uint32(product[5])+uint32(product[7]))<<24
}

func classGaloisProduct(a, b byte) (result byte) {
	for range 8 {
		if b&1 != 0 {
			result ^= a
		}
		high := a&0x80 != 0
		a <<= 1
		if high {
			a ^= 0x1b
		}
		b >>= 1
	}
	return result
}

func ClassKey(hardware [6]byte, user, keyId uint32) ([16]byte, error) {
	var message [45]byte
	copy(message[:17], classKeyData.Prefix[:])
	copy(message[17:23], hardware[:])
	binary.BigEndian.PutUint32(message[23:27], keyId)
	binary.BigEndian.PutUint32(message[27:31], user)
	message[31], message[32] = 0xff, 0xff
	copy(message[33:], classKeyData.Suffix[:])
	digest := sha1.Sum(message[:])
	clear(message[:])
	defer clear(digest[:])
	var encrypted [16]byte
	classKeyBlock.Encrypt(encrypted[:], digest[:16])
	defer clear(encrypted[:])
	var second [8]byte
	for pass := range 2 {
		word := binary.BigEndian.Uint16(digest[16+2*pass:])
		binary.BigEndian.PutUint32(second[4*pass:], classWorkspaceWord(word))
	}
	defer clear(second[:])
	var result [16]byte
	for i := range 8 {
		for j := range 8 {
			result[i] ^= classGaloisProduct(encrypted[(i+j)%8], second[j])
		}
		result[i+8] = result[i]
	}
	return result, nil
}

// AccountKey is one decrypted FairPlay model key recovered from an enrolled SIDB.
type AccountKey struct {
	KeyId    uint32
	ModelKey [16]byte
}

// Clear wipes the key material in memory.
func (k *AccountKey) Clear() {
	if k != nil {
		clear(k.ModelKey[:])
		*k = AccountKey{}
	}
}

// ExtractAccountKeys validates the SIDB tree and recovers the account's user selector
// together with all type-110 (key_id, model_key) pairs, sorted ascending by KeyId.
func ExtractAccountKeys(body []byte, hardware [6]byte) (uint32, []AccountKey, error) {
	geometry, err := ParseTree(body, RootCursor(hardware))
	if err != nil {
		return 0, nil, err
	}
	codes, err := TagCodebook(hardware)
	if err != nil {
		return 0, nil, err
	}
	nodes := make([]TaggedNode, 0, len(geometry))
	children := make([][]int, len(geometry))
	stack := make([]int, 0, 32)
	for _, node := range geometry {
		for len(stack) > 0 && node.Offset >= nodes[stack[len(stack)-1]].Offset+nodes[stack[len(stack)-1]].Length {
			stack = stack[:len(stack)-1]
		}
		code := RawWord(body, node.Offset+4)
		tag, ok := codes[code]
		if !ok {
			return 0, nil, errors.New("sidb: unknown SIDB tag code")
		}
		id := Number(body, node.Offset+8, 4, 5)
		if tag == "user" {
			id = decodeMaskedWord(body, node.Offset+8)
		}
		index := len(nodes)
		nodes = append(nodes, TaggedNode{node, tag, id})
		if len(stack) > 0 {
			parent := stack[len(stack)-1]
			children[parent] = append(children[parent], index)
		}
		stack = append(stack, index)
	}
	if len(nodes) == 0 || nodes[0].Tag != "sean" {
		return 0, nil, errors.New("sidb: unsupported SIDB root")
	}
	uniqueChild := func(parent int, tag string, id *uint32) (int, error) {
		selected := -1
		for _, index := range children[parent] {
			if nodes[index].Tag == tag && (id == nil || nodes[index].Id == *id) {
				if selected >= 0 {
					return -1, errors.New("sidb: duplicate SIDB route")
				}
				selected = index
			}
		}
		if selected < 0 {
			return -1, errors.New("sidb: missing SIDB route")
		}
		return selected, nil
	}
	one := uint32(1)
	versionIdx, err := uniqueChild(0, "vers", &one)
	if err != nil {
		return 0, nil, err
	}
	if _, err := Version(body, nodes[versionIdx]); err != nil {
		return 0, nil, err
	}
	groupIdx, err := uniqueChild(0, "grup", nil)
	if err != nil {
		return 0, nil, err
	}

	var accountUser uint32
	seenKeys := make(map[uint32]int)
	var keys []AccountKey
	cleanup := func() {
		for i := range keys {
			keys[i].Clear()
		}
	}

	for _, userIdx := range children[groupIdx] {
		userNode := nodes[userIdx]
		if userNode.Tag != "user" {
			continue
		}
		accVerIdx, err := uniqueChild(userIdx, "vers", &one)
		if err != nil {
			continue
		}
		if ver, err := Version(body, nodes[accVerIdx]); err != nil || ver != 0x10002 {
			cleanup()
			return 0, nil, errors.New("sidb: unsupported SIDB account version")
		}
		for _, keyIdx := range children[userIdx] {
			keyNode := nodes[keyIdx]
			if keyNode.Tag != "key " {
				continue
			}
			var keyType uint32
			var hasType bool
			valueOffset := -1
			for _, leafIdx := range children[keyIdx] {
				leaf := nodes[leafIdx]
				if leaf.Tag == "type" && leaf.Children == 0 && leaf.Length == 24 {
					keyType = Number(body, leaf.Offset+20, 4, 5)
					hasType = true
				} else if leaf.Tag == "valu" && leaf.Children == 0 && leaf.Length == 36 {
					valueOffset = leaf.Offset + 20
				}
			}
			if !hasType || keyType != 110 || valueOffset < 0 {
				continue
			}
			if accountUser == 0 {
				accountUser = userNode.Id
			} else if accountUser != userNode.Id {
				cleanup()
				return 0, nil, errors.New("sidb: multiple users inside SIDB")
			}
			var enc [16]byte
			for word := range 4 {
				binary.BigEndian.PutUint32(enc[4*word:], decodeMaskedWord(body, valueOffset+4*word))
			}
			classKey, err := ClassKey(hardware, userNode.Id, keyNode.Id)
			if err != nil {
				clear(enc[:])
				cleanup()
				return 0, nil, err
			}
			block, err := aes.NewCipher(classKey[:])
			clear(classKey[:])
			if err != nil {
				clear(enc[:])
				cleanup()
				return 0, nil, err
			}
			var modelKey [16]byte
			block.Decrypt(modelKey[:], enc[:])
			clear(enc[:])
			if pos, dup := seenKeys[keyNode.Id]; dup {
				keys[pos].ModelKey = modelKey
				clear(modelKey[:])
			} else {
				seenKeys[keyNode.Id] = len(keys)
				keys = append(keys, AccountKey{KeyId: keyNode.Id, ModelKey: modelKey})
				clear(modelKey[:])
			}
		}
	}
	if accountUser == 0 || len(keys) == 0 {
		cleanup()
		return 0, nil, errors.New("sidb: no type-110 account key found")
	}
	slices.SortFunc(keys, func(a, b AccountKey) int {
		return cmp.Compare(a.KeyId, b.KeyId)
	})
	return accountUser, keys, nil
}
