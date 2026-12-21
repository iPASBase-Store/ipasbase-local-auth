package fairplay

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

const (
	defSyntheticSinfName = "Appleseum"
	sinfNameBytes        = 256
	sinfSignBytes        = 128
	sinfMinRighBytes     = 64
	sinfKeyBytes         = 16
)

type atom struct {
	tag        string
	start, end int
}

func parseAtoms(raw []byte, start, end int) ([]atom, error) {
	if start < 0 || end > len(raw) || start > end {
		return nil, errors.New("fairplay: invalid atom bounds")
	}
	var out []atom
	for pos := start; pos < end; {
		if end-pos < 8 {
			return nil, errors.New("fairplay: truncated atom")
		}
		size := uint64(binary.BigEndian.Uint32(raw[pos:]))
		if size < 8 || size > uint64(end-pos) {
			return nil, errors.New("fairplay: invalid atom size")
		}
		next := pos + int(size)
		out = append(out, atom{tag: string(raw[pos+4 : pos+8]), start: pos, end: next})
		pos = next
	}
	return out, nil
}

func uniqueAtom(atoms []atom, tag string) (atom, error) {
	var found atom
	count := 0
	for _, item := range atoms {
		if item.tag == tag {
			found = item
			count++
		}
	}
	if count != 1 {
		return atom{}, fmt.Errorf("fairplay: expected one %q atom, got %d", tag, count)
	}
	return found, nil
}

func (a atom) data(raw []byte) []byte { return raw[a.start+8 : a.end] }

func appendAtom(dst []byte, tag string, data []byte) ([]byte, error) {
	if len(tag) != 4 || uint64(len(data))+8 > uint64(^uint32(0)) {
		return nil, errors.New("fairplay: invalid atom to encode")
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)+8))
	dst = append(dst, tag...)
	dst = append(dst, data...)
	return dst, nil
}

// Sinf is a parsed FairPlay license record. It retains the caller's raw bytes.
// Parsing checks framing, not Apple authorization or the encrypted private body.
type Sinf struct {
	raw    []byte
	outer  []atom
	scheme []atom
}

// ParseSinf validates SINF atom framing and extracts the outer and scheme atoms.
func ParseSinf(raw []byte) (*Sinf, error) {
	roots, err := parseAtoms(raw, 0, len(raw))
	if err != nil || len(roots) != 1 || roots[0].tag != "sinf" {
		return nil, errors.New("fairplay: invalid SINF root")
	}
	outer, err := parseAtoms(raw, roots[0].start+8, roots[0].end)
	if err != nil {
		return nil, err
	}
	schi, err := uniqueAtom(outer, "schi")
	if err != nil {
		return nil, err
	}
	scheme, err := parseAtoms(raw, schi.start+8, schi.end)
	if err != nil {
		return nil, err
	}
	for tag, size := range map[string]int{"user": 4, "key ": 4, "iviv": 16, "name": 256} {
		item, err := uniqueAtom(scheme, tag)
		if err != nil || len(item.data(raw)) != size {
			return nil, fmt.Errorf("fairplay: invalid %q atom", tag)
		}
	}
	for _, tag := range []string{"righ", "priv"} {
		if _, err := uniqueAtom(scheme, tag); err != nil {
			return nil, err
		}
	}
	return &Sinf{raw: raw, outer: outer, scheme: scheme}, nil
}

// Field returns the raw bytes of the named atom inside schi, or nil if absent.
func (s *Sinf) Field(tag string) []byte {
	for _, a := range s.scheme {
		if a.tag == tag {
			return a.data(s.raw)
		}
	}
	return nil
}

func (s *Sinf) selectorMatches(m *Model) bool {
	return s != nil && m != nil && binary.BigEndian.Uint32(s.Field("user")) == m.User &&
		binary.BigEndian.Uint32(s.Field("key ")) == m.Key
}

// ContentKey checks the private-record header and inner atoms before returning
// the 16-byte application key. It does not establish whether iOS will install
// or launch the application: FairPlay keybag authorization is separate.
func (s *Sinf) ContentKey(m *Model) ([16]byte, error) {
	var key [16]byte
	_, innerKey, _, err := s.decryptValidatedInner(m)
	if err != nil {
		return key, err
	}
	return innerKey, nil
}

func (s *Sinf) decryptValidatedInner(m *Model) ([16]byte, [16]byte, [16]byte, error) {
	var innerKey, innerIviv [16]byte
	if !s.selectorMatches(m) {
		return innerKey, innerIviv, [16]byte{}, errors.New("fairplay: model selector mismatch")
	}
	if !s.privateHeaderMatches(m) {
		return innerKey, innerIviv, [16]byte{}, errors.New("fairplay: private header does not match name and iviv")
	}
	plain, iv, err := m.DecodePrivate(s.Field("priv"))
	if err != nil {
		return innerKey, innerIviv, [16]byte{}, err
	}
	defer clear(plain)
	inner, err := parseAtoms(plain, 0, len(plain))
	if err != nil {
		return innerKey, innerIviv, [16]byte{}, err
	}
	if len(inner) != 5 || inner[0].tag != "key " || inner[1].tag != "iviv" ||
		inner[2].tag != "tmpr" || inner[3].tag != "righ" || inner[4].tag != "name" ||
		len(inner[0].data(plain)) != sinfKeyBytes || len(inner[1].data(plain)) != sinfKeyBytes ||
		!bytes.Equal(inner[3].data(plain), s.Field("righ")) ||
		!bytes.Equal(inner[4].data(plain), s.Field("name")) {
		return innerKey, innerIviv, [16]byte{}, errors.New("fairplay: decoded private fields do not match SINF")
	}
	copy(innerKey[:], inner[0].data(plain))
	copy(innerIviv[:], inner[1].data(plain))
	return iv, innerKey, innerIviv, nil
}

// The first encrypted block precedes the atom stream returned by DecodePrivate.
// Its CBC IV is MD5(name up to NUL || outer iviv). Checking it catches a
// mismatch which a private-body round-trip alone cannot detect.
func (s *Sinf) privateHeaderMatches(m *Model) bool {
	private := s.Field("priv")
	if len(private) < aes.BlockSize || m == nil {
		return false
	}
	var first, plain [aes.BlockSize]byte
	for i := range first {
		first[i] = m.decode[i*256+int(private[i]^m.whitening[i])]
	}
	block, err := aes.NewCipher(m.cipherKey[:])
	if err != nil {
		return false
	}
	block.Decrypt(plain[:], first[:])
	name := s.Field("name")
	if end := bytes.IndexByte(name, 0); end >= 0 {
		name = name[:end]
	}
	h := md5.New()
	h.Write(name)
	h.Write(s.Field("iviv"))
	iv := h.Sum(nil)
	for i := range plain {
		plain[i] ^= iv[i]
	}
	return bytes.Equal(plain[:], []byte{'i', 't', 'u', 'n', 0, 0, 0, 12, 'v', 'e', 'r', 's', 0, 0, 0, 1})
}

// SinfRecipe holds the account-neutral FairPlay material extracted from a SINF record.
type SinfRecipe struct {
	InnerKey  [16]byte
	InnerIviv [16]byte
	Righ      []byte
}

// Clear wipes secret key and IV material held by SinfRecipe.
func (r *SinfRecipe) Clear() {
	if r == nil {
		return
	}
	clear(r.InnerKey[:])
	clear(r.InnerIviv[:])
	clear(r.Righ)
	r.Righ = nil
}

// CleanRigh clones a SINF righ atom, clears tran, and sets or inserts hi32 for targetDsid.
func CleanRigh(src []byte, targetDsid uint64) ([]byte, error) {
	if len(src) < sinfMinRighBytes || len(src)%8 != 0 {
		return nil, fmt.Errorf("fairplay: invalid righ length %d", len(src))
	}
	out := bytes.Clone(src)
	foundHi32 := false
	modeEnd := -1
	firstOpaque := -1
	for off := 0; off < len(out); off += 8 {
		tag := string(out[off : off+4])
		switch tag {
		case "tran":
			binary.BigEndian.PutUint32(out[off+4:off+8], 0)
		case "hi32":
			binary.BigEndian.PutUint32(out[off+4:off+8], uint32(targetDsid>>32))
			foundHi32 = true
		case "mode":
			modeEnd = off + 8
		default:
			if firstOpaque < 0 && hasNonAsciiByte(out[off:off+4]) {
				firstOpaque = off
			}
		}
	}
	if !foundHi32 {
		if hi := uint32(targetDsid >> 32); hi != 0 {
			insertAt := len(out)
			switch {
			case modeEnd >= 0:
				insertAt = modeEnd
			case firstOpaque >= 0:
				insertAt = firstOpaque
			}
			var pair [8]byte
			copy(pair[:4], "hi32")
			binary.BigEndian.PutUint32(pair[4:8], hi)
			out = slices.Insert(out, insertAt, pair[:]...)
		}
	}
	return out, nil
}

func hasNonAsciiByte(data []byte) bool {
	for _, b := range data {
		if b < 0x20 || b > 0x7e {
			return true
		}
	}
	return false
}

// ExtractRecipe decrypts the SINF private body using m, validates its inner atoms,
// and returns the account-neutral content key, inner IV, and cleaned rights.
func (s *Sinf) ExtractRecipe(m *Model) (SinfRecipe, error) {
	var empty SinfRecipe
	_, innerKey, innerIviv, err := s.decryptValidatedInner(m)
	if err != nil {
		return empty, err
	}
	cleanedRigh, err := CleanRigh(s.Field("righ"), 0)
	if err != nil {
		return empty, err
	}
	return SinfRecipe{
		InnerKey:  innerKey,
		InnerIviv: innerIviv,
		Righ:      cleanedRigh,
	}, nil
}

// SynthesizeSinf constructs a donorless synthetic SINF for the target account from an extracted recipe.
func SynthesizeSinf(recipe SinfRecipe, targetDsid uint64, targetUser, targetKeyId uint32, targetModelKey [16]byte, targetName string) ([]byte, error) {
	if targetName == "" {
		targetName = defSyntheticSinfName
	}
	if len(targetName) >= sinfNameBytes || bytes.IndexByte([]byte(targetName), 0) >= 0 {
		return nil, errors.New("fairplay: invalid target name")
	}
	righBytes, err := CleanRigh(recipe.Righ, targetDsid)
	if err != nil {
		return nil, err
	}
	var nameBuf [sinfNameBytes]byte
	copy(nameBuf[:], targetName)

	var outerIviv, tmpr [16]byte
	if _, err := rand.Read(outerIviv[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(tmpr[:]); err != nil {
		return nil, err
	}
	defer clear(tmpr[:])

	h := md5.New()
	h.Write([]byte(targetName))
	h.Write(outerIviv[:])
	md := h.Sum(nil)
	header := [16]byte{'i', 't', 'u', 'n', 0, 0, 0, 12, 'v', 'e', 'r', 's', 0, 0, 0, 1}
	for i := range header {
		header[i] ^= md[i]
	}
	block, err := aes.NewCipher(targetModelKey[:])
	if err != nil {
		return nil, err
	}
	var calcIv [16]byte
	block.Encrypt(calcIv[:], header[:])
	defer clear(calcIv[:])

	rebuilt := make([]byte, 0, len(righBytes)+sinfNameBytes+88)
	for _, spec := range []struct {
		tag  string
		data []byte
	}{
		{"key ", recipe.InnerKey[:]},
		{"iviv", recipe.InnerIviv[:]},
		{"tmpr", tmpr[:]},
		{"righ", righBytes},
		{"name", nameBuf[:]},
	} {
		rebuilt, err = appendAtom(rebuilt, spec.tag, spec.data)
		if err != nil {
			clear(rebuilt)
			return nil, err
		}
	}
	defer clear(rebuilt)

	model := NewIdentityModel(targetUser, targetKeyId, targetModelKey)
	defer model.Clear()
	encodedPriv, err := model.EncodePrivate(rebuilt, calcIv)
	if err != nil {
		return nil, err
	}
	defer clear(encodedPriv)

	var userBytes, keyBytes [4]byte
	binary.BigEndian.PutUint32(userBytes[:], targetUser)
	binary.BigEndian.PutUint32(keyBytes[:], targetKeyId)

	var scheme []byte
	for _, spec := range []struct {
		tag  string
		data []byte
	}{
		{"user", userBytes[:]},
		{"key ", keyBytes[:]},
		{"iviv", outerIviv[:]},
		{"righ", righBytes},
		{"name", nameBuf[:]},
		{"priv", encodedPriv},
	} {
		scheme, err = appendAtom(scheme, spec.tag, spec.data)
		if err != nil {
			return nil, err
		}
	}

	schm := []byte{0, 0, 0, 0, 'i', 't', 'u', 'n', 0, 0, 0, 0}
	var zeroSign [sinfSignBytes]byte
	var body []byte
	for _, spec := range []struct {
		tag  string
		data []byte
	}{
		{"frma", []byte("game")},
		{"schm", schm},
		{"schi", scheme},
		{"sign", zeroSign[:]},
	} {
		body, err = appendAtom(body, spec.tag, spec.data)
		if err != nil {
			return nil, err
		}
	}
	result, err := appendAtom(nil, "sinf", body)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseSinf(result)
	if err != nil {
		return nil, err
	}
	actual, err := parsed.ContentKey(model)
	defer clear(actual[:])
	if err != nil || actual != recipe.InnerKey {
		return nil, errors.New("fairplay: synthesized SINF failed local content-key check")
	}
	return result, nil
}
