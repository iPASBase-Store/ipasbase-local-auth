package ipa

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"hash"
	"math/big"
	"strings"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	maxBerDepth       = 32
	maxBerLengthBytes = 4
)

var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 7, 2}
	oidMessageDigest     = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 9, 4}
	oidSigningTime       = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 9, 5}
	oidAppleCdHashes     = asn1.ObjectIdentifier{1, 2, 840, 113_635, 100, 9, 1}
	oidAppleCdHashes2    = asn1.ObjectIdentifier{1, 2, 840, 113_635, 100, 9, 2}
	oidAppleAppStoreCert  = asn1.ObjectIdentifier{1, 2, 840, 113_635, 100, 6, 1, 3}
	oidAppleMacStoreCert  = asn1.ObjectIdentifier{1, 2, 840, 113_635, 100, 6, 1, 9}
	oidAppleTvosStoreCert = asn1.ObjectIdentifier{1, 2, 840, 113_635, 100, 6, 1, 24}
	oidAppleXrosStoreCert = asn1.ObjectIdentifier{1, 2, 840, 113_635, 100, 6, 1, 36}

	oidSha1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSha256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSha384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSha512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidRsaEncryption = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 1, 1}
	oidSha1WithRsa   = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 1, 5}
	oidSha256WithRsa = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 1, 11}
	oidSha384WithRsa = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 1, 12}
	oidSha512WithRsa = asn1.ObjectIdentifier{1, 2, 840, 113_549, 1, 1, 13}
	oidEcdsaSha1     = asn1.ObjectIdentifier{1, 2, 840, 10_045, 4, 1}
	oidEcdsaSha256   = asn1.ObjectIdentifier{1, 2, 840, 10_045, 4, 3, 2}
	oidEcdsaSha384   = asn1.ObjectIdentifier{1, 2, 840, 10_045, 4, 3, 3}
	oidEcdsaSha512   = asn1.ObjectIdentifier{1, 2, 840, 10_045, 4, 3, 4}
)

type cmsResult struct {
	leaf          *x509.Certificate
	leafNotAfter  time.Time
	signer        string
	issuer        string
	appleTrusted  bool
	altCdVerified bool
}

func verifyCmsSignature(cmsBytes, primaryCd, altCd []byte, customRoots *x509.CertPool) (cmsResult, error) {
	var out cmsResult
	cursor, err := unwrapCmsSignedData(cmsBytes)
	if err != nil {
		return out, err
	}
	// version, digestAlgorithms, encapContentInfo
	for range 3 {
		if _, cursor, err = readBerElement(cursor, 0); err != nil {
			return out, errors.New("ipa: truncated SignedData header")
		}
	}
	var certs []*x509.Certificate
	var signerInfosRaw []byte
	for len(cursor) > 0 {
		elem, next, err := readBerElement(cursor, 0)
		if err != nil {
			return out, err
		}
		cursor = next
		switch {
		case elem.class == asn1.ClassContextSpecific && elem.tag == 0:
			certs, err = parseBerCertificates(elem.content)
			if err != nil {
				return out, err
			}
		case elem.class == asn1.ClassContextSpecific && elem.tag == 1:
			// CRLs ignored.
		case elem.class == asn1.ClassUniversal && elem.tag == asn1.TagSet && elem.constructed:
			signerInfosRaw = elem.content
		}
	}
	if len(certs) == 0 || len(signerInfosRaw) == 0 {
		return out, errors.New("ipa: missing CMS certificates or SignerInfo")
	}

	roots := customRoots
	if roots == nil {
		roots, err = appleCodeSignRoots()
		if err != nil {
			return out, err
		}
	}
	var fallback *cmsResult
	var lastErr error
	for rest := signerInfosRaw; len(rest) > 0; {
		var siElem berElement
		siElem, rest, err = readBerElement(rest, 0)
		if err != nil || siElem.class != asn1.ClassUniversal || !siElem.constructed || siElem.tag != asn1.TagSequence {
			lastErr = errors.New("ipa: invalid SignerInfo")
			break
		}
		info, verifyErr := verifyOneSigner(siElem.content, certs, primaryCd, altCd, roots)
		if verifyErr != nil {
			lastErr = verifyErr
			continue
		}
		if info.appleTrusted {
			return info, nil
		}
		if fallback == nil {
			copied := info
			fallback = &copied
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	if lastErr != nil {
		return out, lastErr
	}
	return out, errors.New("ipa: invalid SignerInfo")
}

func verifyOneSigner(raw []byte, certs []*x509.Certificate, primaryCd, altCd []byte, roots *x509.CertPool) (cmsResult, error) {
	var out cmsResult
	parsedSigner, err := parseSignerInfo(raw)
	if err != nil {
		return out, err
	}
	leaf, err := matchSignerCertificate(certs, parsedSigner.sid)
	if err != nil {
		return out, err
	}
	out.leaf = leaf
	out.leafNotAfter = leaf.NotAfter
	out.signer = certDisplayName(leaf.Subject)
	out.issuer = certDisplayName(leaf.Issuer)

	digestAlgo, hasDigest := cryptoHashForOid(parsedSigner.digestAlgo)
	if !hasDigest {
		return out, errors.New("ipa: unsupported CMS digest algorithm")
	}
	sigAlgo, err := x509SignatureAlgorithm(parsedSigner.sigAlgo, parsedSigner.digestAlgo, leaf.PublicKeyAlgorithm)
	if err != nil {
		return out, err
	}

	var signingTime *time.Time
	if len(parsedSigner.signedAttrs.content) > 0 {
		attrs, err := parseCmsAttributes(parsedSigner.signedAttrs.content)
		if err != nil {
			return out, err
		}
		digest, ok := attrs.messageDigest()
		if !ok {
			return out, errors.New("ipa: CMS signedAttrs lacks messageDigest")
		}
		expected := hashBytes(digestAlgo, primaryCd)
		if !bytes.Equal(digest, expected) {
			return out, errors.New("ipa: CMS messageDigest mismatch")
		}
		altVerified, err := attrs.verifyCdHashes(primaryCd, altCd)
		if err != nil {
			return out, err
		}
		out.altCdVerified = altVerified
		signingTime = attrs.signingTime()
		derAttrs := derSetBytes(parsedSigner.signedAttrs)
		if err := leaf.CheckSignature(sigAlgo, derAttrs, parsedSigner.signature); err != nil {
			return out, err
		}
	} else {
		if err := leaf.CheckSignature(sigAlgo, primaryCd, parsedSigner.signature); err != nil {
			return out, err
		}
	}

	certPool := x509.NewCertPool()
	for _, c := range certs {
		if c != leaf {
			certPool.AddCert(c)
		}
	}
	verifyAt := leaf.NotBefore.Add(time.Second)
	if leaf.NotAfter.Before(verifyAt) {
		verifyAt = leaf.NotBefore
	}
	if signingTime != nil && !signingTime.Before(leaf.NotBefore) && !signingTime.After(leaf.NotAfter) {
		verifyAt = *signingTime
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: certPool,
		CurrentTime:   verifyAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err == nil {
		out.appleTrusted = true
	}
	return out, nil
}

type parsedSignerInfo struct {
	sid         berElement
	digestAlgo  asn1.ObjectIdentifier
	signedAttrs berElement
	sigAlgo     asn1.ObjectIdentifier
	signature   []byte
}

func parseSignerInfo(raw []byte) (parsedSignerInfo, error) {
	var out parsedSignerInfo
	// version
	_, cursor, err := readBerElement(raw, 0)
	if err != nil {
		return out, err
	}
	// sid
	out.sid, cursor, err = readBerElement(cursor, 0)
	if err != nil {
		return out, err
	}
	// digestAlgorithm
	digestElem, cursor, err := readBerElement(cursor, 0)
	if err != nil {
		return out, err
	}
	var digestAlg pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(digestElem.full, &digestAlg); err != nil {
		return out, err
	}
	out.digestAlgo = digestAlg.Algorithm

	// optional signedAttrs [0] IMPLICIT
	nextElem, cursor, err := readBerElement(cursor, 0)
	if err != nil {
		return out, err
	}
	if nextElem.class == asn1.ClassContextSpecific && nextElem.tag == 0 {
		out.signedAttrs = nextElem
		nextElem, cursor, err = readBerElement(cursor, 0)
		if err != nil {
			return out, err
		}
	}
	var sigAlg pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(nextElem.full, &sigAlg); err != nil {
		return out, err
	}
	out.sigAlgo = sigAlg.Algorithm

	sigElem, _, err := readBerElement(cursor, 0)
	if err != nil || sigElem.class != asn1.ClassUniversal || sigElem.tag != asn1.TagOctetString || sigElem.constructed {
		return out, errors.New("ipa: missing CMS signature bytes")
	}
	out.signature = sigElem.content
	return out, nil
}

func matchSignerCertificate(certs []*x509.Certificate, sid berElement) (*x509.Certificate, error) {
	switch {
	case sid.class == asn1.ClassUniversal && sid.tag == asn1.TagSequence:
		var ias struct {
			Issuer       asn1.RawValue
			SerialNumber *big.Int
		}
		if _, err := asn1.Unmarshal(sid.full, &ias); err != nil || ias.SerialNumber == nil {
			return nil, errors.New("ipa: invalid CMS IssuerAndSerialNumber")
		}
		for _, c := range certs {
			if bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) && c.SerialNumber.Cmp(ias.SerialNumber) == 0 {
				return c, nil
			}
		}
	case sid.class == asn1.ClassContextSpecific && sid.tag == 0:
		for _, c := range certs {
			if bytes.Equal(c.SubjectKeyId, sid.content) {
				return c, nil
			}
		}
	}
	return nil, errors.New("ipa: CMS signer certificate not found")
}

func parseBerCertificates(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for cursor := raw; len(cursor) > 0; {
		elem, next, err := readBerElement(cursor, 0)
		if err != nil {
			return nil, err
		}
		cursor = next
		cert, err := x509.ParseCertificate(elem.full)
		if err != nil {
			return nil, err
		}
		filterAppleMarkerCriticalOids(cert)
		certs = append(certs, cert)
	}
	return certs, nil
}

func isAppleCertMarkerOid(oid asn1.ObjectIdentifier) bool {
	return len(oid) > 6 && oid[0] == 1 && oid[1] == 2 && oid[2] == 840 && oid[3] == 113_635 && oid[4] == 100 && oid[5] == 6
}

func filterAppleMarkerCriticalOids(cert *x509.Certificate) {
	if cert == nil || len(cert.UnhandledCriticalExtensions) == 0 {
		return
	}
	kept := cert.UnhandledCriticalExtensions[:0]
	for _, oid := range cert.UnhandledCriticalExtensions {
		if !isAppleCertMarkerOid(oid) {
			kept = append(kept, oid)
		}
	}
	cert.UnhandledCriticalExtensions = kept
}

func unwrapCmsSignedData(cmsBytes []byte) ([]byte, error) {
	ci, rest, err := readBerElement(cmsBytes, 0)
	if err != nil || len(rest) != 0 || ci.class != asn1.ClassUniversal || !ci.constructed || ci.tag != asn1.TagSequence {
		return nil, errors.New("ipa: invalid CMS ContentInfo")
	}
	ctElem, ciBody, err := readBerElement(ci.content, 0)
	if err != nil {
		return nil, err
	}
	var contentType asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(ctElem.full, &contentType); err != nil || !contentType.Equal(oidSignedData) {
		return nil, errors.New("ipa: CMS ContentInfo is not SignedData")
	}
	sdWrap, ciRest, err := readBerElement(ciBody, 0)
	if err != nil || len(ciRest) != 0 || sdWrap.class != asn1.ClassContextSpecific || sdWrap.tag != 0 || !sdWrap.constructed {
		return nil, errors.New("ipa: missing SignedData payload")
	}
	sdElem, wrapRest, err := readBerElement(sdWrap.content, 0)
	if err != nil || len(wrapRest) != 0 || sdElem.class != asn1.ClassUniversal || !sdElem.constructed || sdElem.tag != asn1.TagSequence {
		return nil, errors.New("ipa: invalid SignedData sequence")
	}
	return sdElem.content, nil
}

func extractCmsEncapContent(cmsBytes []byte) ([]byte, error) {
	cursor, err := unwrapCmsSignedData(cmsBytes)
	if err != nil {
		return nil, err
	}
	// version, digestAlgorithms
	for range 2 {
		if _, cursor, err = readBerElement(cursor, 0); err != nil {
			return nil, errors.New("ipa: truncated SignedData header")
		}
	}
	encapElem, _, err := readBerElement(cursor, 0)
	if err != nil || encapElem.class != asn1.ClassUniversal || !encapElem.constructed || encapElem.tag != asn1.TagSequence {
		return nil, errors.New("ipa: missing encapContentInfo")
	}
	// skip eContentType OID
	_, encapRest, err := readBerElement(encapElem.content, 0)
	if err != nil || len(encapRest) == 0 {
		return nil, errors.New("ipa: missing encapsulated content")
	}
	ecWrap, _, err := readBerElement(encapRest, 0)
	if err != nil || ecWrap.class != asn1.ClassContextSpecific || ecWrap.tag != 0 || !ecWrap.constructed {
		return nil, errors.New("ipa: invalid encapsulated content wrapper")
	}
	ecElem, _, err := readBerElement(ecWrap.content, 0)
	if err != nil || ecElem.class != asn1.ClassUniversal || ecElem.tag != asn1.TagOctetString {
		return nil, errors.New("ipa: encapsulated content is not OCTET STRING")
	}
	var out bytes.Buffer
	if err := collectOctetString(ecElem, &out, 0); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func collectOctetString(elem berElement, out *bytes.Buffer, depth int) error {
	if depth > maxBerDepth {
		return errors.New("ipa: CMS OCTET STRING nesting too deep")
	}
	if elem.class != asn1.ClassUniversal || elem.tag != asn1.TagOctetString {
		return errors.New("ipa: unexpected non-OCTET STRING chunk")
	}
	if !elem.constructed {
		out.Write(elem.content)
		return nil
	}
	for cursor := elem.content; len(cursor) > 0; {
		child, next, err := readBerElement(cursor, 0)
		if err != nil {
			return err
		}
		cursor = next
		if err := collectOctetString(child, out, depth+1); err != nil {
			return err
		}
	}
	return nil
}

type cmsAttribute struct {
	oid    asn1.ObjectIdentifier
	values []berElement
}

type cmsAttributeList []cmsAttribute

func parseCmsAttributes(raw []byte) (cmsAttributeList, error) {
	var attrs cmsAttributeList
	for cursor := raw; len(cursor) > 0; {
		seq, next, err := readBerElement(cursor, 0)
		if err != nil || seq.class != asn1.ClassUniversal || seq.tag != asn1.TagSequence || !seq.constructed {
			return nil, errors.New("ipa: invalid CMS attribute")
		}
		cursor = next
		oidElem, rest, err := readBerElement(seq.content, 0)
		if err != nil {
			return nil, err
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(oidElem.full, &oid); err != nil {
			return nil, err
		}
		setElem, rest, err := readBerElement(rest, 0)
		if err != nil || len(rest) != 0 || setElem.class != asn1.ClassUniversal || setElem.tag != asn1.TagSet || !setElem.constructed {
			return nil, errors.New("ipa: invalid CMS attribute value set")
		}
		var values []berElement
		for valCursor := setElem.content; len(valCursor) > 0; {
			v, valNext, err := readBerElement(valCursor, 0)
			if err != nil {
				return nil, err
			}
			valCursor = valNext
			values = append(values, v)
		}
		attrs = append(attrs, cmsAttribute{oid: oid, values: values})
	}
	return attrs, nil
}

func (a cmsAttributeList) messageDigest() ([]byte, bool) {
	for _, item := range a {
		if item.oid.Equal(oidMessageDigest) && len(item.values) == 1 &&
			item.values[0].class == asn1.ClassUniversal && item.values[0].tag == asn1.TagOctetString {
			return item.values[0].content, true
		}
	}
	return nil, false
}

func (a cmsAttributeList) signingTime() *time.Time {
	for _, item := range a {
		if item.oid.Equal(oidSigningTime) && len(item.values) == 1 {
			var t time.Time
			if _, err := asn1.Unmarshal(item.values[0].full, &t); err == nil {
				return &t
			}
		}
	}
	return nil
}

func (a cmsAttributeList) verifyCdHashes(primaryCd, altCd []byte) (altVerified bool, err error) {
	for _, item := range a {
		if item.oid.Equal(oidAppleCdHashes2) {
			var hashes [][]byte
			for _, val := range item.values {
				var entry struct {
					DigestAlgo asn1.ObjectIdentifier
					Digest     []byte
				}
				if _, err := asn1.Unmarshal(val.full, &entry); err != nil {
					return false, errors.New("ipa: invalid CDHashes2 entry")
				}
				hashes = append(hashes, entry.Digest)
			}
			if !containsHashMatch(hashes, primaryCd) {
				return false, errors.New("ipa: primary CodeDirectory missing from CDHashes2")
			}
			if len(altCd) > 0 {
				if !containsHashMatch(hashes, altCd) {
					return false, errors.New("ipa: alternate CodeDirectory missing from CDHashes2")
				}
				altVerified = true
			}
		}
		if item.oid.Equal(oidAppleCdHashes) && len(item.values) == 1 &&
			item.values[0].class == asn1.ClassUniversal && item.values[0].tag == asn1.TagOctetString {
			var doc struct {
				Hashes [][]byte `plist:"cdhashes"`
			}
			if _, err := plistutil.Unmarshal(item.values[0].content, &doc); err != nil {
				return false, errors.New("ipa: invalid CDHashes plist")
			}
			if !containsTruncatedShaHash(doc.Hashes, primaryCd) {
				return false, errors.New("ipa: primary CodeDirectory missing from CDHashes")
			}
			if len(altCd) > 0 && containsTruncatedShaHash(doc.Hashes, altCd) {
				altVerified = true
			}
		}
	}
	return altVerified, nil
}

func containsHashMatch(hashes [][]byte, target []byte) bool {
	s1 := sha1.Sum(target)
	s256 := sha256.Sum256(target)
	s384 := sha512.Sum384(target)
	s512 := sha512.Sum512(target)
	for _, h := range hashes {
		if bytes.Equal(h, s1[:]) || bytes.Equal(h, s256[:]) || bytes.Equal(h, s384[:]) || bytes.Equal(h, s512[:]) {
			return true
		}
	}
	return false
}

func containsTruncatedShaHash(hashes [][]byte, target []byte) bool {
	const truncatedLen = 20
	s1 := sha1.Sum(target)
	s256 := sha256.Sum256(target)
	for _, h := range hashes {
		if bytes.Equal(h, s1[:]) || bytes.Equal(h, s256[:truncatedLen]) || bytes.Equal(h, s256[:]) {
			return true
		}
	}
	return false
}

func derSetBytes(attr berElement) []byte {
	if !attr.indefinite() && len(attr.full) > 0 {
		out := bytes.Clone(attr.full)
		out[0] = 0x31
		return out
	}
	content := attr.content
	l := len(content)
	var header []byte
	switch {
	case l < 0x80:
		header = []byte{0x31, byte(l)}
	case l <= 0xff:
		header = []byte{0x31, 0x81, byte(l)}
	case l <= 0xffff:
		header = []byte{0x31, 0x82, byte(l >> 8), byte(l)}
	case l <= 0xffffff:
		header = []byte{0x31, 0x83, byte(l >> 16), byte(l >> 8), byte(l)}
	default:
		header = []byte{0x31, 0x84, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}
	}
	out := make([]byte, 0, len(header)+l)
	out = append(out, header...)
	return append(out, content...)
}

type berElement struct {
	class          int
	constructed    bool
	tag            int
	indefiniteFlag bool
	full           []byte
	content        []byte
}

func (b berElement) indefinite() bool { return b.indefiniteFlag }

func readBerElement(raw []byte, depth int) (berElement, []byte, error) {
	var elem berElement
	if depth > maxBerDepth {
		return elem, nil, errors.New("ipa: CMS ASN.1 nesting too deep")
	}
	if len(raw) < 2 {
		return elem, nil, errors.New("ipa: truncated CMS ASN.1 element")
	}
	b0 := raw[0]
	elem.class = int(b0 >> 6)
	elem.constructed = (b0 & 0x20) != 0
	tag := int(b0 & 0x1f)
	pos := 1
	if tag == 0x1f {
		tag = 0
		for {
			if pos >= len(raw) {
				return elem, nil, errors.New("ipa: truncated CMS ASN.1 high tag")
			}
			b := raw[pos]
			pos++
			tag = (tag << 7) | int(b&0x7f)
			if b&0x80 == 0 {
				break
			}
		}
	}
	elem.tag = tag
	if pos >= len(raw) {
		return elem, nil, errors.New("ipa: truncated CMS ASN.1 length")
	}
	lenByte := raw[pos]
	pos++
	switch {
	case lenByte < 0x80:
		length := int(lenByte)
		if pos+length > len(raw) {
			return elem, nil, errors.New("ipa: truncated CMS ASN.1 payload")
		}
		elem.content = raw[pos : pos+length]
		elem.full = raw[:pos+length]
		return elem, raw[pos+length:], nil
	case lenByte == 0x80:
		if !elem.constructed {
			return elem, nil, errors.New("ipa: primitive CMS element cannot use indefinite length")
		}
		elem.indefiniteFlag = true
		start := pos
		cursor := raw[pos:]
		for {
			if len(cursor) < 2 {
				return elem, nil, errors.New("ipa: missing CMS ASN.1 EOC terminator")
			}
			if cursor[0] == 0 && cursor[1] == 0 {
				end := len(raw) - len(cursor)
				elem.content = raw[start:end]
				elem.full = raw[:end+2]
				return elem, raw[end+2:], nil
			}
			_, next, err := readBerElement(cursor, depth+1)
			if err != nil {
				return elem, nil, err
			}
			cursor = next
		}
	default:
		count := int(lenByte & 0x7f)
		if count > maxBerLengthBytes || pos+count > len(raw) {
			return elem, nil, errors.New("ipa: unsupported CMS ASN.1 length")
		}
		var length uint64
		for i := range count {
			length = (length << 8) | uint64(raw[pos+i])
		}
		pos += count
		if length > uint64(len(raw)-pos) {
			return elem, nil, errors.New("ipa: truncated CMS ASN.1 payload")
		}
		elem.content = raw[pos : pos+int(length)]
		elem.full = raw[:pos+int(length)]
		return elem, raw[pos+int(length):], nil
	}
}

func cryptoHashForOid(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(oidSha1):
		return crypto.SHA1, true
	case oid.Equal(oidSha256):
		return crypto.SHA256, true
	case oid.Equal(oidSha384):
		return crypto.SHA384, true
	case oid.Equal(oidSha512):
		return crypto.SHA512, true
	default:
		return 0, false
	}
}

func hashBytes(algo crypto.Hash, data []byte) []byte {
	var h hash.Hash
	switch algo {
	case crypto.SHA1:
		h = sha1.New()
	case crypto.SHA256:
		h = sha256.New()
	case crypto.SHA384:
		h = sha512.New384()
	case crypto.SHA512:
		h = sha512.New()
	default:
		return nil
	}
	h.Write(data)
	return h.Sum(nil)
}

func x509SignatureAlgorithm(sigOid, digestOid asn1.ObjectIdentifier, keyAlgo x509.PublicKeyAlgorithm) (x509.SignatureAlgorithm, error) {
	switch {
	case sigOid.Equal(oidSha1WithRsa):
		return x509.SHA1WithRSA, nil
	case sigOid.Equal(oidSha256WithRsa):
		return x509.SHA256WithRSA, nil
	case sigOid.Equal(oidSha384WithRsa):
		return x509.SHA384WithRSA, nil
	case sigOid.Equal(oidSha512WithRsa):
		return x509.SHA512WithRSA, nil
	case sigOid.Equal(oidEcdsaSha1):
		return x509.ECDSAWithSHA1, nil
	case sigOid.Equal(oidEcdsaSha256):
		return x509.ECDSAWithSHA256, nil
	case sigOid.Equal(oidEcdsaSha384):
		return x509.ECDSAWithSHA384, nil
	case sigOid.Equal(oidEcdsaSha512):
		return x509.ECDSAWithSHA512, nil
	case sigOid.Equal(oidRsaEncryption) || keyAlgo == x509.RSA:
		switch {
		case digestOid.Equal(oidSha1):
			return x509.SHA1WithRSA, nil
		case digestOid.Equal(oidSha256):
			return x509.SHA256WithRSA, nil
		case digestOid.Equal(oidSha384):
			return x509.SHA384WithRSA, nil
		case digestOid.Equal(oidSha512):
			return x509.SHA512WithRSA, nil
		}
	case keyAlgo == x509.ECDSA:
		switch {
		case digestOid.Equal(oidSha1):
			return x509.ECDSAWithSHA1, nil
		case digestOid.Equal(oidSha256):
			return x509.ECDSAWithSHA256, nil
		case digestOid.Equal(oidSha384):
			return x509.ECDSAWithSHA384, nil
		case digestOid.Equal(oidSha512):
			return x509.ECDSAWithSHA512, nil
		}
	}
	return x509.UnknownSignatureAlgorithm, errors.New("ipa: unsupported CMS signature algorithm")
}

func isAppStoreLeaf(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidAppleAppStoreCert) ||
			ext.Id.Equal(oidAppleMacStoreCert) ||
			ext.Id.Equal(oidAppleTvosStoreCert) ||
			ext.Id.Equal(oidAppleXrosStoreCert) {
			return true
		}
	}
	switch leaf.Subject.CommonName {
	case "Apple iPhone OS Application Signing",
		"Apple Mac OS Application Signing",
		"Apple TVOS Application Signing",
		"Apple XROS Application Signing":
		return true
	}
	return false
}

func certDisplayName(name pkix.Name) string {
	if name.CommonName != "" {
		return name.CommonName
	}
	if len(name.Organization) > 0 {
		return strings.Join(name.Organization, ", ")
	}
	return name.String()
}
