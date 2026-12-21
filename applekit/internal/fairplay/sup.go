package fairplay

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	supRecordSize     = 32
	supfHeaderSize    = 12
	supfMaxArches     = 32
	supHashSize       = 20
	supVersionSuppV1  = 0x01
	supVersionSupfV3  = 0x03
	supVersionSuppV4  = 0x04
	supVersionSupfV5  = 0x05
	cpuSubTypeAbiMask = 0x00ffffff
	maxSupRecordRead  = 1_024
)

// SupPageRecord holds the 16-byte wrapped key material and 16-byte CBC IV for one 4096-byte page.
type SupPageRecord struct {
	Wrapped [16]byte
	Iv      [16]byte
}

// ReadSupfRecords streams a .supf (v3) or .v5.supf (v5) file and returns count records
// starting at startIndex for the matching Mach-O architecture, skipping all unneeded bytes.
func ReadSupfRecords(r io.Reader, cpuType, cpuSubType uint32, startIndex, count int) ([]SupPageRecord, error) {
	if startIndex < 0 || count <= 0 {
		return nil, errors.New("fairplay: invalid SUPF record range")
	}
	var head [supfHeaderSize]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	ver := head[0]
	if ver != supVersionSupfV3 && ver != supVersionSupfV5 {
		return nil, errors.New("fairplay: unsupported SUPF version")
	}
	archCount := binary.BigEndian.Uint32(head[8:12])
	if archCount == 0 || archCount > supfMaxArches {
		return nil, errors.New("fairplay: invalid SUPF architecture count")
	}
	hasSha1 := ver == supVersionSupfV3
	entryHeadSize := 12
	if hasSha1 {
		entryHeadSize += supHashSize
	}

	maskedTargetSub := cpuSubType & cpuSubTypeAbiMask
	var fallback *[]SupPageRecord
	for range archCount {
		entryHead := make([]byte, 4+entryHeadSize)
		if _, err := io.ReadFull(r, entryHead); err != nil {
			return nil, err
		}
		archSize := binary.BigEndian.Uint32(entryHead[0:4])
		entryCpu := binary.BigEndian.Uint32(entryHead[4:8])
		entrySub := binary.BigEndian.Uint32(entryHead[8:12])
		pageCountPos := 12
		if hasSha1 {
			pageCountPos += supHashSize
		}
		pageCount := binary.BigEndian.Uint32(entryHead[pageCountPos : pageCountPos+4])
		if uint64(archSize) < uint64(entryHeadSize) {
			return nil, errors.New("fairplay: invalid SUPF architecture entry size")
		}
		recordsBytes := int64(archSize) - int64(entryHeadSize)
		if uint64(pageCount)*supRecordSize > uint64(recordsBytes) {
			return nil, errors.New("fairplay: truncated SUPF page table")
		}

		cpuMatch := entryCpu == cpuType
		exactSub := cpuMatch && ((entrySub & cpuSubTypeAbiMask) == maskedTargetSub)
		if !cpuMatch {
			if err := skipSupBytes(r, recordsBytes); err != nil {
				return nil, err
			}
			continue
		}
		if uint64(startIndex)+uint64(count) > uint64(pageCount) {
			if err := skipSupBytes(r, recordsBytes); err != nil {
				return nil, err
			}
			continue
		}
		skipBefore := int64(startIndex) * supRecordSize
		if !exactSub && cpuSubType != 0 && fallback != nil {
			if err := skipSupBytes(r, recordsBytes); err != nil {
				return nil, err
			}
			continue
		}
		if err := skipSupBytes(r, skipBefore); err != nil {
			return nil, err
		}
		records, err := readSupRecords(r, count)
		if err != nil {
			return nil, err
		}
		if exactSub || cpuSubType == 0 {
			return records, nil
		}
		// Keep first matching cpuType if subtype differs, and continue scanning for an exact subtype.
		fallback = &records
		consumed := skipBefore + int64(count)*supRecordSize
		if err := skipSupBytes(r, recordsBytes-consumed); err != nil {
			return nil, err
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return nil, errors.New("fairplay: matching SUPF architecture not found")
}

// ReadSuppRecords streams a .supp (v1) or .v4.supp (v4) file and returns count records
// starting at startPage, skipping all unneeded bytes.
func ReadSuppRecords(r io.Reader, startPage, count int) ([]SupPageRecord, error) {
	if startPage < 0 || count <= 0 {
		return nil, errors.New("fairplay: invalid SUPP record range")
	}
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	switch head[0] {
	case supVersionSuppV1:
		var extra [supHashSize + 4]byte
		if _, err := io.ReadFull(r, extra[:]); err != nil {
			return nil, err
		}
		pageCount := binary.BigEndian.Uint32(extra[supHashSize:])
		if uint64(startPage)+uint64(count) > uint64(pageCount) {
			return nil, errors.New("fairplay: SUPP page index out of bounds")
		}
	case supVersionSuppV4:
		var countBuf [4]byte
		if _, err := io.ReadFull(r, countBuf[:]); err != nil {
			return nil, err
		}
		pageCount := binary.BigEndian.Uint32(countBuf[:])
		if uint64(startPage)+uint64(count) > uint64(pageCount) {
			return nil, errors.New("fairplay: SUPP page index out of bounds")
		}
	default:
		return nil, errors.New("fairplay: unsupported SUPP version")
	}

	if err := skipSupBytes(r, int64(startPage)*supRecordSize); err != nil {
		return nil, err
	}
	return readSupRecords(r, count)
}

func readSupRecords(r io.Reader, count int) ([]SupPageRecord, error) {
	if count <= 0 || count > maxSupRecordRead {
		return nil, errors.New("fairplay: SUP record count out of range")
	}
	raw := make([]byte, count*supRecordSize)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	out := make([]SupPageRecord, count)
	for i := range count {
		off := i * supRecordSize
		copy(out[i].Wrapped[:], raw[off:off+16])
		copy(out[i].Iv[:], raw[off+16:off+32])
	}
	return out, nil
}

func skipSupBytes(r io.Reader, n int64) error {
	if n <= 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, r, n)
	return err
}
