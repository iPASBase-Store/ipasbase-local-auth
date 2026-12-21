package fairplay

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildTestSupf(version byte, entries []struct {
	cpu, sub uint32
	records  []SupPageRecord
}) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(len(entries)))
	for _, entry := range entries {
		var arch []byte
		arch = binary.BigEndian.AppendUint32(arch, entry.cpu)
		arch = binary.BigEndian.AppendUint32(arch, entry.sub)
		if version == supVersionSupfV3 {
			arch = append(arch, make([]byte, supHashSize)...)
		}
		arch = binary.BigEndian.AppendUint32(arch, uint32(len(entry.records)))
		for _, rec := range entry.records {
			arch = append(arch, rec.Wrapped[:]...)
			arch = append(arch, rec.Iv[:]...)
		}
		body = binary.BigEndian.AppendUint32(body, uint32(len(arch)))
		body = append(body, arch...)
	}
	out := []byte{version, '5', '0', '7'}
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, body...)
	// Trailing cert+sig bytes should be ignored by streaming reader.
	out = append(out, make([]byte, 128)...)
	return out
}

func buildTestSupp(version byte, records []SupPageRecord) []byte {
	out := []byte{version, '5', '0', '7'}
	if version == supVersionSuppV1 {
		out = append(out, make([]byte, supHashSize)...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(records)))
	for _, rec := range records {
		out = append(out, rec.Wrapped[:]...)
		out = append(out, rec.Iv[:]...)
	}
	out = append(out, make([]byte, 128)...)
	return out
}

func TestReadSupfRecordsV3AndV5(t *testing.T) {
	recArmv7 := SupPageRecord{Wrapped: [16]byte{1}, Iv: [16]byte{2}}
	recArm64A := SupPageRecord{Wrapped: [16]byte{3}, Iv: [16]byte{4}}
	recArm64B := SupPageRecord{Wrapped: [16]byte{5}, Iv: [16]byte{6}}
	entries := []struct {
		cpu, sub uint32
		records  []SupPageRecord
	}{
		{cpu: 0x0c, sub: 9, records: []SupPageRecord{recArmv7}},
		{cpu: 0x0100000c, sub: 0, records: []SupPageRecord{recArm64A, recArm64B}},
	}

	for _, ver := range []byte{supVersionSupfV3, supVersionSupfV5} {
		raw := buildTestSupf(ver, entries)
		got, err := ReadSupfRecords(bytes.NewReader(raw), 0x0100000c, 0x80000000, 0, 2)
		if err != nil {
			t.Fatalf("ver=%d: %v", ver, err)
		}
		if len(got) != 2 || got[0] != recArm64A || got[1] != recArm64B {
			t.Fatalf("ver=%d: unexpected records %+v", ver, got)
		}
	}
}

func TestReadSuppRecordsV1AndV4(t *testing.T) {
	records := []SupPageRecord{
		{Wrapped: [16]byte{0}, Iv: [16]byte{0}},
		{Wrapped: [16]byte{1}, Iv: [16]byte{1}},
		{Wrapped: [16]byte{2}, Iv: [16]byte{2}},
		{Wrapped: [16]byte{3}, Iv: [16]byte{3}},
		{Wrapped: [16]byte{4}, Iv: [16]byte{4}},
		{Wrapped: [16]byte{5}, Iv: [16]byte{5}},
	}
	for _, ver := range []byte{supVersionSuppV1, supVersionSuppV4} {
		raw := buildTestSupp(ver, records)
		got, err := ReadSuppRecords(bytes.NewReader(raw), 4, 2)
		if err != nil {
			t.Fatalf("ver=%d: %v", ver, err)
		}
		if len(got) != 2 || got[0] != records[4] || got[1] != records[5] {
			t.Fatalf("ver=%d: unexpected records %+v", ver, got)
		}
		if _, err := ReadSuppRecords(bytes.NewReader(raw), 5, 2); err == nil {
			t.Fatalf("ver=%d: expected out-of-bounds error", ver)
		}
	}
}
