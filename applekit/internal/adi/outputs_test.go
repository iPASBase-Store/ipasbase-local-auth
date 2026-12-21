package adi

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit/internal/testfixture"
)

func fixtureRecordField(t *testing.T, rec []byte, wantTag uint32, wantSize int) []byte {
	t.Helper()
	if len(rec) < 12 {
		t.Fatalf("short fixture record: %d", len(rec))
	}
	for rest := rec[12:]; len(rest) >= 8; {
		tag := binary.BigEndian.Uint32(rest)
		size := int(binary.BigEndian.Uint32(rest[4:]))
		rest = rest[8:]
		if size < 0 || size > len(rest) {
			t.Fatalf("corrupt fixture field tag=%#x size=%d remaining=%d", tag, size, len(rest))
		}
		if tag == wantTag && size == wantSize {
			return rest[:size]
		}
		rest = rest[size:]
	}
	t.Fatalf("missing fixture field tag=%#x size=%d", wantTag, wantSize)
	return nil
}

func frozenAmdStreamData(t *testing.T) [32]byte {
	t.Helper()
	return [32]byte(fixtureRecordField(t, testfixture.Load(t).Amd.Record, streamDataTag, 32))
}

// Fixed MID/OTP vectors detect changes independently of intermediate representations.
func TestTerminalOutputs(t *testing.T) {
	raw, err := os.ReadFile("testdata/outputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input    string
		Counter  uint32
		Expected map[string]string
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 76 {
		t.Fatal("incomplete public regression vectors")
	}
	streamData := frozenAmdStreamData(t)
	for i, v := range cases {
		input, err := hex.DecodeString(v.Input)
		if err != nil || len(input) != 400 {
			t.Fatal("invalid public input")
		}
		outputs := map[string]any{
			"MID":     provisioningMachineId([16]byte(input[:16])),
			"IDMSOTP": newIdmsOtp([400]byte(input), [32]byte(input[:32])).generate(v.Counter),
			"AMDOTP":  newAmdOtp([272]byte(input[:272]), streamData).generate(v.Counter),
		}
		if len(outputs) != len(v.Expected) {
			t.Fatal("incomplete expected outputs")
		}
		for name, got := range outputs {
			if fmt.Sprintf("%x", got) != v.Expected[name] {
				t.Fatalf("vector %d: %s changed", i, name)
			}
		}
	}
}
