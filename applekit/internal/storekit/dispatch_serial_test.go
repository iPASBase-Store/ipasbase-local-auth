package storekit

import (
	"strings"
	"testing"
)

func TestDeviceSerialNumber(t *testing.T) {
	s1 := deviceSerialNumber("001122aabbcc")
	s2 := deviceSerialNumber(" 001122AABBCC ")
	s3 := deviceSerialNumber("FFEEDDCCBBAA")

	if len(s1) != serialLength {
		t.Fatalf("serial length = %d, want %d", len(s1), serialLength)
	}
	if s1 != s2 {
		t.Fatalf("serial not deterministic/case-insensitive: %q vs %q", s1, s2)
	}
	if s1 == s3 {
		t.Fatalf("distinct GUIDs produced identical serial %q", s1)
	}
	for i := range len(s1) {
		c := s1[i]
		if !strings.ContainsRune(serialAlphabet, rune(c)) || c == 'I' || c == 'O' {
			t.Fatalf("unexpected char %q in serial %q", c, s1)
		}
	}
}
