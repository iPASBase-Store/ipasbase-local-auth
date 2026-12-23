package httpx

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

func TestReadResponseBody(t *testing.T) {
	payload := []byte(strings.Repeat("Apple response\n", 100))

	encode := func(encoding string, body []byte) []byte {
		t.Helper()
		var buffer bytes.Buffer
		var writer io.WriteCloser
		switch encoding {
		case "gzip":
			writer = gzip.NewWriter(&buffer)
		case "deflate":
			writer = zlib.NewWriter(&buffer)
		case "br":
			writer = brotli.NewWriter(&buffer)
		default:
			return body
		}
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}

	for _, encoding := range []string{"", "identity", "gzip", "deflate", "br", "gzip, br"} {
		t.Run(encoding, func(t *testing.T) {
			wire := payload
			for _, layer := range strings.Split(encoding, ", ") {
				wire = encode(layer, wire)
			}
			response := &http.Response{Header: http.Header{"Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(wire))}
			body, err := ReadResponseBody(response, int64(len(payload)))
			if err != nil || !bytes.Equal(body, payload) {
				t.Fatalf("decode %q: bytes=%d err=%v", encoding, len(body), err)
			}
		})
	}
	for _, tc := range []struct {
		name, encoding string
		wire           []byte
		limit          int64
	}{
		{"wire limit", "", payload, 10},
		{"expanded limit", "gzip", encode("gzip", payload), 100},
		{"wire limit after deflate end", "deflate", append(encode("deflate", []byte("ok")), make([]byte, 1_024)...), 100},
		{"wire limit after brotli end", "br", append(encode("br", []byte("ok")), make([]byte, 1_024)...), 100},
		{"broken gzip", "gzip", []byte("broken"), 100},
		{"broken deflate", "deflate", []byte("broken"), 100},
		{"broken brotli", "br", []byte{0xff, 0xff}, 100},
		{"unknown", "unknown", nil, 100},
		{"invalid limit", "", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := &http.Response{Header: http.Header{"Content-Encoding": {tc.encoding}}, Body: io.NopCloser(bytes.NewReader(tc.wire))}
			if _, err := ReadResponseBody(response, tc.limit); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
}

func TestDiagnosticHelpersAndHttpError(t *testing.T) {
	if got := (&HttpError{StatusCode: 503}).Diagnostic(); got != "http status=503" {
		t.Fatalf("HttpError.Diagnostic() = %q", got)
	}
	if got := (&DiagnosticError{Message: "bad", Detail: "invalid_body body=html bytes=42"}).Diagnostic(); got != "invalid_body body=html bytes=42" {
		t.Fatalf("DiagnosticError.Diagnostic() = %q", got)
	}
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"", "empty"},
		{"   \r\n\t ", "empty"},
		{"bplist00\x00\x01", "bplist"},
		{`  {"errors":[]}`, "json"},
		{`[1,2,3]`, "json"},
		{"<!DOCTYPE html><html></html>", "html"},
		{"<html><body>err</body></html>", "html"},
		{"<?xml version=\"1.0\"?><plist version=\"1.0\"></plist>", "plist"},
		{"<?xml version=\"1.0\"?><root/>", "xml"},
		{"plain text error", "other"},
	} {
		if got := BodyFormat([]byte(tc.raw)); got != tc.want {
			t.Fatalf("BodyFormat(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{" secondaryAuth ", 32, "secondaryAuth"},
		{"ERR_CODE-1.2", 32, "ERR_CODE-1.2"},
		{"", 32, ""},
		{"has space", 32, ""},
		{"https://example.com", 32, ""},
		{"line\nbreak", 32, ""},
		{"user@example.com", 32, ""},
		{"too-long-token", 4, ""},
	} {
		if got := SafeToken(tc.in, tc.max); got != tc.want {
			t.Fatalf("SafeToken(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}
