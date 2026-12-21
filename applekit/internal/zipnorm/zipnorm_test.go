package zipnorm

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"testing"
	"time"
)

func TestNeedsNormalization(t *testing.T) {
	buildSingle := func(mutate func(*zip.Writer) error) *zip.Reader {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		if err := mutate(zw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		return zr
	}

	normalized := buildSingle(func(zw *zip.Writer) error {
		if err := WriteFile(zw, "Payload/App.app/data.bin", []byte("stored"), zip.Store, time.Date(2_025, 1, 2, 3, 4, 0, 0, time.UTC)); err != nil {
			return err
		}
		return WriteFile(zw, "Payload/App.app/Info.plist", []byte("<plist/>"), zip.Deflate, time.Date(2_025, 1, 2, 3, 4, 0, 0, time.UTC))
	})
	if NeedsNormalization(normalized) {
		t.Fatal("expected normalized archive to return NeedsNormalization=false")
	}

	cver30 := buildSingle(func(zw *zip.Writer) error {
		payload := []byte("hello")
		var comp bytes.Buffer
		fw, err := flate.NewWriter(&comp, flate.DefaultCompression)
		if err != nil {
			return err
		}
		if _, err := fw.Write(payload); err != nil {
			return err
		}
		if err := fw.Close(); err != nil {
			return err
		}
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name:               "Payload/App.app/Info.plist",
			Method:             zip.Deflate,
			Flags:              0x8,
			CreatorVersion:     3<<8 | 30,
			ReaderVersion:      20,
			CRC32:              crc32.ChecksumIEEE(payload),
			CompressedSize64:   uint64(comp.Len()),
			UncompressedSize64: uint64(len(payload)),
		})
		if err != nil {
			return err
		}
		_, err = w.Write(comp.Bytes())
		return err
	})
	if !NeedsNormalization(cver30) {
		t.Fatal("expected CreatorVersion 30 to require normalization")
	}

	deflateNoDd := buildSingle(func(zw *zip.Writer) error {
		payload := []byte("hello")
		var comp bytes.Buffer
		fw, err := flate.NewWriter(&comp, flate.DefaultCompression)
		if err != nil {
			return err
		}
		if _, err := fw.Write(payload); err != nil {
			return err
		}
		if err := fw.Close(); err != nil {
			return err
		}
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name:               "Payload/App.app/Info.plist",
			Method:             zip.Deflate,
			Flags:              0,
			CreatorVersion:     20,
			ReaderVersion:      20,
			CRC32:              crc32.ChecksumIEEE(payload),
			CompressedSize64:   uint64(comp.Len()),
			UncompressedSize64: uint64(len(payload)),
		})
		if err != nil {
			return err
		}
		_, err = w.Write(comp.Bytes())
		return err
	})
	if !NeedsNormalization(deflateNoDd) {
		t.Fatal("expected Deflate without data descriptor to require normalization")
	}

	storedWithDd := buildSingle(func(zw *zip.Writer) error {
		w, err := zw.CreateHeader(&zip.FileHeader{
			Name:   "iTunesMetadata.plist",
			Method: zip.Store,
		})
		if err != nil {
			return err
		}
		_, err = w.Write([]byte("meta"))
		return err
	})
	if !NeedsNormalization(storedWithDd) {
		t.Fatal("expected Stored file with data descriptor to require normalization")
	}

	badDosDate := buildSingle(func(zw *zip.Writer) error {
		payload := []byte("art")
		var comp bytes.Buffer
		fw, err := flate.NewWriter(&comp, flate.DefaultCompression)
		if err != nil {
			return err
		}
		if _, err := fw.Write(payload); err != nil {
			return err
		}
		if err := fw.Close(); err != nil {
			return err
		}
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name:               "iTunesArtwork",
			Method:             zip.Deflate,
			Flags:              0x8,
			CreatorVersion:     20,
			ReaderVersion:      20,
			ModifiedDate:       0x0020,
			CRC32:              crc32.ChecksumIEEE(payload),
			CompressedSize64:   uint64(comp.Len()),
			UncompressedSize64: uint64(len(payload)),
		})
		if err != nil {
			return err
		}
		_, err = w.Write(comp.Bytes())
		return err
	})
	if !NeedsNormalization(badDosDate) {
		t.Fatal("expected invalid DOS date 0x0020 to require normalization")
	}
}

func TestReuseEntriesAndWriteFileNormalizesAndChecksCrc(t *testing.T) {
	var srcBuf bytes.Buffer
	zw := zip.NewWriter(&srcBuf)

	deflatePayload := bytes.Repeat([]byte("deflated-app-code-"), 40)
	var comp bytes.Buffer
	fw, err := flate.NewWriter(&comp, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(deflatePayload); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	w1, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "Payload/App.app/App",
		Method:             zip.Deflate,
		Flags:              0,
		CreatorVersion:     3<<8 | 30,
		ReaderVersion:      20,
		ModifiedDate:       0x0020,
		CRC32:              crc32.ChecksumIEEE(deflatePayload),
		CompressedSize64:   uint64(comp.Len()),
		UncompressedSize64: uint64(len(deflatePayload)),
		ExternalAttrs:      0o100755 << 16,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w1.Write(comp.Bytes()); err != nil {
		t.Fatal(err)
	}

	storedPayload := []byte("stored-with-dd")
	w2, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "Payload/App.app/PkgInfo",
		Method: zip.Store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(storedPayload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(srcBuf.Bytes()), int64(srcBuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if !NeedsNormalization(zr) {
		t.Fatal("expected source archive to need normalization")
	}

	var dstBuf bytes.Buffer
	outZw := zip.NewWriter(&dstBuf)
	if err := ReuseEntries(context.Background(), zr, outZw, nil, nil); err != nil {
		t.Fatalf("ReuseEntries: %v", err)
	}
	if err := WriteFile(outZw, "AppleseumManifest.json", []byte("{}\n"), zip.Store, time.Date(1_979, 12, 31, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("WriteFile store: %v", err)
	}
	if err := outZw.Close(); err != nil {
		t.Fatal(err)
	}

	outZr, err := zip.NewReader(bytes.NewReader(dstBuf.Bytes()), int64(dstBuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if NeedsNormalization(outZr) {
		t.Fatal("expected normalized output to report NeedsNormalization=false")
	}
	for _, f := range outZr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		if f.Name == "Payload/App.app/App" && !bytes.Equal(got, deflatePayload) {
			t.Fatalf("App payload mismatch")
		}
		if f.Name == "Payload/App.app/PkgInfo" && !bytes.Equal(got, storedPayload) {
			t.Fatalf("PkgInfo payload mismatch")
		}
	}

	// Verify CRC mismatch fails ReuseEntries.
	var badBuf bytes.Buffer
	badZw := zip.NewWriter(&badBuf)
	wb, err := badZw.CreateRaw(&zip.FileHeader{
		Name:               "Payload/App.app/App",
		Method:             zip.Deflate,
		CreatorVersion:     20,
		ReaderVersion:      20,
		CRC32:              crc32.ChecksumIEEE(deflatePayload) ^ 1,
		CompressedSize64:   uint64(comp.Len()),
		UncompressedSize64: uint64(len(deflatePayload)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wb.Write(comp.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := badZw.Close(); err != nil {
		t.Fatal(err)
	}
	badZr, err := zip.NewReader(bytes.NewReader(badBuf.Bytes()), int64(badBuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var discard bytes.Buffer
	if err := ReuseEntries(context.Background(), badZr, zip.NewWriter(&discard), nil, nil); err == nil {
		t.Fatal("expected ReuseEntries to reject CRC mismatch")
	}
}

func TestCopyRawEntriesZeroInflateAndNormalization(t *testing.T) {
	var srcBuf bytes.Buffer
	zw := zip.NewWriter(&srcBuf)

	// Directory with CreatorVersion 30.
	if _, err := zw.CreateRaw(&zip.FileHeader{
		Name:           "Payload/App.app/",
		Method:         zip.Store,
		CreatorVersion: 3<<8 | 30,
		ReaderVersion:  20,
		ExternalAttrs:  0o40755 << 16,
	}); err != nil {
		t.Fatal(err)
	}

	// Deflate entry with BestCompression, CreatorVersion 30, no DD, 0x5855 + Info-ZIP 0x5455 (flags=0x03 in 5B) + stale 0x0001, and invalid DOS date 0x0020.
	deflatePayload := bytes.Repeat([]byte("zero-recompress-check-"), 120)
	var bestComp bytes.Buffer
	fw, err := flate.NewWriter(&bestComp, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(deflatePayload); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	extraBytes := []byte{
		0x55, 0x58, 0x08, 0x00, 1, 0, 0, 0, 2, 0, 0, 0,
		0x55, 0x54, 0x05, 0x00, 0x03, 0x10, 0x20, 0x30, 0x40,
		0x01, 0x00, 0x08, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0,
	}
	w1, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "Payload/App.app/App",
		Method:             zip.Deflate,
		Flags:              0,
		CreatorVersion:     3<<8 | 30,
		ReaderVersion:      20,
		ModifiedDate:       0x0020,
		CRC32:              crc32.ChecksumIEEE(deflatePayload),
		CompressedSize64:   uint64(bestComp.Len()),
		UncompressedSize64: uint64(len(deflatePayload)),
		ExternalAttrs:      0o100755 << 16,
		Extra:              extraBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w1.Write(bestComp.Bytes()); err != nil {
		t.Fatal(err)
	}

	// Store entry with DD (0x8).
	storedPayload := []byte("stored-with-dd")
	w2, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "Payload/App.app/PkgInfo",
		Method: zip.Store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(storedPayload); err != nil {
		t.Fatal(err)
	}

	// Non-ASCII UTF-8 filename compressed with Deflate.
	utf8Payload := []byte("содержимое-utf8-файла")
	w3, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "Payload/App.app/Победа.txt",
		Method: zip.Deflate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w3.Write(utf8Payload); err != nil {
		t.Fatal(err)
	}

	// Entry to skip.
	w4, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "Payload/App.app/SC_Info/App.sinf",
		Method: zip.Deflate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w4.Write([]byte("old-sinf")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	srcZr, err := zip.NewReader(bytes.NewReader(srcBuf.Bytes()), int64(srcBuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	origRaw := make(map[string][]byte)
	for _, f := range srcZr.File {
		rc, err := f.OpenRaw()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		origRaw[f.Name] = b
	}

	metaBody := []byte("<plist><dict><key>itemName</key><string>Pobeda</string></dict></plist>")
	manifestBody := []byte("{\"version\":1}\n")
	var outBuf bytes.Buffer
	outZw := zip.NewWriter(&outBuf)
	modTime := time.Date(2_026, 12, 9, 16, 0, 0, 0, time.UTC)
	if err := CopyRawEntries(context.Background(), srcZr, outZw, map[string]bool{
		"Payload/App.app/SC_Info/App.sinf": true,
	}, nil); err != nil {
		t.Fatalf("CopyRawEntries: %v", err)
	}
	if err := WriteFile(outZw, "iTunesMetadata.plist", metaBody, zip.Deflate, modTime); err != nil {
		t.Fatalf("WriteFile deflate: %v", err)
	}
	if err := WriteFile(outZw, "AppleseumManifest.json", manifestBody, zip.Store, modTime); err != nil {
		t.Fatalf("WriteFile store: %v", err)
	}
	if err := outZw.Close(); err != nil {
		t.Fatal(err)
	}

	outBytes := outBuf.Bytes()
	outZr, err := zip.NewReader(bytes.NewReader(outBytes), int64(len(outBytes)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	if NeedsNormalization(outZr) {
		t.Fatal("expected CopyRawEntries output to report NeedsNormalization=false")
	}

	var expectedOffset int64
	seen := make(map[string]bool)
	for _, f := range outZr.File {
		seen[f.Name] = true
		if f.CreatorVersion&0xff != 20 {
			t.Fatalf("%s CreatorVersion = %#x, want low byte 20", f.Name, f.CreatorVersion)
		}
		if f.Name == "Payload/App.app/SC_Info/App.sinf" {
			t.Fatal("skipped entry still present")
		}
		dataOff, err := f.DataOffset()
		if err != nil {
			t.Fatalf("%s DataOffset: %v", f.Name, err)
		}
		localHeaderLen := int64(30 + len(f.Name) + len(f.Extra))
		if dataOff-localHeaderLen != expectedOffset {
			t.Fatalf("%s local header at %d, expected %d", f.Name, dataOff-localHeaderLen, expectedOffset)
		}
		end := dataOff + int64(f.CompressedSize64)
		if f.Flags&0x8 != 0 {
			if end+16 > int64(len(outBytes)) || binary.LittleEndian.Uint32(outBytes[end:end+4]) != 0x08074b50 {
				t.Fatalf("%s missing 16-byte data descriptor", f.Name)
			}
			end += 16
		}
		expectedOffset = end

		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		switch f.Name {
		case "Payload/App.app/App":
			if f.ModifiedDate != 0 {
				t.Fatalf("expected invalid DOS date cleared, got %#x", f.ModifiedDate)
			}
			if f.ExternalAttrs != 0o100755<<16 {
				t.Fatalf("ExternalAttrs = %#x, want %#x", f.ExternalAttrs, uint32(0o100755<<16))
			}
			wantExtra := []byte{
				0x55, 0x58, 0x08, 0x00, 1, 0, 0, 0, 2, 0, 0, 0,
				0x55, 0x54, 0x05, 0x00, 0x01, 0x10, 0x20, 0x30, 0x40,
			}
			if !bytes.Equal(f.Extra, wantExtra) {
				t.Fatalf("sanitized Extra = %x, want %x", f.Extra, wantExtra)
			}
			if !bytes.Equal(got, deflatePayload) {
				t.Fatal("App content mismatch")
			}
			rawRc, err := f.OpenRaw()
			if err != nil {
				t.Fatal(err)
			}
			rawGot, err := io.ReadAll(rawRc)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(rawGot, origRaw[f.Name]) {
				t.Fatal("App raw compressed stream changed (expected zero recompression)")
			}
		case "Payload/App.app/PkgInfo":
			if f.Flags&0x8 != 0 || !bytes.Equal(got, storedPayload) {
				t.Fatalf("PkgInfo flags=%#x match=%v", f.Flags, bytes.Equal(got, storedPayload))
			}
		case "Payload/App.app/Победа.txt":
			if f.Flags&0x0800 == 0 || !bytes.Equal(got, utf8Payload) {
				t.Fatalf("UTF-8 entry flags=%#x match=%v", f.Flags, bytes.Equal(got, utf8Payload))
			}
		case "iTunesMetadata.plist":
			if f.Method != zip.Deflate || f.Flags&0x8 == 0 || !bytes.Equal(got, metaBody) {
				t.Fatalf("iTunesMetadata method=%d flags=%#x", f.Method, f.Flags)
			}
		case "AppleseumManifest.json":
			if f.Method != zip.Store || f.Flags&0x8 != 0 || !bytes.Equal(got, manifestBody) {
				t.Fatalf("AppleseumManifest method=%d flags=%#x", f.Method, f.Flags)
			}
		}
	}
	if !seen["AppleseumManifest.json"] || outZr.File[len(outZr.File)-1].Name != "AppleseumManifest.json" {
		t.Fatal("expected AppleseumManifest.json to be final entry")
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	var cancelOut bytes.Buffer
	if err := CopyRawEntries(cancelCtx, srcZr, zip.NewWriter(&cancelOut), nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled CopyRawEntries error = %v, want context.Canceled", err)
	}
}
