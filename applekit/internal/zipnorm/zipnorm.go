package zipnorm

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"strings"
	"time"

	"github.com/klauspost/compress/flate"
)

const (
	zipVersion20    = 20
	zipVersion45    = 45
	zipFlagDataDesc = 0x8
	zipFlagUtf8     = 0x0800
	zip64ExtraTag   = 0x0001
	zipExtTimeTag   = 0x5455
	zipExternalFile = 0o100644 << 16
	defCopyBuffer   = 32_768
	minDosYear      = 1_980
)

// EntryNeedsNormalization reports whether f uses non-normalized ZIP headers.
func EntryNeedsNormalization(f *zip.File) bool {
	if f == nil {
		return false
	}
	if ver := f.CreatorVersion & 0xff; ver != zipVersion20 && ver != zipVersion45 {
		return true
	}
	if f.Method == zip.Deflate && f.Flags&zipFlagDataDesc == 0 {
		return true
	}
	if f.Method == zip.Store && !strings.HasSuffix(f.Name, "/") && f.Flags&zipFlagDataDesc != 0 {
		return true
	}
	return hasInvalidDosDate(f.ModifiedDate)
}

// NeedsNormalization reports whether any entry in r uses non-normalized ZIP headers
// (legacy CreatorVersion != 20/45, Deflate without Data Descriptor, Stored file with Data Descriptor,
// or invalid DOS modification date).
func NeedsNormalization(r *zip.Reader) bool {
	if r == nil {
		return false
	}
	for _, f := range r.File {
		if EntryNeedsNormalization(f) {
			return true
		}
	}
	return false
}

// CopyRawEntries copies entries from reader to writer without inflating, deflating,
// or recomputing CRCs, normalizing ZIP headers for iOS StreamingZip compatibility.
func CopyRawEntries(ctx context.Context, reader *zip.Reader, writer *zip.Writer, skip map[string]bool, buffer []byte) error {
	if len(buffer) == 0 {
		buffer = make([]byte, defCopyBuffer)
	}
	for _, file := range reader.File {
		if skip[file.Name] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		header := file.FileHeader
		if hasInvalidDosDate(header.ModifiedDate) {
			header.Modified = time.Time{}
			header.ModifiedDate = 0
			header.ModifiedTime = 0
		}
		header.Extra = sanitizeExtra(header.Extra)
		header.Flags &^= zipFlagDataDesc
		if !IsAsciiName(header.Name) {
			header.Flags |= zipFlagUtf8
		}
		switch header.Method {
		case zip.Deflate:
			header.Flags |= zipFlagDataDesc
		case zip.Store:
			if header.CompressedSize64 != header.UncompressedSize64 {
				return zip.ErrFormat
			}
		}
		ver := uint16(zipVersion20)
		if header.CompressedSize64 > math.MaxUint32 || header.UncompressedSize64 > math.MaxUint32 {
			ver = zipVersion45
		}
		header.CreatorVersion = header.CreatorVersion&0xff00 | ver
		header.ReaderVersion = ver

		dst, err := writer.CreateRaw(&header)
		if err != nil {
			return err
		}
		if strings.HasSuffix(header.Name, "/") || header.CompressedSize64 == 0 {
			continue
		}
		raw, err := file.OpenRaw()
		if err != nil {
			return err
		}
		n, err := io.CopyBuffer(dst, contextReader{ctx, raw}, buffer)
		if err != nil {
			return err
		}
		if uint64(n) != header.CompressedSize64 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

// ReuseEntries copies entries from reader to writer without recompressing Deflate payloads,
// verifying input CRC-32 checksums and normalizing ZIP headers for iOS StreamingZip compatibility.
func ReuseEntries(ctx context.Context, reader *zip.Reader, writer *zip.Writer, skip map[string]bool, buffer []byte) error {
	if len(buffer) == 0 {
		buffer = make([]byte, defCopyBuffer)
	}
	var output io.Writer
	var inflater io.ReadCloser
	input := bufio.NewReaderSize(nil, len(buffer))
	writer.RegisterCompressor(zip.Deflate, func(dst io.Writer) (io.WriteCloser, error) {
		output = dst
		return zipDeflateSink{}, nil
	})
	reader.RegisterDecompressor(zip.Deflate, func(raw io.Reader) io.ReadCloser {
		source := contextReader{ctx, io.TeeReader(raw, output)}
		input.Reset(source)
		if inflater == nil {
			inflater = flate.NewReader(input)
		} else {
			inflater.(flate.Resetter).Reset(input, nil)
		}
		return zipDeflateReader{inflater, source}
	})
	defer writer.RegisterCompressor(zip.Deflate, nil)
	defer reader.RegisterDecompressor(zip.Deflate, nil)
	for _, file := range reader.File {
		if skip[file.Name] {
			continue
		}
		if err := copyEntry(ctx, writer, file, buffer); err != nil {
			return err
		}
	}
	return nil
}

// WriteFile writes name with data to zw using method. Stored non-directory files under 4 GiB
// are written via CreateRaw without a Data Descriptor so StreamingZip knows their size upfront.
func WriteFile(zw *zip.Writer, name string, data []byte, method uint16, modTime time.Time) error {
	if !modTime.IsZero() && modTime.Year() < minDosYear {
		modTime = time.Time{}
	}
	if method == zip.Store && !strings.HasSuffix(name, "/") && uint64(len(data)) < math.MaxUint32 {
		var flags uint16
		if !IsAsciiName(name) {
			flags = zipFlagUtf8
		}
		dosTime, dosDate := ToMsDosTime(modTime)
		header := &zip.FileHeader{
			Name:               name,
			Method:             zip.Store,
			Flags:              flags,
			CreatorVersion:     zipVersion20,
			ReaderVersion:      zipVersion20,
			ModifiedTime:       dosTime,
			ModifiedDate:       dosDate,
			CRC32:              crc32.ChecksumIEEE(data),
			CompressedSize64:   uint64(len(data)),
			UncompressedSize64: uint64(len(data)),
			ExternalAttrs:      zipExternalFile,
		}
		w, err := zw.CreateRaw(header)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	w, err := zw.CreateHeader(&zip.FileHeader{
		Name:     name,
		Method:   method,
		Modified: modTime,
	})
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func copyEntry(ctx context.Context, writer *zip.Writer, file *zip.File, buffer []byte) error {
	header := file.FileHeader
	if hasInvalidDosDate(header.ModifiedDate) {
		header.Modified = time.Time{}
		header.ModifiedDate = 0
		header.ModifiedTime = 0
	}
	var destination io.Writer
	var err error
	var zeroChecksum hash.Hash32
	if header.Method == zip.Store && !strings.HasSuffix(header.Name, "/") && header.UncompressedSize64 < math.MaxUint32 {
		if header.CompressedSize64 != header.UncompressedSize64 {
			return zip.ErrFormat
		}
		// A streaming reader needs the length of a Stored file in its local header.
		header.Flags &^= zipFlagDataDesc
		header.CreatorVersion = header.CreatorVersion&0xff00 | zipVersion20
		header.ReaderVersion = zipVersion20
		header.Extra = sanitizeExtra(header.Extra)
		destination, err = writer.CreateRaw(&header)
		if err == nil && header.CRC32 == 0 && header.UncompressedSize64 > 0 {
			// zip.File.Open can skip verification when the input CRC is zero.
			zeroChecksum = crc32.NewIEEE()
			destination = io.MultiWriter(destination, zeroChecksum)
		}
	} else {
		destination, err = writer.CreateHeader(&header)
	}
	if err != nil {
		return err
	}
	reader, err := file.Open()
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(destination, contextReader{ctx, reader}, buffer)
	if closeErr := reader.Close(); err == nil {
		err = closeErr
	}
	if err == nil && zeroChecksum != nil && zeroChecksum.Sum32() != 0 {
		return zip.ErrChecksum
	}
	return err
}

func sanitizeExtra(extra []byte) []byte {
	if len(extra) == 0 {
		return nil
	}
	needsEdit := false
	for pos := 0; pos < len(extra); {
		if pos+4 > len(extra) {
			return nil
		}
		tag := binary.LittleEndian.Uint16(extra[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		if pos+4+sz > len(extra) {
			return nil
		}
		if tag == zip64ExtraTag || (tag == zipExtTimeTag && !(sz == 5 && extra[pos+4] == 1)) {
			needsEdit = true
		}
		pos += 4 + sz
	}
	if !needsEdit {
		return extra
	}
	out := make([]byte, 0, len(extra))
	for pos := 0; pos < len(extra); {
		tag := binary.LittleEndian.Uint16(extra[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		switch tag {
		case zip64ExtraTag:
		case zipExtTimeTag:
			// Info-ZIP CDH keeps 5 bytes even when flags advertise atime/ctime; normalize LFH flags to mtime-only.
			if sz == 5 && extra[pos+4]&1 != 0 {
				out = append(out, extra[pos:pos+4+sz]...)
				out[len(out)-5] = 1
			}
		default:
			out = append(out, extra[pos:pos+4+sz]...)
		}
		pos += 4 + sz
	}
	return out
}

func hasInvalidDosDate(dosDate uint16) bool {
	return dosDate != 0 && ((dosDate&0x1f) == 0 || ((dosDate>>5)&0xf) == 0)
}

// ToMsDosTime encodes t as MS-DOS time and date, returning zeroes for unset or pre-1980 timestamps.
func ToMsDosTime(t time.Time) (uint16, uint16) {
	if t.IsZero() || t.Year() < minDosYear {
		return 0, 0
	}
	t = t.UTC()
	dosDate := uint16(((t.Year() - minDosYear) << 9) | (int(t.Month()) << 5) | t.Day())
	dosTime := uint16((t.Hour() << 11) | (t.Minute() << 5) | (t.Second() / 2))
	return dosTime, dosDate
}

// IsAsciiName reports whether name contains only 7-bit ASCII bytes.
func IsAsciiName(name string) bool {
	for i := range len(name) {
		if name[i] >= 0x80 {
			return false
		}
	}
	return true
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

type zipDeflateReader struct {
	io.ReadCloser
	source io.Reader
}

func (r zipDeflateReader) Close() error {
	defer r.ReadCloser.Close()
	_, err := io.Copy(io.Discard, r.source)
	return err
}

type zipDeflateSink struct{}

func (zipDeflateSink) Write(p []byte) (int, error) { return len(p), nil }

func (zipDeflateSink) Close() error { return nil }
