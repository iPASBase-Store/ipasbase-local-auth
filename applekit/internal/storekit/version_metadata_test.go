package storekit

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
)

func versionIpa(t *testing.T, zip64 bool, comment string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	z.SetComment(comment)
	// Keep the plist beyond the prefix and away from the tail to exercise fallback.
	for _, entry := range []struct{ name, body string }{
		{"Payload/Test.app/before", strings.Repeat("x", 2_097_152)},
		{"Payload/Test.app/PlugIns/Nested.app/Info.plist", `<plist><dict><key>CFBundleShortVersionString</key><string>99</string></dict></plist>`},
		{"Payload/Test.app/Info.plist", `<plist><dict><key>CFBundleShortVersionString</key><string>2.4.1</string><key>CFBundleVersion</key><string>81</string><key>MinimumOSVersion</key><string>16.2</string><key>CFBundleExecutable</key><string>Test</string></dict></plist>`},
		{"Payload/Test.app/_CodeSignature/CodeResources", "signed"},
		{"Payload/Test.app/data", strings.Repeat("x", 2_097_152)},
	} {
		h := &zip.FileHeader{Name: entry.name, Method: zip.Store}
		if entry.name == "Payload/Test.app/_CodeSignature/CodeResources" {
			h.Modified = time.Date(2_025, 9, 15, 10, 20, 0, 0, time.UTC)
		}
		w, err := z.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	if !zip64 {
		return raw
	}
	// Promote the ordinary EOCD to ZIP64 without needing a multi-gigabyte fixture.
	offset := len(raw) - 22 - len(comment)
	end := append([]byte(nil), raw[offset:]...)
	count := binary.LittleEndian.Uint16(end[10:])
	size := binary.LittleEndian.Uint32(end[12:])
	start := binary.LittleEndian.Uint32(end[16:])
	var ext bytes.Buffer
	for _, v := range []any{uint32(0x06064b50), uint64(44), uint16(45), uint16(45), uint32(0), uint32(0), uint64(count), uint64(count), uint64(size), uint64(start), uint32(0x07064b50), uint32(0), uint64(offset), uint32(1)} {
		binary.Write(&ext, binary.LittleEndian, v)
	}
	binary.LittleEndian.PutUint16(end[8:], 0xffff)
	binary.LittleEndian.PutUint16(end[10:], 0xffff)
	binary.LittleEndian.PutUint32(end[12:], 0xffffffff)
	binary.LittleEndian.PutUint32(end[16:], 0xffffffff)
	return append(append(append([]byte{}, raw[:offset]...), ext.Bytes()...), end...)
}

func TestVersionInfoReadsOnlyRanges(t *testing.T) {
	for _, tc := range []struct {
		name    string
		zip64   bool
		comment string
		mode    applebackemu.Mode
	}{{"plain", false, "", applebackemu.InMemory}, {"comment", false, strings.Repeat("c", 65_535), applebackemu.InMemory}, {"zip64", true, "", applebackemu.InMemory}, {"https", false, "", applebackemu.HTTPS}} {
		t.Run(tc.name, func(t *testing.T) {
			raw := versionIpa(t, tc.zip64, tc.comment)
			steps, err := applebackemu.RangeAsset(fixtureAssetUrl, raw, 3)
			if err != nil {
				t.Fatal(err)
			}
			steps[0].Header.Set("Range", "bytes=-66560")
			var transferred atomic.Int64
			for i := range steps {
				respond := steps[i].Respond

				steps[i].Respond = func(request applebackemu.Request) (applebackemu.Response, error) {
					response, err := respond(request)
					transferred.Add(int64(len(response.Body)))
					return response, err
				}
			}
			session, backend := downloadBackend(t, tc.mode, downloadAccount(), fixtureDispatchUrl, steps...)
			got, err := readRemoteVersion(context.Background(), session.Client, fixtureAssetUrl, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got.Version != "2.4.1" || got.Build != "81" || got.MinimumOs != "16.2" || got.ReleasedAt != "2025-09-15T10:20:00Z" || len(got.Platforms) != 0 {
				t.Fatalf("metadata %+v", got)
			}
			if transferred.Load() > 210_000 || len(backend.Requests()) > 3 {
				t.Fatalf("excessive fetch %d bytes, %d calls", transferred.Load(), len(backend.Requests()))
			}
		})
	}
}

func TestVersionInfoRejectsUnboundedAndWrongRanges(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		header, body string
	}{{"full response", 200, "", strings.Repeat("x", 1_048_576)}, {"wrong offset", 206, "bytes 0-1/100000", "xx"}, {"inconsistent length", 206, "bytes 0-1/2", "x"}, {"trailing header", 206, "bytes 0-1/2 garbage", "xx"}} {
		t.Run(tc.name, func(t *testing.T) {
			response := applebackemu.Response{StatusCode: tc.status, Header: http.Header{"Content-Range": {tc.header}}, Body: []byte(tc.body)}
			step := applebackemu.DownloadAsset(fixtureAssetUrl, response)
			step.Header.Set("Range", "bytes=-66560")
			step.Header.Set("Accept-Encoding", "identity")
			session, _ := downloadBackend(t, applebackemu.InMemory, downloadAccount(), fixtureDispatchUrl, step)
			if _, err := readRemoteVersion(context.Background(), session.Client, fixtureAssetUrl, nil); err == nil {
				t.Fatal("bad response accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readRemoteVersion(ctx, http.DefaultClient, "https://example.test/asset", nil); err == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestVersionInfoExtractsPlatformsAndCompanionWatchApp(t *testing.T) {
	buildZip := func(entries []struct{ name, body string }) []byte {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for _, e := range entries {
			w, err := z.Create(e.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}

	rawTv := buildZip([]struct{ name, body string }{
		{"Payload/TV.app/Info.plist", `<plist><dict><key>CFBundleShortVersionString</key><string>3.9</string><key>CFBundleVersion</key><string>12</string><key>MinimumOSVersion</key><string>15.6</string><key>CFBundleSupportedPlatforms</key><array><string>AppleTVOS</string></array><key>UIDeviceFamily</key><array><integer>3</integer></array></dict></plist>`},
	})
	tvSteps, err := applebackemu.RangeAsset(fixtureAssetUrl, rawTv, 3)
	if err != nil {
		t.Fatal(err)
	}
	tvSteps[0].Header.Set("Range", "bytes=-66560")
	tvSession, _ := downloadBackend(t, applebackemu.InMemory, downloadAccount(), fixtureDispatchUrl, tvSteps...)
	gotTv, err := readRemoteVersion(context.Background(), tvSession.Client, fixtureAssetUrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotTv.Platforms, []string{"tvOS"}) {
		t.Fatalf("tv platforms = %v, want [tvOS]", gotTv.Platforms)
	}

	rawWatch := buildZip([]struct{ name, body string }{
		{"Payload/Main.app/Info.plist", `<plist><dict><key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleVersion</key><string>1</string><key>MinimumOSVersion</key><string>16.0</string><key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array><key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array></dict></plist>`},
		{"Payload/Main.app/Watch/Companion.app/Info.plist", `<plist><dict><key>CFBundleIdentifier</key><string>com.example.watch</string></dict></plist>`},
	})
	watchSteps, err := applebackemu.RangeAsset(fixtureAssetUrl, rawWatch, 3)
	if err != nil {
		t.Fatal(err)
	}
	watchSteps[0].Header.Set("Range", "bytes=-66560")
	watchSession, _ := downloadBackend(t, applebackemu.InMemory, downloadAccount(), fixtureDispatchUrl, watchSteps...)
	gotWatch, err := readRemoteVersion(context.Background(), watchSession.Client, fixtureAssetUrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotWatch.Platforms, []string{"iOS", "iPadOS", "watchOS"}) {
		t.Fatalf("watch companion platforms = %v, want [iOS iPadOS watchOS]", gotWatch.Platforms)
	}
}
