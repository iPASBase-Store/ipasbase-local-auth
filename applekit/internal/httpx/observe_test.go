package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type captureTestWriter struct {
	bytes.Buffer
	closes           int
	closed           bool
	writesAfterClose int
}

func (w *captureTestWriter) Write(p []byte) (int, error) {
	if w.closed {
		w.writesAfterClose++
		return 0, &os.PathError{Op: "write", Path: "fixture.http", Err: os.ErrClosed}
	}
	return w.Buffer.Write(p)
}

func (w *captureTestWriter) Close() error {
	w.closes++
	w.closed = true
	return nil
}

type strictCaptureFile struct {
	file       *os.File
	closes     atomic.Int64
	writeError atomic.Bool
}

func (f *strictCaptureFile) Write(p []byte) (int, error) {
	n, err := f.file.Write(p)
	if err != nil {
		f.writeError.Store(true)
	}
	return n, err
}

func (f *strictCaptureFile) Close() error {
	f.closes.Add(1)
	return f.file.Close()
}

func TestExchangeCaptureStreamsCompleteResponse(t *testing.T) {
	payload := bytes.Repeat([]byte("full-response-marker"), 100_000)
	output := &captureTestWriter{}
	var events []RequestEvent
	body := &observedBody{ReadCloser: io.NopCloser(bytes.NewReader(payload)), capture: &ExchangeCapture{WriteCloser: output, Filename: "fixture.http"}, observe: func(e RequestEvent) { events = append(events, e) }}
	read, err := io.ReadAll(body)
	body.Close()
	if err != nil || !bytes.Equal(read, payload) || !bytes.Equal(output.Bytes(), payload) || output.closes != 1 || output.writesAfterClose != 0 {
		t.Fatal("exchange changed, truncated, or written after close")
	}
	if len(events) != 1 || events[0].ExchangeFile != "fixture.http" || events[0].ResponseBytes != int64(len(payload)) || events[0].Truncated || len(events[0].ResponseBody) != 0 {
		t.Fatal("response was accumulated or not logged")
	}
}

func TestObservedResponseBodyIsExactAndBounded(t *testing.T) {
	for _, size := range []int{0, 32, MaxCapturedBody + 100} {
		payload := bytes.Repeat([]byte("x"), size)
		var events []RequestEvent
		body := &observedBody{ReadCloser: io.NopCloser(bytes.NewReader(payload)), observe: func(e RequestEvent) { events = append(events, e) }}
		read, err := io.ReadAll(body)
		if err != nil || !bytes.Equal(read, payload) {
			t.Fatal("capture altered response")
		}
		body.Close()
		if len(events) != 1 || events[0].ResponseBytes != int64(size) || len(events[0].ResponseBody) != min(size, MaxCapturedBody) || events[0].Truncated != (size > MaxCapturedBody) {
			t.Fatal("invalid bounded capture")
		}
	}
}

func TestRequestObserverRoutingAndIsolation(t *testing.T) {
	var seen []RequestEvent
	ctx := WithRequestObserver(context.Background(), func(e RequestEvent) { seen = append(seen, e) })
	client := NewClient(nil)
	for _, test := range []struct{ method, address, host, path string }{
		{"POST", "http://gsa.apple.com/grandslam/GsService2?password=private-marker", "gsa.apple.com", "/grandslam/GsService2"},
		{"PATCH", "http://assets.example.invalid:8043/Mixed%2FPath?key=private-marker", "assets.example.invalid:8043", "/Mixed%2FPath"},
		{"HEAD", "http://init.itunes.apple.com", "init.itunes.apple.com", "/"},
	} {
		req, _ := http.NewRequestWithContext(ctx, test.method, test.address, strings.NewReader("private-marker"))
		req.Header.Set("Authorization", "private-marker")
		_, err := client.Do(req)
		if err == nil {
			t.Fatal("observer replaced HTTPS-only shared transport")
		}
		event := seen[len(seen)-1]
		if event.Method != test.method || event.Host != test.host || event.Path != test.path || event.Error != "transport" {
			t.Fatalf("request routing changed: %+v", event)
		}
		encoded, _ := json.Marshal(event)
		if strings.Contains(string(encoded), "private-marker") || req.URL.String() != test.address {
			t.Fatal("query/body/header leaked or original request changed")
		}
	}
	other, _ := http.NewRequest("POST", "http://init.itunes.apple.com/bag.xml", nil)
	client.Do(other)
	if len(seen) != 3 {
		t.Fatal("observer leaked to unrelated context")
	}
}

func TestExchangeCaptureUsesSelectedUserAgent(t *testing.T) {
	for _, profile := range []Profile{Accounts, NativeAuthentication, AuthKitPostData, AmsAccounts} {
		const address = "http://example.invalid/path?first=one&first=two"

		output := &captureTestWriter{}
		ctx := WithProfile(context.Background(), profile)
		ctx = WithRequestObserver(ctx, func(RequestEvent) {})
		ctx = WithExchangeCapture(ctx, func() *ExchangeCapture {
			return &ExchangeCapture{WriteCloser: output, Filename: "fixture.http"}
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		_, err := NewClient(nil).Do(req) // Rejected before dialing; the request is still captured.
		if err == nil {
			t.Fatal("HTTP accepted")
		}
		if !strings.Contains(output.String(), "User-Agent: "+profile.UserAgent()+"\r\n") {
			t.Fatalf("capture has wrong User-Agent for profile %d", profile)
		}
		if !strings.HasPrefix(output.String(), "GET "+address+" HTTP/1.1\r\n") {
			t.Fatal("capture omitted the exact absolute URL")
		}
		if req.Header.Get("User-Agent") != "" || req.RequestURI != "" || req.URL.String() != address {
			t.Fatal("original request mutated")
		}
	}
}

func TestMetadataObserverDoesNotCaptureBodies(t *testing.T) {
	var events []RequestEvent
	ctx := WithExchangeCapture(context.Background(), func() *ExchangeCapture {
		t.Fatal("metadata observer created an exchange capture")
		return nil
	})
	ctx = WithRequestMetadataObserver(ctx, func(e RequestEvent) { events = append(events, e) })
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/path", nil)
	if _, err := NewClient(nil).Do(req); err == nil {
		t.Fatal("HTTP accepted")
	}
	if len(events) != 1 || events[0].Host != "example.invalid" || events[0].Error != "transport" {
		t.Fatalf("missing request metadata: %+v", events)
	}
	observer := ctx.Value(observerKey{}).(requestObserver)
	events = nil
	payload := strings.Repeat("x", MaxCapturedBody+100)
	body := &observedBody{ReadCloser: io.NopCloser(strings.NewReader(payload)), metadataOnly: observer.metadataOnly, observe: observer.observe, event: RequestEvent{Status: 200}}
	if n, err := io.Copy(io.Discard, body); err != nil || n != int64(len(payload)) {
		t.Fatalf("body changed: bytes=%d error=%v", n, err)
	}
	body.Close()
	if body.buffer.Cap() != 0 || len(events) != 1 || events[0].Status != 200 || events[0].ResponseBytes != int64(len(payload)) || events[0].ResponseBody != nil || events[0].Truncated {
		t.Fatalf("body accumulated or metadata lost: buffer=%d events=%+v", body.buffer.Cap(), events)
	}
}

func TestExchangeCaptureGzipReadAfterEof(t *testing.T) {
	payload := bytes.Repeat([]byte("Apple response\n"), 64)
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	wire := compressed.Bytes()

	t.Run("buffer", func(t *testing.T) {
		output := &captureTestWriter{}
		var events []RequestEvent
		body := &observedBody{
			ReadCloser: io.NopCloser(bytes.NewReader(wire)),
			capture:    &ExchangeCapture{WriteCloser: output, Filename: "fixture.http"},
			observe:    func(e RequestEvent) { events = append(events, e) },
		}
		resp := &http.Response{
			Header: http.Header{"Content-Encoding": {"gzip"}},
			Body:   body,
		}
		decoded, err := ReadResponseBody(resp, 1_048_576)
		if err != nil {
			t.Fatalf("ReadResponseBody failed: %v", err)
		}
		body.Close()
		_, _ = body.Read(make([]byte, 8))
		if !bytes.Equal(decoded, payload) {
			t.Fatal("decoded payload mismatch")
		}
		if output.writesAfterClose != 0 {
			t.Fatalf("capture written after close %d times", output.writesAfterClose)
		}
		if output.closes != 1 {
			t.Fatalf("capture closed %d times, want 1", output.closes)
		}
		if !bytes.Equal(output.Bytes(), wire) {
			t.Fatal("captured exchange mismatch")
		}
		if len(events) != 1 || events[0].ExchangeFile != "fixture.http" || events[0].ResponseBytes != int64(len(wire)) {
			t.Fatalf("unexpected events: %+v", events)
		}
	})

	t.Run("file", func(t *testing.T) {
		file, err := os.CreateTemp(t.TempDir(), "exchange-*.http")
		if err != nil {
			t.Fatal(err)
		}
		output := &strictCaptureFile{file: file}
		var events []RequestEvent
		body := &observedBody{
			ReadCloser: io.NopCloser(bytes.NewReader(wire)),
			capture:    &ExchangeCapture{WriteCloser: output, Filename: "fixture.http"},
			observe:    func(e RequestEvent) { events = append(events, e) },
		}
		resp := &http.Response{
			Header: http.Header{"Content-Encoding": {"gzip"}},
			Body:   body,
		}
		decoded, err := ReadResponseBody(resp, 1_048_576)
		if err != nil {
			t.Fatalf("ReadResponseBody failed: %v", err)
		}
		body.Close()
		_, _ = body.Read(make([]byte, 8))
		if !bytes.Equal(decoded, payload) {
			t.Fatal("decoded payload mismatch")
		}
		if output.writeError.Load() {
			t.Fatal("capture file received write error after close")
		}
		if output.closes.Load() != 1 {
			t.Fatalf("capture closed %d times, want 1", output.closes.Load())
		}
		saved, err := os.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(saved, wire) {
			t.Fatal("captured file mismatch")
		}
		if len(events) != 1 || events[0].ExchangeFile != "fixture.http" || events[0].ResponseBytes != int64(len(wire)) {
			t.Fatalf("unexpected events: %+v", events)
		}
	})
}

func TestObservedBodyConcurrentReadAndClose(t *testing.T) {
	for range 20 {
		file, err := os.CreateTemp(t.TempDir(), "exchange-*.http")
		if err != nil {
			t.Fatal(err)
		}
		output := &strictCaptureFile{file: file}
		pr, pw := io.Pipe()
		var observed atomic.Int64
		body := &observedBody{
			ReadCloser: pr,
			capture:    &ExchangeCapture{WriteCloser: output, Filename: "fixture.http"},
			observe:    func(RequestEvent) { observed.Add(1) },
		}

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			chunk := bytes.Repeat([]byte("chunk-data"), 16)
			for range 10 {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
			}
			_ = pw.Close()
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 32)
			for {
				if _, err := body.Read(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = body.Close()
			_ = pw.Close()
		}()
		wg.Wait()

		if output.writeError.Load() {
			t.Fatal("capture file received write error after close")
		}
		if output.closes.Load() != 1 {
			t.Fatalf("capture closed %d times, want 1", output.closes.Load())
		}
		if observed.Load() != 1 {
			t.Fatalf("observe called %d times, want 1", observed.Load())
		}
	}
}

func TestWithOperationPopulatesRequestEvent(t *testing.T) {
	var events []RequestEvent
	ctx := WithOperation(WithRequestMetadataObserver(context.Background(), func(e RequestEvent) {
		events = append(events, e)
	}), "grandslam_init")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://gsa.apple.com/grandslam/GsService2", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = NewClient(nil).Do(req)
	if len(events) != 1 || events[0].Operation != "grandslam_init" || events[0].Host != "gsa.apple.com" {
		t.Fatalf("unexpected events: %+v", events)
	}
}
