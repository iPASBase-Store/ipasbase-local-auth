package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit"
)

var keyTokenPattern = regexp.MustCompile(`name="key" value="([^"]+)"`)

func signedIn(keys applekit.FairPlayAccountKeys, keysErr error) *localAuth {
	return &localAuth{
		host: "127.0.0.1:5101", csrf: "test-token",
		authenticate: func(context.Context, string, string, string) (*applekit.Client, error) {
			return &applekit.Client{}, nil
		},
		fetchKeys: func(context.Context, *applekit.Client) (applekit.FairPlayAccountKeys, error) {
			return keys, keysErr
		},
	}
}

func post(t *testing.T, app *localAuth, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://"+app.host+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := httptest.NewRecorder()
	app.ServeHTTP(res, req)
	return res
}

func TestSignInForm(t *testing.T) {
	tests := []struct {
		name, code, message string
		verification        bool
		err                 error
	}{
		{name: "code requested", message: "Подтверждение входа", verification: true, err: applekit.ErrTwoFactorRequired},
		{name: "code rejected", code: "123456", message: "Apple отклонила код", verification: true, err: applekit.ErrVerificationCodeRejected},
		{name: "success", code: "123456", message: "Вход подтверждён"},
		{name: "device verification", message: "Apple не подтвердила регистрацию", err: &applekit.LoginError{Stage: "idms_provisioning", Reason: "device_provisioning_rejected", Status: 433}},
		{name: "connection lost during verification", code: "123456", message: "Не удалось связаться с сервисом Apple", err: &applekit.LoginError{Stage: "verification", Reason: "timeout"}},
		{name: "503 before requesting code", message: "Сервис Apple временно недоступен", err: &applekit.LoginError{Stage: "grandslam", Reason: "upstream_http", Status: 503}},
		{name: "503 while checking code", code: "123456", message: "Сервис Apple временно недоступен", err: &applekit.LoginError{Stage: "verification", Reason: "upstream_http", Status: 503}},
		{name: "503 after accepted code", code: "123456", message: "Код подтверждён. При завершении входа сервис Apple вернул HTTP 503", err: &applekit.LoginError{Stage: "grandslam", Reason: "upstream_http", Status: 503}},
		{name: "unknown error", message: "Войти в Apple ID не удалось", err: errors.New("internal secret")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := &localAuth{
				host: "127.0.0.1:5101", csrf: "test-token",
				authenticate: func(_ context.Context, email, password, code string) (*applekit.Client, error) {
					if email != "test@example.com" || password != "test-password" || code != tt.code {
						t.Fatal("authentication received unexpected form values")
					}
					if tt.err != nil {
						return nil, tt.err
					}
					return &applekit.Client{}, nil
				},
				fetchKeys: func(context.Context, *applekit.Client) (applekit.FairPlayAccountKeys, error) {
					return applekit.FairPlayAccountKeys{}, errors.New("never fetched")
				},
			}
			form := url.Values{"csrf": {"test-token"}, "email": {"test@example.com"}, "password": {"test-password"}}
			if tt.code != "" {
				form.Set("step", "verify")
				form.Set("code", tt.code)
			}
			body := post(t, app, "/", form).Body.String()
			if !strings.Contains(body, tt.message) {
				t.Fatalf("unexpected result for %s", tt.name)
			}
			if strings.Contains(body, `name="code"`) != tt.verification {
				t.Fatalf("unexpected verification form for %s", tt.name)
			}
			if diagnostic, ok := tt.err.(*applekit.LoginError); ok && !strings.Contains(body, diagnostic.Error()) {
				t.Fatal("response omitted the safe diagnostic")
			}
			if strings.Contains(body, "test-password") || strings.Contains(body, "internal secret") {
				t.Fatal("response exposed private information")
			}
		})
	}
}

func TestSuccessfulSignInOffersPortableKey(t *testing.T) {
	app := signedIn(applekit.FairPlayAccountKeys{
		Dsid: 1455150517,
		User: 0x12345678,
		Keys: []applekit.FairPlayKey{
			{KeyId: 42, ModelKey: [16]byte{0xaa, 0xbb}},
			{KeyId: 5, ModelKey: [16]byte{0x01, 0x02}},
		},
	}, nil)
	login := url.Values{"csrf": {"test-token"}, "email": {"owner@example.com"}, "password": {"test-password"}}
	res := post(t, app, "/", login)
	page := res.Body.String()
	if res.Code != http.StatusOK || !strings.Contains(page, "Скачать JSON") {
		t.Fatalf("the sign-in page must offer the key file (HTTP %d)", res.Code)
	}
	if !strings.Contains(page, "DSID 1455150517") || !strings.Contains(page, "0x12345678") {
		t.Fatalf("the page must name the account the keys belong to: %s", page)
	}
	if strings.Contains(page, "aabb0000") || strings.Contains(page, "test-password") {
		t.Fatal("the page leaked key material or the password")
	}
	token := keyTokenPattern.FindStringSubmatch(page)
	if len(token) != 2 || token[1] == "" {
		t.Fatal("the download form carries no key token")
	}

	download := post(t, app, "/key.json", url.Values{"csrf": {"test-token"}, "key": {token[1]}})
	if download.Code != http.StatusOK {
		t.Fatalf("download failed: HTTP %d %s", download.Code, download.Body.String())
	}
	if name := download.Header().Get("Content-Disposition"); !strings.Contains(name, "appleseum-drm-key-1455150517.json") {
		t.Fatalf("unexpected download name: %q", name)
	}
	if cache := download.Header().Get("Cache-Control"); cache != "no-store" {
		t.Fatalf("the key file must not be cached: %q", cache)
	}
	var doc portableKeyDocument
	if err := json.Unmarshal(download.Body.Bytes(), &doc); err != nil {
		t.Fatalf("the store must be able to parse the file: %v", err)
	}
	if doc.Version != portableVersion || doc.Dsid != "1455150517" || doc.User != "12345678" {
		t.Fatalf("unexpected portable document: %+v", doc)
	}
	if doc.Label != "owner@example.com" {
		t.Fatalf("the account must be labelled for the store keyring: %q", doc.Label)
	}
	if len(doc.Keys) != 2 || doc.Keys[0].Id != 5 || doc.Keys[1].Id != 42 {
		t.Fatalf("keys must be sorted by id for a stable file: %+v", doc.Keys)
	}
	if doc.Keys[0].Key != "01020000000000000000000000000000" ||
		doc.Keys[1].Key != "aabb0000000000000000000000000000" {
		t.Fatalf("unexpected key encoding: %+v", doc.Keys)
	}

	// A wrong or missing token never reaches the key material.
	if code := post(t, app, "/key.json", url.Values{"csrf": {"test-token"}, "key": {"guess"}}).Code; code != http.StatusNotFound {
		t.Fatalf("a forged token must not download keys: HTTP %d", code)
	}
	if code := post(t, app, "/key.json", url.Values{"key": {token[1]}}).Code; code != http.StatusForbidden {
		t.Fatalf("a missing csrf must not download keys: HTTP %d", code)
	}
	if code := post(t, app, "/key.json", url.Values{"csrf": {"test-token"}}).Code; code != http.StatusNotFound {
		t.Fatalf("a missing key token must not download keys: HTTP %d", code)
	}
}

func TestKeyFileNeverOutlivesTheSignInAttempt(t *testing.T) {
	app := signedIn(applekit.FairPlayAccountKeys{
		Dsid: 700007, User: 0xabcdef01,
		Keys: []applekit.FairPlayKey{{KeyId: 3, ModelKey: [16]byte{0x7f}}},
	}, nil)
	page := post(t, app, "/", url.Values{
		"csrf": {"test-token"}, "email": {"owner@example.com"}, "password": {"test-password"},
	}).Body.String()
	token := keyTokenPattern.FindStringSubmatch(page)
	if len(token) != 2 {
		t.Fatal("no download token offered")
	}
	if post(t, app, "/key.json", url.Values{"csrf": {"test-token"}, "key": {token[1]}}).Code != http.StatusOK {
		t.Fatal("the file should be downloadable right after the sign-in")
	}

	// A failed attempt for another account wipes the previous key file.
	app.authenticate = func(context.Context, string, string, string) (*applekit.Client, error) {
		return nil, applekit.ErrVerificationCodeRejected
	}
	if post(t, app, "/", url.Values{
		"csrf": {"test-token"}, "email": {"other@example.com"}, "password": {"test-password"},
	}).Code != http.StatusOK {
		t.Fatal("the failed sign-in should render the form")
	}
	if post(t, app, "/key.json", url.Values{"csrf": {"test-token"}, "key": {token[1]}}).Code != http.StatusNotFound {
		t.Fatal("the old key file must not survive a new attempt")
	}
}

func TestSignInReportsKeySlotsWithoutFailing(t *testing.T) {
	app := signedIn(applekit.FairPlayAccountKeys{}, applekit.ErrMachineAuthorizationLimit)
	page := post(t, app, "/", url.Values{
		"csrf": {"test-token"}, "email": {"owner@example.com"}, "password": {"test-password"},
	}).Body.String()
	if !strings.Contains(page, "Вход подтверждён") || !strings.Contains(page, "занято 5 слотов") {
		t.Fatalf("the sign-in must stay successful while reporting the slot limit: %s", page)
	}
	if strings.Contains(page, "Скачать JSON") || strings.Contains(page, `name="key"`) {
		t.Fatal("no download may be offered without keys")
	}
	if code := post(t, app, "/key.json", url.Values{"csrf": {"test-token"}, "key": {"anything"}}).Code; code != http.StatusNotFound {
		t.Fatalf("HTTP %d, want 404", code)
	}
}

func TestEncodePortableKeyRejectsUnusableAccounts(t *testing.T) {
	for name, keys := range map[string]applekit.FairPlayAccountKeys{
		"no dsid":  {User: 1, Keys: []applekit.FairPlayKey{{KeyId: 1}}},
		"no user":  {Dsid: 1, Keys: []applekit.FairPlayKey{{KeyId: 1}}},
		"no keys":  {Dsid: 1, User: 1},
		"too many": {Dsid: 1, User: 1, Keys: make([]applekit.FairPlayKey, maxPortableKeys+1)},
	} {
		if _, _, _, err := encodePortableKey(keys, "owner@example.com"); !errors.Is(err, errNoPortableKeys) {
			t.Fatalf("%s: expected an unportable account, got %v", name, err)
		}
	}
	body, _, _, err := encodePortableKey(applekit.FairPlayAccountKeys{
		Dsid: 1, User: 1, Keys: []applekit.FairPlayKey{{KeyId: 1}},
	}, strings.Repeat("д", maxPortableLabel+40))
	if err != nil {
		t.Fatal(err)
	}
	var doc portableKeyDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len([]rune(doc.Label)) != maxPortableLabel {
		t.Fatalf("the store caps the label at %d characters", maxPortableLabel)
	}
}
