package grandslam

import (
	"context"
	"errors"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
)

func verificationBody(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	b, err := plist.Marshal(fields, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTrustedDeviceExchange(t *testing.T) {
	for _, mode := range []struct {
		name string
		mode applebackemu.Mode
	}{{"memory", applebackemu.InMemory}, {"https", applebackemu.HTTPS}} {
		t.Run(mode.name, func(t *testing.T) {
			session := SessionData{Adsid: "synthetic-adsid", Idms: "synthetic-idms"}
			cpd := testCpd()
			cpd["X-Apple-Locale"], cpd["X-Apple-I-TimeZone"] = "en_GB", "UTC"
			steps, err := applebackemu.TrustedDevice(applebackemu.TrustedDeviceOptions{Device: authDevice(cpd), Adsid: session.Adsid, Idms: session.Idms, Code: "123456"})
			if err != nil {
				t.Fatal(err)
			}
			s, fixture := serviceFixture(t, mode.mode, steps...)
			if err := s.RequestTrustedDeviceCode(context.Background(), session, cpd); err != nil {
				t.Fatal(err)
			}
			if err := s.VerifyTrustedDeviceCode(context.Background(), session, cpd, "123456"); err != nil {
				t.Fatal(err)
			}
			if len(fixture.Requests()) != 2 || cpd["Security-Code"] != nil || cpd["X-Apple-Identity-Token"] != nil {
				t.Fatal("unexpected requests or mutated caller snapshot")
			}
		})
	}
}

func TestTrustedDeviceRejectsInvalidConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
		code   int64
	}{
		{"wrong-code", 200, verificationBody(t, map[string]any{"ec": -21_669}), -21_669},
		{"wrong-code-with-http-error", 403, verificationBody(t, map[string]any{"ec": -21_669}), -21_669},
		{"missing-status", 200, verificationBody(t, map[string]any{"other": "value"}), 0},
		{"boolean-status", 200, verificationBody(t, map[string]any{"ec": false}), 0},
		{"string-status", 200, verificationBody(t, map[string]any{"ec": "0"}), 0},
		{"html", 200, []byte("<html>synthetic error</html>"), 0},
		{"empty", 204, nil, 0},
		{"http-error", 403, verificationBody(t, map[string]any{"ec": 0}), 0},
		{"redirect", 302, nil, 0},
		{"oversized", 200, []byte(strings.Repeat("x", maxServiceBody+1)), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			step, err := applebackemu.TrustedDeviceVerification(applebackemu.TrustedDeviceOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456"})
			if err != nil {
				t.Fatal(err)
			}
			step.Response = applebackemu.Response{StatusCode: tc.status, Body: tc.body, Header: map[string][]string{"Location": {"https://unexpected.invalid/verify"}}}
			s := testService(t, step)
			err = s.VerifyTrustedDeviceCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd(), "123456")
			if err == nil {
				t.Fatal("invalid response accepted or unexpected retry/redirect")
			}
			if tc.code != 0 {
				var status *StatusError
				if !errors.As(err, &status) || status.Code != tc.code {
					t.Fatal("Apple verification status lost")
				}
			}
		})
	}
}

func TestTrustedDeviceRejectsInvalidInputWithoutNetwork(t *testing.T) {
	s := testService(t)
	session := SessionData{Adsid: "synthetic", Idms: "token"}
	for _, code := range []string{"", "12345", "1234567", "12 456", "12\n456", "abcdef"} {
		if err := s.VerifyTrustedDeviceCode(context.Background(), session, testCpd(), code); err == nil {
			t.Fatal("invalid verification code accepted")
		}
	}
	for _, session := range []SessionData{{}, {Adsid: "synthetic"}, {Adsid: "bad:id", Idms: "token"}} {
		if err := s.RequestTrustedDeviceCode(context.Background(), session, testCpd()); err == nil {
			t.Fatal("incomplete identity session accepted")
		}
	}
	cpd := testCpd()
	delete(cpd, "X-Apple-I-Client-Time")
	if err := s.RequestTrustedDeviceCode(context.Background(), session, cpd); err == nil {
		t.Fatal("missing snapshot time accepted")
	}
	cpd = testCpd()
	cpd["X-Apple-I-TimeZone"] = "UTC\r\ninjected: value"
	if err := s.RequestTrustedDeviceCode(context.Background(), session, cpd); err == nil {
		t.Fatal("invalid timezone accepted")
	}
}

func TestTrustedDeviceHeaderDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name         string
		verify       bool
		ercd         string
		rscd         string
		wantCode     int64
		wantRscd     int64
		wantErr      error
		forbidErr    error
	}{
		{"request-code-unavailable-28248", false, "-28248", "500", -28_248, 500, ErrVerificationCodeUnavailable, nil},
		{"request-code-unknown-ercd", false, "-99999", "500", -99_999, 500, nil, ErrVerificationCodeUnavailable},
		{"request-code-only-rscd-500", false, "", "500", 0, 500, nil, nil},
		{"request-code-success-rscd-200", false, "", "200", 0, 0, nil, nil},
		{"request-code-success-rscd-200-ercd-0", false, "0", "200", 0, 0, nil, nil},
		{"verify-code-html-header-error", true, "-21669", "401", -21_669, 401, ErrVerificationCodeRejected, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := applebackemu.TrustedDeviceOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456"}
			var (
				step applebackemu.Step
				err  error
			)
			if tc.verify {
				step, err = applebackemu.TrustedDeviceVerification(opts)
			} else {
				step, err = applebackemu.TrustedDeviceDelivery(opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			step.Response.StatusCode = 200
			step.Response.Header = map[string][]string{"Content-Type": {"text/html;charset=UTF-8"}}
			if tc.ercd != "" {
				step.Response.Header["X-Apple-I-Ercd"] = []string{tc.ercd}
			}
			if tc.rscd != "" {
				step.Response.Header["X-Apple-I-Rscd"] = []string{tc.rscd}
			}
			step.Response.Body = []byte("<html><body>Apple Auth Application</body></html>")
			s := testService(t, step)
			if tc.verify {
				err = s.VerifyTrustedDeviceCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd(), "123456")
			} else {
				err = s.RequestTrustedDeviceCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd())
			}
			if tc.wantCode == 0 && tc.wantRscd == 0 {
				if err != nil {
					t.Fatalf("valid response rejected: %v", err)
				}
				return
			}
			var status *StatusError
			if !errors.As(err, &status) || status.HttpStatus != 200 || status.Code != tc.wantCode || status.ServerStatus != tc.wantRscd {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
			if tc.forbidErr != nil && errors.Is(err, tc.forbidErr) {
				t.Fatalf("unexpectedly matched %v: %v", tc.forbidErr, err)
			}
		})
	}
}

func TestPhoneExchange(t *testing.T) {
	for _, mode := range []struct {
		name string
		mode applebackemu.Mode
	}{{"memory", applebackemu.InMemory}, {"https", applebackemu.HTTPS}} {
		t.Run(mode.name, func(t *testing.T) {
			session := SessionData{Adsid: "synthetic-adsid", Idms: "synthetic-idms"}
			cpd := testCpd()
			cpd["X-Apple-Locale"], cpd["X-Apple-I-TimeZone"] = "en_GB", "UTC"
			steps, err := applebackemu.PhoneVerification(applebackemu.PhoneOptions{Device: authDevice(cpd), Adsid: session.Adsid, Idms: session.Idms, Code: "123456"})
			if err != nil {
				t.Fatal(err)
			}
			s, fixture := serviceFixture(t, mode.mode, steps...)
			phoneId, err := s.requestPhoneCode(context.Background(), session, cpd)
			if err != nil || phoneId != 1 {
				t.Fatalf("unexpected phone request result: id=%d err=%v", phoneId, err)
			}
			if err := s.verifyPhoneCode(context.Background(), session, cpd, phoneId, "123456"); err != nil {
				t.Fatal(err)
			}
			if len(fixture.Requests()) != 2 || cpd["X-Apple-Identity-Token"] != nil {
				t.Fatal("unexpected requests or mutated caller snapshot")
			}
		})
	}

	step, err := applebackemu.PhoneCodeVerification(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 1})
	if err != nil {
		t.Fatal(err)
	}
	s := testService(t, step)
	if err := s.verifyPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd(), 0, "123456"); err != nil {
		t.Fatalf("zero phoneId did not default to 1: %v", err)
	}
	if err := s.verifyPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd(), 1, "bad"); err == nil {
		t.Fatal("invalid verification code accepted")
	}
}

func TestPhoneRequestRetriesOn412(t *testing.T) {
	t.Run("prefers-sms-push-mode", func(t *testing.T) {
		first, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 1})
		if err != nil {
			t.Fatal(err)
		}
		first.Response = applebackemu.Response{
			StatusCode: 412,
			Header:     map[string][]string{"Content-Type": {"application/json"}},
			Body:       []byte(`{"trustedPhoneNumbers":[{"id":3,"pushMode":"voice"},{"id":2,"pushMode":"sms"}]}`),
		}
		second, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 2})
		if err != nil {
			t.Fatal(err)
		}
		s := testService(t, first, second)
		phoneId, err := s.requestPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd())
		if err != nil || phoneId != 2 {
			t.Fatalf("expected retry with id=2, got id=%d err=%v", phoneId, err)
		}
	})

	t.Run("falls-back-to-first-positive-id", func(t *testing.T) {
		first, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 1})
		if err != nil {
			t.Fatal(err)
		}
		first.Response = applebackemu.Response{
			StatusCode: 412,
			Header:     map[string][]string{"Content-Type": {"application/json"}},
			Body:       []byte(`{"trustedPhoneNumbers":[{"id":4}]}`),
		}
		second, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 4})
		if err != nil {
			t.Fatal(err)
		}
		s := testService(t, first, second)
		phoneId, err := s.requestPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd())
		if err != nil || phoneId != 4 {
			t.Fatalf("expected fallback id=4, got id=%d err=%v", phoneId, err)
		}
	})

	t.Run("fails-without-alternate-id", func(t *testing.T) {
		first, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 1})
		if err != nil {
			t.Fatal(err)
		}
		first.Response = applebackemu.Response{
			StatusCode: 412,
			Header:     map[string][]string{"Content-Type": {"application/json"}},
			Body:       []byte(`{"trustedPhoneNumbers":[{"id":1,"pushMode":"sms"}]}`),
		}
		s := testService(t, first)
		if _, err := s.requestPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd()); err == nil {
			t.Fatal("expected error when 412 offers no alternate id")
		}
	})
}

func TestVerificationDispatchPreservesRetriedPhoneId(t *testing.T) {
	first, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 1})
	if err != nil {
		t.Fatal(err)
	}
	first.Response = applebackemu.Response{
		StatusCode: 412,
		Header:     map[string][]string{"Content-Type": {"application/json"}},
		Body:       []byte(`{"trustedPhoneNumbers":[{"id":2,"pushMode":"sms"}]}`),
	}
	second, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 2})
	if err != nil {
		t.Fatal(err)
	}
	second.Response = applebackemu.Response{
		StatusCode: 400,
		Header:     map[string][]string{"Content-Type": {"application/json"}},
		Body:       []byte(`{"serviceErrors":[{"code":"-28248"}]}`),
	}
	verify, err := applebackemu.PhoneCodeVerification(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456", PhoneId: 2})
	if err != nil {
		t.Fatal(err)
	}
	s := testService(t, first, second, verify)
	session := SessionData{Adsid: "synthetic", Idms: "token", Auth: "secondaryAuth"}
	if err := s.RequestVerificationCode(context.Background(), &session, testCpd()); !errors.Is(err, ErrVerificationCodeUnavailable) {
		t.Fatalf("expected ErrVerificationCodeUnavailable, got %v", err)
	}
	if session.PhoneId != 2 {
		t.Fatalf("expected preserved phoneId=2, got %d", session.PhoneId)
	}
	if err := s.VerifyVerificationCode(context.Background(), session, testCpd(), "123456"); err != nil {
		t.Fatalf("verify did not reuse preserved phoneId=2: %v", err)
	}
}

func TestPhoneDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name       string
		verify     bool
		statusCode int
		ercd       string
		rscd       string
		body       string
		wantCode   int64
		wantRscd   int64
		wantErr    error
	}{
		{"request-ercd-unavailable", false, 200, "-28248", "500", `{}`, -28_248, 500, ErrVerificationCodeUnavailable},
		{"request-json-string-unavailable", false, 400, "", "400", `{"serviceErrors":[{"code":"-28248","message":"limit"}]}`, -28_248, 400, ErrVerificationCodeUnavailable},
		{"request-json-number-unavailable", false, 400, "", "", `{"serviceErrors":[{"code":-28248}]}`, -28_248, 0, ErrVerificationCodeUnavailable},
		{"verify-ercd-rejected", true, 400, "-21669", "400", `{}`, -21_669, 400, ErrVerificationCodeRejected},
		{"verify-json-rejected", true, 400, "", "400", `{"serviceErrors":[{"code":"-21669","message":"bad code"}]}`, -21_669, 400, ErrVerificationCodeRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456"}
			var (
				step applebackemu.Step
				err  error
			)
			if tc.verify {
				step, err = applebackemu.PhoneCodeVerification(opts)
			} else {
				step, err = applebackemu.PhoneDelivery(opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			step.Response.StatusCode = tc.statusCode
			step.Response.Header = map[string][]string{"Content-Type": {"application/json"}}
			if tc.ercd != "" {
				step.Response.Header["X-Apple-I-Ercd"] = []string{tc.ercd}
			}
			if tc.rscd != "" {
				step.Response.Header["X-Apple-I-Rscd"] = []string{tc.rscd}
			}
			step.Response.Body = []byte(tc.body)
			s := testService(t, step)
			if tc.verify {
				err = s.verifyPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd(), 1, "123456")
			} else {
				_, err = s.requestPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd())
			}
			var status *StatusError
			if !errors.As(err, &status) || status.HttpStatus != tc.statusCode || status.Code != tc.wantCode || status.ServerStatus != tc.wantRscd {
				t.Fatalf("unexpected status error: %v", err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}

	for _, statusCode := range []int{403, 500} {
		step, err := applebackemu.PhoneDelivery(applebackemu.PhoneOptions{Device: authDevice(testCpd()), Adsid: "synthetic", Idms: "token", Code: "123456"})
		if err != nil {
			t.Fatal(err)
		}
		step.Response = applebackemu.Response{StatusCode: statusCode, Body: []byte(`{}`)}
		s := testService(t, step)
		if _, err := s.requestPhoneCode(context.Background(), SessionData{Adsid: "synthetic", Idms: "token"}, testCpd()); err == nil {
			t.Fatalf("expected HTTP %d failure", statusCode)
		}
	}
}
