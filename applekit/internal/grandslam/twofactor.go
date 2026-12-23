package grandslam

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	trustedDeviceEndpoint   = "https://gsa.apple.com/auth/verify/trusteddevice"
	trustedValidateEndpoint = "https://gsa.apple.com/grandslam/GsService2/validate"
	phoneVerifyEndpoint     = "https://gsa.apple.com/auth/verify/phone"
	phoneValidateEndpoint   = "https://gsa.apple.com/auth/verify/phone/securitycode"
)

// RequestVerificationCode triggers 2FA code delivery using the challenge mode
// reported by GrandSlam, updating session.PhoneId for SMS challenges.
func (s Service) RequestVerificationCode(ctx context.Context, session *SessionData, cpd map[string]any) error {
	if session == nil {
		return errors.New("grandslam: verified identity session required")
	}
	if session.Auth == "secondaryAuth" {
		phoneId, err := s.requestPhoneCode(ctx, *session, cpd)
		if phoneId > 0 {
			session.PhoneId = phoneId
		}
		return err
	}
	return s.RequestTrustedDeviceCode(ctx, *session, cpd)
}

// VerifyVerificationCode confirms a six-digit 2FA code using the challenge mode
// reported by GrandSlam.
func (s Service) VerifyVerificationCode(ctx context.Context, session SessionData, cpd map[string]any, code string) error {
	if session.Auth == "secondaryAuth" {
		return s.verifyPhoneCode(ctx, session, cpd, session.PhoneId, code)
	}
	return s.VerifyTrustedDeviceCode(ctx, session, cpd, code)
}

// Success acknowledges the code request, not delivery or completed login.
func (s Service) RequestTrustedDeviceCode(ctx context.Context, session SessionData, cpd map[string]any) error {
	return s.trustedDevice(ctx, session, cpd, "")
}

// After code verification, repeat SRP with the same identity to obtain service tokens.
func (s Service) VerifyTrustedDeviceCode(ctx context.Context, session SessionData, cpd map[string]any, code string) error {
	if err := validateVerificationCode(code); err != nil {
		return err
	}
	return s.trustedDevice(ctx, session, cpd, code)
}

func (s Service) requestPhoneCode(ctx context.Context, session SessionData, cpd map[string]any) (int, error) {
	phoneId := 1
	send := func(id int) (int, http.Header, []byte, error) {
		return s.doPhoneRequest(ctx, session, cpd, "twofactor_sms_send", http.MethodPut, phoneVerifyEndpoint, map[string]any{
			"phoneNumber": map[string]any{"id": id},
			"mode":        "sms",
		})
	}
	status, respHeader, raw, err := send(phoneId)
	if err != nil {
		return 0, err
	}
	rscd, validRscd, _, _ := parseHeaderDiagnostics(respHeader)
	if status == http.StatusPreconditionFailed || (validRscd && rscd == http.StatusPreconditionFailed) {
		if nextId, ok := phoneNumberIdFrom412(raw); ok && nextId != phoneId {
			clear(raw)
			phoneId = nextId
			status, respHeader, raw, err = send(phoneId)
			if err != nil {
				return phoneId, err
			}
		}
	}
	defer clear(raw)
	if err := phoneResponseError(status, respHeader, raw); err != nil {
		return phoneId, err
	}
	return phoneId, nil
}

func (s Service) verifyPhoneCode(ctx context.Context, session SessionData, cpd map[string]any, phoneId int, code string) error {
	if err := validateVerificationCode(code); err != nil {
		return err
	}
	if phoneId <= 0 {
		phoneId = 1
	}
	status, respHeader, raw, err := s.doPhoneRequest(ctx, session, cpd, "twofactor_sms_validate", http.MethodPost, phoneValidateEndpoint, map[string]any{
		"securityCode": map[string]any{"code": code},
		"phoneNumber":  map[string]any{"id": phoneId},
		"mode":         "sms",
	})
	if err != nil {
		return err
	}
	defer clear(raw)
	return phoneResponseError(status, respHeader, raw)
}

func (s Service) trustedDevice(ctx context.Context, session SessionData, cpd map[string]any, code string) error {
	op := "twofactor_push"
	if code != "" {
		op = "twofactor_validate"
	}
	reqCtx := httpx.WithOperation(httpx.WithProfile(ctx, httpx.AuthKit), op)
	headers, err := s.twoFactorHeaders(reqCtx, session, cpd)
	if err != nil {
		return err
	}
	endpoint := trustedDeviceEndpoint
	if code != "" {
		endpoint = trustedValidateEndpoint
		headers.Set("Security-Code", code)
	}
	statusCode, respHeader, raw, err := s.doTwoFactorRequest(reqCtx, headers, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	defer clear(raw)
	rscd, validRscd, ercd, validErcd := parseHeaderDiagnostics(respHeader)
	var status map[string]any
	_, decodeErr := plistutil.Unmarshal(raw, &status)
	ec, validStatus := plistutil.Int64(status["ec"])
	// Preserve explicit body and header diagnostics even when HTTP is 200 or also an error.
	if decodeErr == nil && validStatus && ec != 0 {
		return &StatusError{HttpStatus: statusCode, Status: Status{Code: ec, ServerStatus: rscd}}
	}
	if err := twoFactorHeaderError(statusCode, rscd, validRscd, ercd, validErcd); err != nil {
		return err
	}
	if code == "" {
		return nil
	} // Successful delivery can return an HTML form.
	if decodeErr != nil {
		return errors.New("grandslam: invalid verification response plist")
	}
	if !validStatus {
		return errors.New("grandslam: missing or invalid verification status")
	}

	return nil
}

func validateVerificationCode(code string) error {
	if len(code) != 6 {
		return errors.New("grandslam: six-digit verification code required")
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return errors.New("grandslam: six-digit verification code required")
		}
	}
	return nil
}

func (s Service) twoFactorHeaders(reqCtx context.Context, session SessionData, cpd map[string]any) (http.Header, error) {
	if s.Http == nil || s.Http.Jar == nil ||
		strings.TrimSpace(session.Adsid) == "" || len(session.Adsid) > 1_024 || strings.Contains(session.Adsid, ":") ||
		strings.TrimSpace(session.Idms) == "" || len(session.Idms) > 16_384 {
		return nil, errors.New("grandslam: shared HTTP client and verified identity session required")
	}
	headers, err := s.headers(reqCtx, cpd)
	if err != nil {
		return nil, err
	}
	clientTime, _ := cpd["X-Apple-I-Client-Time"].(string)
	if _, err := time.Parse(time.RFC3339, clientTime); err != nil {
		return nil, errors.New("grandslam: device snapshot time required")
	}
	headers.Set("X-Apple-I-Client-Time", clientTime)
	headers.Set("Accept", "text/x-xml-plist")
	headers.Set("X-Apple-Identity-Token", base64.StdEncoding.EncodeToString([]byte(session.Adsid+":"+session.Idms)))
	for _, key := range []string{"X-Apple-Locale", "X-Apple-I-TimeZone"} {
		if value, present := cpd[key]; present {
			text, ok := value.(string)
			if !ok || len(text) == 0 || len(text) > 100 {
				return nil, errors.New("grandslam: invalid device locale or timezone")
			}
			for _, c := range text {
				if c < ' ' || c > '~' {
					return nil, errors.New("grandslam: invalid device locale or timezone")
				}
			}
			headers.Set(key, text)
		}
	}
	return headers, nil
}

func (s Service) doPhoneRequest(ctx context.Context, session SessionData, cpd map[string]any, op, method, endpoint string, body any) (int, http.Header, []byte, error) {
	reqCtx := httpx.WithOperation(httpx.WithProfile(ctx, httpx.AuthKit), op)
	headers, err := s.twoFactorHeaders(reqCtx, session, cpd)
	if err != nil {
		return 0, nil, nil, err
	}
	headers.Set("Accept", "application/json")
	headers.Set("Content-Type", "application/json")
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	defer clear(payload)
	return s.doTwoFactorRequest(reqCtx, headers, method, endpoint, payload)
}

func (s Service) doTwoFactorRequest(reqCtx context.Context, headers http.Header, method, endpoint string, payload []byte) (int, http.Header, []byte, error) {
	var body io.Reader
	if len(payload) > 0 {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = headers.Clone()
	response, err := httpx.NoRedirect(s.Http).Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer response.Body.Close()
	raw, err := httpx.ReadResponseBody(response, maxServiceBody)
	if err != nil {
		return 0, nil, nil, err
	}
	return response.StatusCode, response.Header, raw, nil
}

func parseHeaderDiagnostics(h http.Header) (rscd int64, validRscd bool, ercd int64, validErcd bool) {
	rscd, validRscd = headerInt64(h, "X-Apple-I-Rscd")
	if !validRscd || rscd < 0 || rscd > 999 {
		rscd, validRscd = 0, false
	}
	ercd, validErcd = headerInt64(h, "X-Apple-I-Ercd")
	return rscd, validRscd, ercd, validErcd
}

func twoFactorHeaderError(statusCode int, rscd int64, validRscd bool, ercd int64, validErcd bool) error {
	if validErcd && ercd != 0 {
		return &StatusError{HttpStatus: statusCode, Status: Status{Code: ercd, ServerStatus: rscd}}
	}
	if validRscd && (rscd < 200 || rscd >= 300) {
		return &StatusError{HttpStatus: statusCode, Status: Status{ServerStatus: rscd}}
	}
	if statusCode < 200 || statusCode >= 300 {
		return &HttpError{StatusCode: statusCode}
	}
	return nil
}

func phoneServiceErrorCode(raw []byte) (int64, bool) {
	var body struct {
		ServiceErrors []struct {
			Code any `json:"code"`
		} `json:"serviceErrors"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &body) != nil {
		return 0, false
	}
	for _, entry := range body.ServiceErrors {
		switch v := entry.Code.(type) {
		case string:
			if code, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && code != 0 {
				return code, true
			}
		case float64:
			if code := int64(v); float64(code) == v && code != 0 {
				return code, true
			}
		}
	}
	return 0, false
}

func phoneNumberIdFrom412(raw []byte) (int, bool) {
	var body struct {
		TrustedPhoneNumbers []struct {
			Id       int    `json:"id"`
			PushMode string `json:"pushMode"`
		} `json:"trustedPhoneNumbers"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &body) != nil {
		return 0, false
	}
	fallback := 0
	for _, number := range body.TrustedPhoneNumbers {
		if number.Id <= 0 {
			continue
		}
		if number.PushMode == "sms" {
			return number.Id, true
		}
		if fallback == 0 {
			fallback = number.Id
		}
	}
	return fallback, fallback > 0
}

func phoneResponseError(statusCode int, h http.Header, raw []byte) error {
	rscd, validRscd, ercd, validErcd := parseHeaderDiagnostics(h)
	if code, ok := phoneServiceErrorCode(raw); ok {
		return &StatusError{HttpStatus: statusCode, Status: Status{Code: code, ServerStatus: rscd}}
	}
	return twoFactorHeaderError(statusCode, rscd, validRscd, ercd, validErcd)
}

func headerInt64(h http.Header, key string) (int64, bool) {
	raw := strings.TrimSpace(h.Get(key))
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	return v, err == nil
}
