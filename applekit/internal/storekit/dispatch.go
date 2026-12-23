package storekit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"howett.net/plist"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	serialAlphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	serialLength   = 10
)

func (s *Session) requestDownloadItem(ctx context.Context, appId int64, kb, externalVersionId string, needSinfs bool) (item, data map[string]any, status int, err error) {
	data, status, err = s.volumeStoreDownload(ctx, appId, kb, externalVersionId, false)
	if err != nil {
		return nil, nil, status, err
	}
	if item = servedItem(data, needSinfs); item != nil {
		return item, data, status, nil
	}
	// Apple's authorization dialog allows one retry with hasBeenAuthedForBuy.
	if dialogIsAuthorization(data) {
		data, status, err = s.volumeStoreDownload(ctx, appId, kb, externalVersionId, true)
		if err != nil {
			return nil, nil, status, err
		}
		if item = servedItem(data, needSinfs); item != nil {
			return item, data, status, nil
		}
	}
	if reason := reauthenticationReason(data); reason != "" {
		return nil, nil, status, s.rejectedFor("download", status, reason)
	}
	if status == http.StatusUnauthorized {
		return nil, nil, status, s.rejected("download", status)
	}
	return nil, data, status, nil
}

func (s *Session) resolveDownload(ctx context.Context, appId int64, kb, externalVersionId string, needSinfs bool) (map[string]any, error) {
	if s.amd.Bag.DownloadURL == "" {
		return nil, fmt.Errorf("bag has no volumeStoreDownloadProduct endpoint")
	}
	item, data, status, err := s.requestDownloadItem(ctx, appId, kb, externalVersionId, needSinfs)
	if err != nil {
		return nil, err
	}
	if item != nil {
		return item, nil
	}
	return nil, &DownloadResponseError{
		Status:          status,
		FailureType:     numToString(data["failureType"]),
		CustomerMessage: asString(data["customerMessage"]),
		Reason:          "missing_song_list",
	}
}

func (s *Session) probeIosDownload(ctx context.Context, appId int64, kb string) (isIos, definitive bool, err error) {
	if s.amd.Bag.DownloadURL == "" {
		return false, false, nil
	}
	item, data, status, err := s.requestDownloadItem(ctx, appId, kb, "", false)
	if err != nil {
		return false, false, err
	}
	if item != nil {
		return isIosDownloadItem(item), true, nil
	}
	failureType := numToString(data["failureType"])
	if failureType == "2002" || failureType == "5000" {
		return false, false, nil
	}
	if status == http.StatusOK && failureType != "" {
		return false, true, nil
	}
	return false, false, nil
}

func hasMacDpInfo(item map[string]any) bool {
	sinfs, _ := item["sinfs"].([]any)
	for _, entry := range sinfs {
		m, _ := entry.(map[string]any)
		switch v := m["dpInfo"].(type) {
		case []byte:
			if len(v) > 0 {
				return true
			}
		case string:
			if v != "" {
				return true
			}
		}
	}
	return false
}

func isIosDownloadItem(item map[string]any) bool {
	if hasMacDpInfo(item) {
		return false
	}
	meta, _ := item["metadata"].(map[string]any)
	if meta == nil {
		return false
	}
	if strings.EqualFold(asString(meta["fileExtension"]), ".pkg") || strings.HasSuffix(strings.ToLower(asString(item["URL"])), ".pkg") {
		return false
	}
	platform := strings.ToLower(asString(meta["software-platform"]))
	productType := strings.ToLower(asString(meta["product-type"]))
	kind := strings.ToLower(asString(meta["kind"]))
	switch platform {
	case "", "ios", "ipados", "tvos", "appletvos", "watchos", "visionos", "xros":
	default:
		return false
	}
	switch productType {
	case "", "ios-app", "tvos-app", "watchos-app", "visionos-app":
	default:
		return false
	}
	if kind != "" && kind != "software" {
		return false
	}
	return platform != "" || productType != "" || kind == "software"
}

func (s *Session) volumeStoreDownload(ctx context.Context, appId int64, kb, externalVersionId string, authed bool) (map[string]any, int, error) {
	endpoint, err := url.Parse(s.amd.Bag.DownloadURL)
	if err != nil {
		return nil, 0, err
	}
	query := endpoint.Query()
	query.Set("guid", s.Account.Guid)
	endpoint.RawQuery = query.Encode()
	payload := map[string]any{
		"creditDisplay": "",
		"guid":          s.Account.Guid,
		"kbsync":        kb,
		"salableAdamId": strconv.FormatInt(appId, 10),
		"serialNumber":  deviceSerialNumber(s.Account.Guid),
	}
	if externalVersionId != "" {
		payload["externalVersionId"] = externalVersionId
	}
	if authed {
		payload["hasBeenAuthedForBuy"] = "true"
	}
	body, err := plist.Marshal(payload, plist.XMLFormat)
	if err != nil {
		return nil, 0, err
	}
	reqCtx := httpx.WithOperation(httpx.WithPlatform(httpx.WithProfile(ctx, httpx.Configurator), s.Platform()), "download_ticket")
	for attempt := 0; attempt < 6; attempt++ {
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
		if err != nil {
			return nil, 0, err
		}
		if s.amd.Provider != nil {
			headers, err := s.metadata.Headers()
			if err != nil {
				return nil, 0, err
			}
			req.Header = headers
			if err := s.addAmdHeaders(req.Header); err != nil {
				return nil, 0, err
			}
		} else {
			req.Header.Set("User-Agent", httpx.UserAgentFor(reqCtx))
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		req.Header.Set("iCloud-DSID", s.Account.DirectoryServicesId)
		req.Header.Set("X-Dsid", s.Account.DirectoryServicesId)
		req.Header.Set("X-Apple-Store-Front", s.Account.StoreFront)
		req.Header.Set("X-Token", s.Account.PasswordToken)
		resp, err := s.Client.Do(req)
		if err != nil {
			return nil, 0, fmt.Errorf("download request: %w", err)
		}
		raw, readErr := httpx.ReadResponseBody(resp, 8_388_608)
		resp.Body.Close()
		if readErr != nil {
			return nil, resp.StatusCode, readErr
		}
		data := map[string]any{}
		decodeErr := decodePlist(raw, &data)
		action := resp.Header.Get("X-Apple-AMD-Action")
		if action != "" {
			if s.amd.Provider == nil {
				return nil, resp.StatusCode, &DownloadResponseError{Status: resp.StatusCode, AmdAction: action, FailureType: numToString(data["failureType"]), CustomerMessage: asString(data["customerMessage"])}
			}
			if attempt == 5 {
				return nil, resp.StatusCode, &DownloadResponseError{Status: resp.StatusCode, AmdAction: action, Reason: "AMD_action_limit"}
			}
			handled, err := s.amd.HandleAction(ctx, s.Client, s.metadata, resp.Header, s.Account.Guid, s.now())
			if err != nil {
				return nil, resp.StatusCode, fmt.Errorf("download AMD action: %w", err)
			}
			if handled {
				continue
			}
		}
		if authenticationRejected(resp.StatusCode, raw) {
			return nil, resp.StatusCode, s.rejected("download", resp.StatusCode)
		}
		if decodeErr != nil {
			return nil, resp.StatusCode, &DownloadResponseError{Status: resp.StatusCode, Reason: "invalid_response", BodyFormat: httpx.BodyFormat(raw), BodyBytes: len(raw)}
		}
		if resp.StatusCode == http.StatusOK && servedItem(data, false) != nil {
			s.authenticated()
		}
		return data, resp.StatusCode, nil
	}
	return nil, 0, &DownloadResponseError{Reason: "AMD_action_limit"}
}

// DownloadResponseError preserves AMD actions separately from session expiry.
type DownloadResponseError struct {
	Status                                          int
	AmdAction, FailureType, CustomerMessage, Reason string
	BodyFormat                                      string
	BodyBytes                                       int
}

func (e *DownloadResponseError) Error() string {
	return fmt.Sprintf("download HTTP=%d AMD=%q failureType=%q reason=%s message=%q", e.Status, e.AmdAction, e.FailureType, e.Reason, e.CustomerMessage)
}

func (e *DownloadResponseError) Diagnostic() string {
	text := "download_response"
	if e.Status > 0 {
		text += fmt.Sprintf(" status=%d", e.Status)
	}
	if e.Reason != "" {
		text += " reason=" + e.Reason
	}
	if ft := httpx.SafeToken(e.FailureType, 32); ft != "" {
		text += " failure=" + ft
	}
	if amd := httpx.SafeToken(e.AmdAction, 32); amd != "" {
		text += " amd=" + amd
	}
	if e.BodyFormat != "" {
		text += fmt.Sprintf(" body=%s bytes=%d", e.BodyFormat, e.BodyBytes)
	}
	if e.CustomerMessage != "" {
		text += " has_msg=true"
	}
	return text
}

func servedItem(data map[string]any, needSinfs bool) map[string]any {
	sl, _ := data["songList"].([]any)
	if len(sl) == 0 {
		return nil
	}
	item, _ := sl[0].(map[string]any)
	if item == nil {
		return nil
	}
	if needSinfs {
		if len(extractSinfs(item)) == 0 {
			return nil
		}
	}
	return item
}

func dialogIsAuthorization(data map[string]any) bool {
	d, _ := data["dialog"].(map[string]any)
	if d == nil {
		return false
	}
	kind, _ := d["kind"].(string)
	return kind == "authorization"
}

func deviceSerialNumber(guid string) string {
	digest := sha256.Sum256([]byte("serial:" + strings.ToUpper(strings.TrimSpace(guid))))
	var out [serialLength]byte
	for i := range out {
		out[i] = serialAlphabet[int(digest[i])%len(serialAlphabet)]
	}
	return string(out[:])
}

func decodePlist(body []byte, value any) error {
	if _, err := plistutil.Unmarshal(body, value); err != nil {
		return fmt.Errorf("decode plist: %w", err)
	}
	return nil
}
