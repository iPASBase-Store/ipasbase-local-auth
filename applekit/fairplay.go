package applekit

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/fairplay"
	"github.com/hyperion-cs/appleseum/applekit/internal/fairplay/keybag"
	"github.com/hyperion-cs/appleseum/applekit/internal/fairplay/sidb"
	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	maxMachineAuthResponseBytes = 2_097_152
)

var (
	// ErrMachineAuthorizationLimit indicates Apple rejected machine authorization because 5 devices are already authorized.
	ErrMachineAuthorizationLimit = errors.New("maximum authorized computers reached")
	// ErrAccountDrmKeysAbsent indicates Apple accepted machine authorization (status=0) but returned no FairPlay keybag.
	ErrAccountDrmKeysAbsent = errors.New("machine authorization succeeded without keybag")
)

// FairPlayKey holds one FairPlay model key recovered from an account's enrolled SIDB.
type FairPlayKey struct {
	KeyId    uint32
	ModelKey [16]byte
}

// Clear wipes sensitive key material from memory.
func (k *FairPlayKey) Clear() {
	if k != nil {
		clear(k.ModelKey[:])
		k.KeyId = 0
	}
}

// FairPlayAccountKeys holds all type-110 FairPlay model keys retrieved for an account.
type FairPlayAccountKeys struct {
	Dsid uint64
	User uint32
	Keys []FairPlayKey
}

// Clear wipes all sensitive model keys held by FairPlayAccountKeys.
func (k *FairPlayAccountKeys) Clear() {
	if k == nil {
		return
	}
	for i := range k.Keys {
		k.Keys[i].Clear()
	}
	*k = FairPlayAccountKeys{}
}

// FetchFairPlayKeys authorizes the virtual Mac, imports the Store keybag,
// decrypts the SIDB in memory, extracts all type-110 (key_id, model_key) pairs,
// and wipes temporary keybag/SIDB state before returning.
func (a *Authenticator) FetchFairPlayKeys(ctx context.Context, c *Client, machineName string) (FairPlayAccountKeys, error) {
	if c == nil || c.s == nil || c.s.Client == nil {
		return FairPlayAccountKeys{}, errors.New("fairplay: nil client")
	}
	secrets, err := c.SessionSecrets()
	if err != nil {
		return FairPlayAccountKeys{}, err
	}
	xToken := secrets.PasswordToken
	secrets.PasswordToken = ""
	for i := range secrets.Cookies {
		secrets.Cookies[i].Cookie.Value = ""
	}

	request, reqBody, payload, hardware, dsid, err := a.prepareMachineAuthorizationWithPayload(ctx, c, machineName, xToken)
	xToken = ""
	if err != nil {
		return FairPlayAccountKeys{}, err
	}
	defer clear(reqBody)
	defer clear(payload[:])
	defer clear(hardware[:])

	response, err := c.s.Client.Do(request)
	if err != nil {
		return FairPlayAccountKeys{}, fmt.Errorf("machine authorization request: %w", err)
	}
	defer response.Body.Close()

	body, err := httpx.ReadResponseBody(response, maxMachineAuthResponseBytes)
	if err != nil {
		return FairPlayAccountKeys{}, err
	}
	defer clear(body)

	var fields map[string]any
	decodeFailed := false
	if _, err := plist.Unmarshal(body, &fields); err != nil {
		decodeFailed = true
		if response.StatusCode == http.StatusOK {
			return FairPlayAccountKeys{}, &httpx.DiagnosticError{
				Message: fmt.Sprintf("parse machine authorization plist: %v", err),
				Detail:  fmt.Sprintf("machine_auth reason=invalid_plist status=%d body=%s bytes=%d", response.StatusCode, httpx.BodyFormat(body), len(body)),
				Err:     err,
			}
		}
	} else {
		if keybagBytes, ok := fields["keybag"].([]byte); ok {
			defer clear(keybagBytes)
		}
		if divBytes, ok := fields["diversitybag"].([]byte); ok {
			defer clear(divBytes)
		}
	}

	if err := classifyMachineAuthorizationError(response.StatusCode, fields); err != nil {
		var diag *httpx.DiagnosticError
		if decodeFailed && errors.As(err, &diag) {
			diag.Detail += fmt.Sprintf(" body=%s bytes=%d", httpx.BodyFormat(body), len(body))
		}
		return FairPlayAccountKeys{}, err
	}

	keybagBytes, err := machineAuthorizationKeybag(fields)
	if err != nil {
		return FairPlayAccountKeys{}, err
	}

	sidbBytes, err := keybag.Import(keybagBytes, payload, hardware, dsid)
	if err != nil {
		return FairPlayAccountKeys{}, err
	}
	defer clear(sidbBytes)

	source, layout, err := sidb.DeriveOuter(sidbBytes, hardware)
	if err != nil {
		return FairPlayAccountKeys{}, fmt.Errorf("verify SIDB outer layer: %w", err)
	}
	defer clear(source)

	decoded, err := sidb.DecodeWithSource(sidbBytes, source, layout.CodecBytes, layout.SelectedSlot)
	if err != nil {
		return FairPlayAccountKeys{}, fmt.Errorf("decode SIDB container: %w", err)
	}
	defer clear(decoded)

	user, rawKeys, err := sidb.ExtractAccountKeys(decoded, hardware)
	if err != nil {
		return FairPlayAccountKeys{}, err
	}

	out := FairPlayAccountKeys{
		Dsid: dsid,
		User: user,
		Keys: make([]FairPlayKey, len(rawKeys)),
	}
	for i := range rawKeys {
		out.Keys[i] = FairPlayKey{
			KeyId:    rawKeys[i].KeyId,
			ModelKey: rawKeys[i].ModelKey,
		}
		rawKeys[i].Clear()
	}
	return out, nil
}

func machineAuthorizationKeybag(fields map[string]any) ([]byte, error) {
	if keybagBytes, _ := fields["keybag"].([]byte); len(keybagBytes) > 0 {
		return keybagBytes, nil
	}
	if status, ok := plistutil.Int64(fields["status"]); ok && status == 0 {
		return nil, ErrAccountDrmKeysAbsent
	}
	detail := "machine_auth reason=missing_keybag"
	if status, ok := plistutil.Int64(fields["status"]); ok {
		detail += " failure=" + fmt.Sprint(status)
	}
	return nil, &httpx.DiagnosticError{Message: "machine authorization succeeded without keybag", Detail: detail}
}

func classifyMachineAuthorizationError(status int, fields map[string]any) error {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return ErrSessionExpired
	}
	failureType := stringValue(fields["failureType"])
	switch failureType {
	case "2002", "2034", "2042", "5000":
		return ErrSessionExpired
	case "2015", "3005", "5002":
		return ErrMachineAuthorizationLimit
	}
	message := strings.ToLower(stringValue(fields["customerMessage"]))
	if dialog, ok := fields["dialog"].(map[string]any); ok {
		message += " " + strings.ToLower(stringValue(dialog["message"]))
		message += " " + strings.ToLower(stringValue(dialog["explanation"]))
	}
	if strings.Contains(message, "5 computers") ||
		strings.Contains(message, "authorized 5") ||
		strings.Contains(message, "deauthorize") ||
		strings.Contains(message, "authorization limit") {
		return ErrMachineAuthorizationLimit
	}
	if status == http.StatusOK && failureType == "" {
		return nil
	}
	reason, msg := "failure_type", fmt.Sprintf("machine authorization failed (failureType %q)", failureType)
	if status != http.StatusOK {
		reason, msg = "http", fmt.Sprintf("machine authorization HTTP %d (failureType %q)", status, failureType)
	}
	detail := fmt.Sprintf("machine_auth reason=%s status=%d", reason, status)
	if ft := httpx.SafeToken(failureType, 32); ft != "" {
		detail += " failure=" + ft
	}
	if stringValue(fields["customerMessage"]) != "" {
		detail += " has_msg=true"
	}
	if _, ok := fields["dialog"].(map[string]any); ok {
		detail += " has_dialog=true"
	}
	return &httpx.DiagnosticError{Message: msg, Detail: detail}
}

func stringValue(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case int:
		return fmt.Sprintf("%d", s)
	case int64:
		return fmt.Sprintf("%d", s)
	case uint64:
		return fmt.Sprintf("%d", s)
	default:
		return ""
	}
}

// SelectDecryptKey picks the key matching an original SINF's key_id generation.
func SelectDecryptKey(keys []FairPlayKey, keyId uint32) (FairPlayKey, bool) {
	for _, k := range keys {
		if k.KeyId == keyId {
			return k, true
		}
	}
	return FairPlayKey{}, false
}

// SelectSynthesizeKey picks the newest (highest key_id) key for synthesizing a fresh SINF.
func SelectSynthesizeKey(keys []FairPlayKey) (FairPlayKey, bool) {
	var best FairPlayKey
	found := false
	for _, k := range keys {
		if !found || k.KeyId > best.KeyId {
			best = k
			found = true
		}
	}
	return best, found
}

// SinfSelector extracts the 32-bit FairPlay user selector and key generation from rawSinf.
func SinfSelector(rawSinf []byte) (user, keyId uint32, err error) {
	sinf, err := fairplay.ParseSinf(rawSinf)
	if err != nil {
		return 0, 0, err
	}
	return binary.BigEndian.Uint32(sinf.Field("user")), binary.BigEndian.Uint32(sinf.Field("key ")), nil
}

// SinfRecipe holds the account-neutral FairPlay ingredients required to synthesize a SINF record.
type SinfRecipe = fairplay.SinfRecipe

// ExtractSinfContentKey decrypts the SINF's priv record with the supplied account model key,
// validates inner itun/vers=1, righ, and name atoms, and returns the 16-byte app content key.
func ExtractSinfContentKey(rawSinf []byte, user, keyId uint32, modelKey [16]byte) ([16]byte, bool, error) {
	recipe, ok, err := ExtractSinfRecipe(rawSinf, user, keyId, modelKey)
	if !ok || err != nil {
		return [16]byte{}, ok, err
	}
	contentKey := recipe.InnerKey
	recipe.Clear()
	return contentKey, true, nil
}

// ExtractSinfRecipe decrypts the SINF's priv record using modelKey and returns the
// account-neutral recipe (inner content key, inner IV, and cleaned rights).
func ExtractSinfRecipe(rawSinf []byte, user, keyId uint32, modelKey [16]byte) (SinfRecipe, bool, error) {
	var empty SinfRecipe
	sinf, err := fairplay.ParseSinf(rawSinf)
	if err != nil {
		return empty, false, err
	}
	model := fairplay.NewIdentityModel(user, keyId, modelKey)
	defer model.Clear()
	recipe, err := sinf.ExtractRecipe(model)
	if err != nil {
		recipe.Clear()
		return empty, false, nil
	}
	return recipe, true, nil
}

// ExtractSinfRecipeFromKeys parses rawSinf, finds the account key matching its selector,
// and returns the extracted SINF recipe.
func ExtractSinfRecipeFromKeys(rawSinf []byte, user uint32, keys []FairPlayKey) (SinfRecipe, bool, error) {
	var empty SinfRecipe
	sinf, err := fairplay.ParseSinf(rawSinf)
	if err != nil {
		return empty, false, err
	}
	key, ok := SelectDecryptKey(keys, binary.BigEndian.Uint32(sinf.Field("key ")))
	if !ok {
		return empty, false, nil
	}
	model := fairplay.NewIdentityModel(user, key.KeyId, key.ModelKey)
	recipe, err := sinf.ExtractRecipe(model)
	model.Clear()
	if err != nil {
		recipe.Clear()
		return empty, false, nil
	}
	return recipe, true, nil
}

// SynthesizeSinf constructs a donorless synthetic SINF bound to the target account.
func SynthesizeSinf(recipe SinfRecipe, targetDsid uint64, targetUser, targetKeyId uint32, targetModelKey [16]byte) ([]byte, error) {
	return fairplay.SynthesizeSinf(recipe, targetDsid, targetUser, targetKeyId, targetModelKey, "")
}

// VerifySinfPriv verifies that the supplied account FairPlay model key decrypts
// the SINF's priv record and produces valid inner itun/vers=1, righ, and name atoms.
func VerifySinfPriv(rawSinf []byte, user, keyId uint32, modelKey [16]byte) (bool, error) {
	contentKey, ok, err := ExtractSinfContentKey(rawSinf, user, keyId, modelKey)
	clear(contentKey[:])
	return ok, err
}
