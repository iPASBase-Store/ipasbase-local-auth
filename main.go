package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hyperion-cs/appleseum/applekit"
)

const (
	loginDeadline    = 2 * time.Minute
	keyFetchDeadline = 90 * time.Second
	writeGrace       = 15 * time.Second
	maxFormBytes     = 16 << 10
	maxEmailBytes    = 320
	// The document below mirrors the portable DRM key the iPASBase store accepts
	// at POST /api/drm-keys/authorize, so a downloaded file works as a sign-in.
	portableVersion  = 1
	maxPortableKeys  = 64
	maxPortableLabel = 128
)

var errNoPortableKeys = errors.New("account keys are not portable")

//go:embed index.html
var pageHTML string

var page = template.Must(template.New("login").Parse(pageHTML))

type portableKeyEntry struct {
	Id  uint32 `json:"id"`
	Key string `json:"key"`
}

type portableKeyDocument struct {
	Version int                `json:"v"`
	Dsid    string             `json:"dsid"`
	User    string             `json:"user"`
	Keys    []portableKeyEntry `json:"keys"`
	Label   string             `json:"label,omitempty"`
}

type result struct {
	CSRF, Email, Message, Diagnostic             string
	Verification, OK                             bool
	Dsid, UserHex, KeyToken                      string
	DeviceToken, DeviceId, DeviceModel, DeviceOs string
	DeviceProfileValue, DeviceMessage            string
	DeviceOptions                                []deviceChoice
	KeysMessage                                  string
	KeyCount                                     int
}

type deviceChoice struct {
	Value, Label string
}

// keyPackage is one downloaded-ready portable key, held only in memory and only
// until the next sign-in attempt replaces it.
type keyPackage struct {
	token, name string
	body        []byte
}

type devicePackage struct {
	token, name string
	body        []byte
}

type localAuth struct {
	host, csrf   string
	authenticate func(context.Context, string, string, string) (*applekit.Client, error)
	fetchKeys    func(context.Context, *applekit.Client) (applekit.FairPlayAccountKeys, error)
	mu           sync.Mutex
	store        sync.Mutex
	deviceMu     sync.RWMutex
	ready        *keyPackage
	deviceReady  *devicePackage
	device       applekit.DeviceProfile
	deviceRecord func() (applekit.DeviceRecord, error)
	setDevice    func(applekit.DeviceSettings) (applekit.DeviceProfile, error)
	choices      []deviceChoice
}

func main() {
	// The runtime options iSH needs are read before main, so apply them first.
	ish := applekit.RunningInIsh()
	if err := prepareIshRuntime(ish); err != nil {
		log.Fatal(err)
	}
	port := flag.Uint("port", 5101, "local HTTP port")
	state := flag.String("device-state", "", "path to the local Apple device registration file")
	generateDevice := flag.Bool("generate-device", false, "replace the saved Apple device identity and exit")
	flag.Parse()
	if *state == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			log.Fatal(err)
		}
		*state = filepath.Join(dir, "ipasbase-local-auth", "device.json")
	}
	if err := os.MkdirAll(filepath.Dir(*state), 0o700); err != nil {
		log.Fatal(err)
	}
	auth, err := applekit.NewAuthenticator(applekit.AuthenticatorOptions{StatePath: *state})
	if err != nil {
		log.Fatal(err)
	}
	if *generateDevice {
		device, err := auth.GenerateDevice()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("Создано новое устройство Apple: %s (%s, macOS %s)", device.Id, device.Model, device.Settings.OsVersion)
		return
	}
	device, err := auth.Device()
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:"+strconv.FormatUint(uint64(*port), 10))
	if err != nil {
		log.Fatal(err)
	}
	if ish {
		// Safari opens the page in another app, which would suspend iSH mid-sign-in.
		release := holdIshBackground("/dev/location")
		defer release()
	}
	app := &localAuth{
		authenticate: auth.SignIn,
		fetchKeys: func(ctx context.Context, client *applekit.Client) (applekit.FairPlayAccountKeys, error) {
			return auth.FetchFairPlayKeys(ctx, client, "")
		},
		host:         listener.Addr().String(),
		csrf:         rand.Text(),
		device:       device,
		deviceRecord: auth.Record,
		setDevice:    auth.SetDeviceSettings,
		choices:      deviceChoices(),
	}
	server := http.Server{
		Handler:           http.NewCrossOriginProtection().Handler(app),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      loginDeadline + keyFetchDeadline + writeGrace,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("Локальная авторизация iPASBase доступна на http://%s", app.host)
	log.Fatal(server.Serve(listener))
}

func (a *localAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if r.Host != a.host {
		http.Error(w, "Недопустимый адрес", http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/":
		switch r.Method {
		case http.MethodGet:
			a.render(w, http.StatusOK, result{})
		case http.MethodPost:
			a.signIn(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Метод недоступен", http.StatusMethodNotAllowed)
		}
	case "/key.json":
		a.download(w, r)
	case "/device.json":
		a.downloadDevice(w, r)
	case "/device":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "Метод недоступен", http.StatusMethodNotAllowed)
			return
		}
		a.updateDevice(w, r)
	default:
		http.NotFound(w, r)
	}
}

func deviceChoices() []deviceChoice {
	versions := applekit.MacOsVersions()
	choices := make([]deviceChoice, 0, len(applekit.DeviceModels()))
	for _, model := range applekit.DeviceModels() {
		for _, version := range versions {
			major, _ := strconv.Atoi(strings.SplitN(version.Version, ".", 2)[0])
			if major >= model.MinOs && major <= model.MaxOs {
				choices = append(choices, deviceChoice{
					Value: model.Id + "|" + version.Version,
					Label: model.Name + " — macOS " + version.Version,
				})
				break
			}
		}
	}
	return choices
}

func (a *localAuth) updateDevice(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Некорректная форма", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(a.csrf)) != 1 {
		http.Error(w, "Откройте страницу входа заново", http.StatusForbidden)
		return
	}
	if !a.mu.TryLock() {
		a.render(w, http.StatusConflict, result{DeviceMessage: "Дождитесь завершения текущего действия."})
		return
	}
	defer a.mu.Unlock()
	if a.setDevice == nil {
		a.render(w, http.StatusInternalServerError, result{DeviceMessage: "Настройки устройства недоступны."})
		return
	}
	selected := r.PostForm.Get("profile")
	var choice deviceChoice
	for _, candidate := range a.choices {
		if candidate.Value == selected {
			choice = candidate
			break
		}
	}
	current := a.currentDevice()
	if choice.Value == "" && selected == current.Model+"|"+current.Settings.OsVersion {
		choice = deviceChoice{Value: selected}
	}
	if choice.Value == "" {
		a.render(w, http.StatusBadRequest, result{DeviceMessage: "Выберите профиль из списка."})
		return
	}
	parts := strings.SplitN(choice.Value, "|", 2)
	settings := current.Settings
	settings.Model, settings.OsVersion = parts[0], parts[1]
	profile, err := a.setDevice(settings)
	if err != nil {
		log.Printf("Apple device update: rejected settings")
		a.render(w, http.StatusBadRequest, result{DeviceMessage: "Не удалось сохранить выбранный профиль устройства."})
		return
	}
	a.deviceMu.Lock()
	a.device = profile
	a.deviceMu.Unlock()
	a.clearKeys()
	a.render(w, http.StatusOK, result{DeviceMessage: "Профиль устройства сохранён."})
}

func (a *localAuth) signIn(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Некорректная форма", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(a.csrf)) != 1 {
		http.Error(w, "Откройте страницу входа заново", http.StatusForbidden)
		return
	}
	email := strings.TrimSpace(r.PostForm.Get("email"))
	password := r.PostForm.Get("password")
	code := strings.TrimSpace(r.PostForm.Get("code"))
	data := result{Email: email, Verification: r.PostForm.Get("step") == "verify"}
	if email == "" || len(email) > maxEmailBytes || password == "" ||
		(data.Verification && (len(code) != 6 || strings.Trim(code, "0123456789") != "")) ||
		(!data.Verification && code != "") {
		data.Message = "Проверьте Apple ID, пароль и код подтверждения."
		a.render(w, http.StatusBadRequest, data)
		return
	}
	if !a.mu.TryLock() {
		data.Message = "Вход уже выполняется. Дождитесь ответа и повторите попытку."
		a.render(w, http.StatusConflict, data)
		return
	}
	defer a.mu.Unlock()
	// A previous account's key file must not outlive this attempt.
	a.clearKeys()

	ctx, cancel := context.WithTimeout(
		applekit.WithRequestMetadataObserver(r.Context(), logAppleExchange),
		loginDeadline+keyFetchDeadline,
	)
	defer cancel()
	loginCtx, cancelLogin := context.WithTimeout(ctx, loginDeadline)
	client, err := a.authenticate(loginCtx, email, password, code)
	cancelLogin()
	if err == nil && client == nil {
		err = errors.New("apple sign-in returned no session")
	}
	if err != nil {
		a.loginFailure(w, data, code, err)
		return
	}
	data.OK = true
	device := a.currentDevice()
	data.DeviceId, data.DeviceModel, data.DeviceOs = device.Id, device.Model, device.Settings.OsVersion
	if a.deviceRecord != nil {
		record, recordErr := a.deviceRecord()
		if recordErr == nil {
			body, encodeErr := encodePortableDevice(record)
			if encodeErr == nil {
				data.DeviceToken = a.storeDevice(body, device.Guid)
			} else {
				log.Printf("Apple device export: invalid installation record")
			}
		} else {
			log.Printf("Apple device export: state unavailable")
		}
	}
	a.attachKeys(ctx, w, &data, client, email)
}

// loginFailure renders the sign-in form again with a category message and never
// exposes the underlying Apple error text, which may carry request details.
func (a *localAuth) loginFailure(w http.ResponseWriter, data result, code string, err error) {
	var diagnostic *applekit.LoginError
	if errors.As(err, &diagnostic) {
		// LoginError formats only allowlisted metadata. Its underlying error
		// may carry request details, so render the diagnostic itself.
		data.Diagnostic = diagnostic.Error()
		log.Printf("Apple sign-in: %s", data.Diagnostic)
	}
	switch applekit.ClassifyLoginError(err) {
	case applekit.LoginTwoFactorRequired:
		data.Verification = true
		data.Message = "Apple отправила код подтверждения на доверенное устройство."
	case applekit.LoginVerificationCodeRejected:
		data.Message = "Apple отклонила код. Проверьте его и повторите попытку."
	case applekit.LoginVerificationCodeUnavailable:
		data.Verification = true
		data.Message = "Apple не смогла отправить код. Если у вас есть код с доверенного устройства, введите его здесь."
	case applekit.LoginVerificationExpired:
		data.Verification = false
		data.Message = "Срок действия кода истёк. Начните вход заново."
	case applekit.LoginCredentialsRejected, applekit.LoginPasswordRejected:
		data.Verification = false
		data.Message = "Apple отклонила данные для входа."
	case applekit.LoginDeviceVerificationRequired:
		data.Verification = false
		data.Message = "Apple не подтвердила регистрацию этого устройства."
	case applekit.LoginDeviceRejected:
		data.Verification = false
		data.Message = "Apple отклонила это устройство. Создайте новое устройство командой -generate-device и повторите вход."
	case applekit.LoginStorageFailed:
		data.Verification = false
		data.Message = "Не удалось сохранить локальную регистрацию устройства."
	case applekit.LoginUnavailable:
		data.Verification = false
		switch {
		case diagnostic != nil && diagnostic.Status == http.StatusServiceUnavailable && diagnostic.Stage == "grandslam" && code != "":
			data.Message = "Код подтверждён. При завершении входа сервис Apple вернул HTTP 503. Попробуйте начать вход заново позже."
		case diagnostic != nil && diagnostic.Status == http.StatusServiceUnavailable:
			data.Message = "Сервис Apple временно недоступен (HTTP 503). Попробуйте начать вход заново позже."
		default:
			data.Message = "Не удалось связаться с сервисом Apple. Проверьте подключение и повторите попытку."
		}
	case applekit.LoginResponseUnexpected:
		data.Verification = false
		data.Message = "Сервис Apple вернул ответ, который модуль входа не смог обработать."
	case applekit.LoginDenied:
		data.Verification = false
		data.Message = "Сервис Apple отклонил запрос на вход."
	default:
		data.Verification = false
		data.Message = "Войти в Apple ID не удалось. Начните вход заново."
	}
	a.render(w, http.StatusOK, data)
}

// attachKeys keeps the signed-in session usable: it asks Apple for this account's
// FairPlay model keys and holds the portable file until it is downloaded.
func (a *localAuth) attachKeys(ctx context.Context, w http.ResponseWriter, data *result, client *applekit.Client, email string) {
	if a.fetchKeys == nil {
		data.KeysMessage = "Получение DRM-ключей не настроено в этом запуске."
		a.render(w, http.StatusOK, *data)
		return
	}
	keyCtx, cancelKeys := context.WithTimeout(ctx, keyFetchDeadline)
	defer cancelKeys()
	keys, err := a.fetchKeys(keyCtx, client)
	defer keys.Clear()
	if err != nil {
		data.KeysMessage = keysFailure(err)
		log.Printf("FairPlay keys: %s", data.KeysMessage)
		a.render(w, http.StatusOK, *data)
		return
	}
	body, dsid, userHex, err := encodePortableKey(keys, email)
	if err != nil {
		data.KeysMessage = "Apple вернула ключи, непригодные для переноса. Повторите вход на этом же устройстве."
		log.Printf("FairPlay keys: unportable account error=%s", err)
		a.render(w, http.StatusOK, *data)
		return
	}
	data.OK, data.Dsid, data.UserHex = true, dsid, userHex
	data.KeyCount, data.KeyToken = len(keys.Keys), a.storeKeys(body, dsid)
	a.render(w, http.StatusOK, *data)
}

func keysFailure(err error) string {
	switch {
	case errors.Is(err, applekit.ErrMachineAuthorizationLimit):
		return "Apple не выдала авторизацию компьютера: занято 5 слотов. Освободите слот на другом Mac и повторите вход."
	case errors.Is(err, applekit.ErrSessionExpired):
		return "Сессия Apple истекла. Повторите вход."
	default:
		return "Не удалось получить DRM-ключи этого аккаунта. Вход выполнен, но файл с ключами недоступен."
	}
}

// encodePortableKey formats the document the store's key sign-in expects.
func encodePortableKey(keys applekit.FairPlayAccountKeys, label string) (body []byte, dsid, userHex string, err error) {
	if keys.Dsid == 0 || keys.User == 0 || len(keys.Keys) == 0 || len(keys.Keys) > maxPortableKeys {
		return nil, "", "", errNoPortableKeys
	}
	entries := slices.Clone(keys.Keys)
	slices.SortFunc(entries, func(x, y applekit.FairPlayKey) int {
		return cmp.Compare(x.KeyId, y.KeyId)
	})
	var selector [4]byte
	binary.BigEndian.PutUint32(selector[:], keys.User)
	doc := portableKeyDocument{
		Version: portableVersion,
		Dsid:    strconv.FormatUint(keys.Dsid, 10),
		User:    hex.EncodeToString(selector[:]),
		Keys:    make([]portableKeyEntry, 0, len(entries)),
		Label:   portableLabel(label),
	}
	for _, entry := range entries {
		doc.Keys = append(doc.Keys, portableKeyEntry{
			Id:  entry.KeyId,
			Key: hex.EncodeToString(entry.ModelKey[:]),
		})
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", "", err
	}
	return append(raw, '\n'), doc.Dsid, doc.User, nil
}

func portableLabel(value string) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) <= maxPortableLabel {
		return value
	}
	return string([]rune(value)[:maxPortableLabel])
}

func (a *localAuth) storeKeys(body []byte, dsid string) string {
	token := rand.Text()
	a.store.Lock()
	defer a.store.Unlock()
	if a.ready != nil {
		clear(a.ready.body)
	}
	a.ready = &keyPackage{token: token, name: "appleseum-drm-key-" + dsid + ".json", body: body}
	return token
}

func (a *localAuth) clearKeys() {
	a.store.Lock()
	defer a.store.Unlock()
	if a.ready != nil {
		clear(a.ready.body)
		a.ready = nil
	}
	if a.deviceReady != nil {
		clear(a.deviceReady.body)
		a.deviceReady = nil
	}
}

func (a *localAuth) storeDevice(body []byte, guid string) string {
	token := rand.Text()
	a.store.Lock()
	defer a.store.Unlock()
	if a.deviceReady != nil {
		clear(a.deviceReady.body)
	}
	a.deviceReady = &devicePackage{token: token, name: "appleseum-device-" + guid + ".json", body: body}
	return token
}

func (a *localAuth) downloadDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Метод недоступен", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Некорректная форма", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(a.csrf)) != 1 {
		http.Error(w, "Откройте страницу входа заново", http.StatusForbidden)
		return
	}
	a.store.Lock()
	ready := a.deviceReady
	a.store.Unlock()
	if ready == nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("device")), []byte(ready.token)) != 1 {
		http.Error(w, "Файл устройства больше не доступен. Войдите заново.", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+ready.name+`"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ready.body)
}

func encodePortableDevice(record applekit.DeviceRecord) ([]byte, error) {
	if err := applekit.ValidateDeviceRecord(record); err != nil {
		return nil, err
	}
	doc := struct {
		Version        int                     `json:"v"`
		Uuid           string                  `json:"uuid"`
		LocalUser      string                  `json:"localUser"`
		Settings       applekit.DeviceSettings `json:"settings"`
		IdmsGeneration int                     `json:"idmsGeneration,omitempty"`
		Idms           []byte                  `json:"idms,omitempty"`
		Routing        string                  `json:"routing,omitempty"`
		Amd            []byte                  `json:"amd,omitempty"`
		Storefront     string                  `json:"storefront,omitempty"`
	}{
		Version:   1,
		Uuid:      fmt.Sprintf("%X-%X-%X-%X-%X", record.Uuid[:4], record.Uuid[4:6], record.Uuid[6:8], record.Uuid[8:10], record.Uuid[10:]),
		LocalUser: record.LocalUser, Settings: record.Settings, IdmsGeneration: record.IdmsGeneration,
		Idms: record.Idms, Routing: strconv.FormatUint(record.Routing, 10), Amd: record.Amd, Storefront: record.Storefront,
	}
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

// download hands out the portable key only to the page that was rendered for it.
func (a *localAuth) download(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Метод недоступен", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Некорректная форма", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(a.csrf)) != 1 {
		http.Error(w, "Откройте страницу входа заново", http.StatusForbidden)
		return
	}
	a.store.Lock()
	ready := a.ready
	a.store.Unlock()
	if ready == nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("key")), []byte(ready.token)) != 1 {
		http.Error(w, "Ключи больше не доступны. Войдите заново.", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+ready.name+`"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ready.body)
}

func logAppleExchange(event applekit.RequestEvent) {
	if event.Error != "" {
		log.Printf("Apple HTTP %s %s%s -> error=%s duration=%dms",
			event.Method, event.Host, event.Path, event.Error, event.DurationMs)
		return
	}
	log.Printf("Apple HTTP %s %s%s -> HTTP %d duration=%dms response=%dB",
		event.Method, event.Host, event.Path, event.Status, event.DurationMs, event.ResponseBytes)
}

func (a *localAuth) render(w http.ResponseWriter, status int, data result) {
	data.CSRF = a.csrf
	device := a.currentDevice()
	data.DeviceProfileValue = device.Model + "|" + device.Settings.OsVersion
	data.DeviceOptions = append([]deviceChoice(nil), a.choices...)
	if !slices.ContainsFunc(data.DeviceOptions, func(choice deviceChoice) bool { return choice.Value == data.DeviceProfileValue }) {
		data.DeviceOptions = append(data.DeviceOptions, deviceChoice{
			Value: data.DeviceProfileValue,
			Label: device.Model + " — macOS " + device.Settings.OsVersion + " (текущий)",
		})
	}
	if !data.OK {
		data.DeviceId, data.DeviceModel, data.DeviceOs = device.Id, device.Model, device.Settings.OsVersion
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.Execute(w, data); err != nil {
		log.Print("Не удалось отправить страницу входа")
	}
}

func (a *localAuth) currentDevice() applekit.DeviceProfile {
	a.deviceMu.RLock()
	defer a.deviceMu.RUnlock()
	return a.device
}
