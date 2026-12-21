package applekit

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/adi"
	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
	"github.com/hyperion-cs/appleseum/applekit/internal/grandslam"
	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"github.com/hyperion-cs/appleseum/applekit/internal/storekit"
	"github.com/hyperion-cs/appleseum/applekit/internal/testfixture"
)

type fixedIdmsSession struct {
	cpim  []byte
	ptm   []byte
	tk    []byte
	state *adi.Idms
}

func (s *fixedIdmsSession) ClientData() []byte { return bytes.Clone(s.cpim) }

func (s *fixedIdmsSession) Abort() {}

func (s *fixedIdmsSession) Finish(ptm, transportKey []byte) (*adi.Idms, error) {
	if !bytes.Equal(ptm, s.ptm) || !bytes.Equal(transportKey, s.tk) {
		return nil, errors.New("unexpected provisioning response payload")
	}
	return s.state, nil
}

func midProvisioningSteps(t *testing.T, state *installation, spim []byte, finish applebackemu.Step) []applebackemu.Step {
	t.Helper()
	return []applebackemu.Step{
		midStep(t, state, "https://gsa.apple.com/grandslam/GsService2/lookup", nil, sdkReply(t, map[string]any{"urls": map[string]any{
			"midStartProvisioning":  "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning",
			"midFinishProvisioning": "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning",
		}})),
		midStep(t, state, "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning", map[string]any{"Header": map[string]any{}, "Request": map[string]any{}}, sdkReply(t, map[string]any{"Response": map[string]any{"spim": base64.StdEncoding.EncodeToString(spim), "Status": map[string]any{"ec": 0}}})),
		finish,
	}
}

func TestMidServiceProvisioningUsesVerifiedGoContextAndAuthKit(t *testing.T) {
	d := testfixture.Load(t)

	read := func(name string) []byte {
		switch name {
		case "host-uuid.bin":
			return d.Uuid[:]
		case "spim.bin":
			return d.Idms.Spim
		case "ptm.bin":
			return d.Idms.Ptm
		case "tk.bin":
			return d.Idms.TrustKey
		}
		t.Fatalf("unknown fixture %s", name)
		return nil
	}

	oldIdms := d.Idms.Record
	state := &installation{Version: 1, LocalUser: d.LocalUser, Idms: append([]byte("IDM1"), oldIdms...), Amd: []byte("preserve-existing-amd"), Storefront: "preserve-storefront"}
	copy(state.Uuid[:], read("host-uuid.bin"))
	at := time.Unix(d.Time, 0).UTC()
	backend := applebackemu.NewTest(t, applebackemu.InMemory, midProvisioningSteps(t, state, read("spim.bin"),
		midStep(t, state, "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning", map[string]any{"Header": map[string]any{}, "Request": map[string]any{"cpim": base64.StdEncoding.EncodeToString(d.Idms.Cpim)}}, sdkReply(t, map[string]any{"Response": map[string]any{
			"ptm": base64.StdEncoding.EncodeToString(read("ptm.bin")), "tk": base64.StdEncoding.EncodeToString(read("tk.bin")), "X-Apple-I-MD-RINFO": uint64(17_106_176), "Status": map[string]any{"ec": 0},
		}})),
	)...)
	observer := &sdkActorObserver{next: backend.Client().Transport}
	client := storekit.NewSessionHttpClientWithTransport(observer)
	options := AuthenticatorOptions{Language: "en-us"}
	parsed, err := adi.ParseIdms(append([]byte("IDM1"), d.Idms.Record...))
	if err != nil {
		t.Fatal(err)
	}
	begin := func(uuid [16]byte, spim []byte, when time.Time) (idmsProvisioningSession, error) {
		real, err := adi.BeginIdms(uuid, spim, when)
		if err != nil {
			return nil, err
		}
		if len(real.ClientData()) != len(d.Idms.Cpim) {
			real.Abort()
			return nil, errors.New("unexpected live CPIM length")
		}
		real.Abort()
		return &fixedIdmsSession{cpim: d.Idms.Cpim, ptm: read("ptm.bin"), tk: read("tk.bin"), state: parsed}, nil
	}
	if err := provisionIdmsWith(context.Background(), client, state, options, at, begin); err != nil {
		t.Fatal(err)
	}
	restored, err := adi.ParseIdms(state.Idms)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved[4:], d.Idms.Record) || state.Routing != 17_106_176 {
		t.Fatal("IdMS response lost verified record or server routing")
	}
	if state.IdmsGeneration != idmsProvisioningGeneration || string(state.Amd) != "preserve-existing-amd" || state.Storefront != "preserve-storefront" || state.LocalUser != d.LocalUser || !bytes.Equal(state.Uuid[:], read("host-uuid.bin")) {
		t.Fatal("reprovisioning changed installation ownership")
	}
	if err := provisionIdms(context.Background(), client, state, options, at.Add(time.Hour)); err != nil || len(backend.Requests()) != 3 {
		t.Fatal("provisioned installation repeated network", err)
	}
	observer.checkAuthKit(t, 3)
}

func TestMidServiceRejectsForeignUrlBeforePosting(t *testing.T) {
	state := &installation{Uuid: [16]byte{1}}
	response := sdkReply(t, map[string]any{"urls": map[string]any{"midStartProvisioning": "https://foreign.invalid/start"}})
	backend := applebackemu.NewTest(t, applebackemu.InMemory, midStep(t, state, "https://gsa.apple.com/grandslam/GsService2/lookup", nil, response))
	client := storekit.NewSessionHttpClientWithTransport(backend.Client().Transport)
	err := provisionIdms(context.Background(), client, state, AuthenticatorOptions{}, time.Now())
	if err == nil || errors.Is(err, context.Canceled) || len(backend.Requests()) != 1 {
		t.Fatal("foreign provisioning accepted")
	}
}

func TestMidServiceFailedMigrationPreservesExistingState(t *testing.T) {
	state := &installation{Uuid: [16]byte{1}, Idms: []byte("old-record"), Routing: 42, Amd: []byte("old-amd")}
	backend := applebackemu.NewTest(t, applebackemu.InMemory, midStep(t, state, "https://gsa.apple.com/grandslam/GsService2/lookup", nil, applebackemu.Response{StatusCode: 403}))
	client := storekit.NewSessionHttpClientWithTransport(backend.Client().Transport)
	if err := provisionIdms(context.Background(), client, state, AuthenticatorOptions{}, time.Now()); err == nil {
		t.Fatal("failed provisioning accepted")
	}
	if string(state.Idms) != "old-record" || state.Routing != 42 || string(state.Amd) != "old-amd" || state.IdmsGeneration != 0 {
		t.Fatal("failed migration changed existing state")
	}
}

func TestMidServiceProvisioningRandomizesCpim(t *testing.T) {
	d := testfixture.Load(t)
	at := time.Unix(d.Time, 0).UTC()
	var cpims [][]byte
	for range 2 {
		state := &installation{Version: 1, Uuid: d.Uuid, LocalUser: d.LocalUser}
		backend := applebackemu.NewTest(t, applebackemu.InMemory, midProvisioningSteps(t, state, d.Idms.Spim,
			applebackemu.Step{Method: http.MethodPost, Url: "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning", Response: applebackemu.Response{StatusCode: 433}},
		)...)
		client := storekit.NewSessionHttpClientWithTransport(backend.Client().Transport)
		if err := provisionIdms(context.Background(), client, state, AuthenticatorOptions{Language: "en-us"}, at); err == nil {
			t.Fatal("expected finish failure")
		}
		reqs := backend.Requests()
		if len(reqs) != 3 {
			t.Fatalf("unexpected request count: %d", len(reqs))
		}
		var payload struct {
			Request struct {
				Cpim string `plist:"cpim"`
			}
		}
		if _, err := plist.Unmarshal(reqs[2].Body, &payload); err != nil {
			t.Fatal(err)
		}
		rawCpim, err := base64.StdEncoding.DecodeString(payload.Request.Cpim)
		if err != nil {
			t.Fatal(err)
		}
		cpims = append(cpims, rawCpim)
	}
	if len(cpims) != 2 || len(cpims[0]) != 276 || len(cpims[1]) != 276 {
		t.Fatalf("unexpected captured CPIMs: %d", len(cpims))
	}
	if bytes.Equal(cpims[0], cpims[1]) || bytes.Equal(cpims[0], d.Idms.Cpim) {
		t.Fatal("provisionIdms reused deterministic CPIM")
	}
}

func TestMidServicePreservesStructuredStatusOnHttp433AndHttp200(t *testing.T) {
	d := testfixture.Load(t)
	at := time.Unix(d.Time, 0).UTC()
	for _, tc := range []struct {
		name       string
		response   applebackemu.Response
		wantStatus bool
		httpStatus int
	}{
		{
			name: "http 433 with status plist",
			response: func() applebackemu.Response {
				r := sdkReply(t, map[string]any{
					"Response": map[string]any{
						"Status": map[string]any{
							"ec": -29_002,
							"em": "private-server-error-text",
						},
					},
				})
				r.StatusCode = 433
				return r
			}(),
			wantStatus: true,
			httpStatus: 433,
		},
		{
			name: "http 200 with nonzero ec",
			response: sdkReply(t, map[string]any{
				"Response": map[string]any{
					"Status": map[string]any{
						"ec": -29_002,
						"em": "private-server-error-text",
					},
				},
			}),
			wantStatus: true,
			httpStatus: 200,
		},
		{
			name:       "http 433 without plist body",
			response:   applebackemu.Response{StatusCode: 433, Body: []byte("rejected")},
			wantStatus: false,
			httpStatus: 433,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &installation{Version: 1, Uuid: d.Uuid, LocalUser: d.LocalUser}
			backend := applebackemu.NewTest(t, applebackemu.InMemory, midProvisioningSteps(t, state, d.Idms.Spim,
				applebackemu.Step{Method: http.MethodPost, Url: "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning", Response: tc.response},
			)...)
			client := storekit.NewSessionHttpClientWithTransport(backend.Client().Transport)
			err := provisionIdms(context.Background(), client, state, AuthenticatorOptions{Language: "en-us"}, at)
			if err == nil {
				t.Fatal("expected provisioning failure")
			}
			var statusErr *grandslam.StatusError
			var httpErr *httpx.HttpError
			if tc.wantStatus {
				if !errors.As(err, &statusErr) || statusErr.HttpStatus != tc.httpStatus || statusErr.Code != -29_002 {
					t.Fatalf("unexpected status error: %v", err)
				}
			} else if !errors.As(err, &httpErr) || httpErr.StatusCode != tc.httpStatus {
				t.Fatalf("unexpected http error: %v", err)
			}
			diagnostic := storekit.NewLoginError("idms_provisioning", err)
			if diagnostic.Reason != "device_provisioning_rejected" || diagnostic.Status != tc.httpStatus {
				t.Fatalf("unexpected diagnostic: %+v", diagnostic)
			}
			if tc.wantStatus && diagnostic.Failure != "-29002" {
				t.Fatalf("lost failure code in diagnostic: %+v", diagnostic)
			}
			if strings.Contains(diagnostic.Error(), "private-server-error-text") {
				t.Fatal("free-form server message leaked into diagnostic")
			}
			if got := ClassifyLoginError(diagnostic); got != LoginDeviceVerificationRequired {
				t.Fatalf("classification=%v, want %v", got, LoginDeviceVerificationRequired)
			}
		})
	}
}
