package applekit

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/ams"
	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
)

func (a *Authenticator) prepareMachineAuthorizationWithPayload(ctx context.Context, c *Client, machineName, xToken string) (*http.Request, []byte, [52]byte, [6]byte, uint64, error) {
	var emptyPayload [52]byte
	var emptyHardware [6]byte
	if c == nil || c.s == nil || c.s.Client == nil {
		return nil, nil, emptyPayload, emptyHardware, 0, errors.New("machine authorization requires a saved Store session")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.loadState(); err != nil {
		return nil, nil, emptyPayload, emptyHardware, 0, err
	}
	if strings.TrimSpace(machineName) == "" {
		machineName = deviceMachineName(a.state.Uuid, a.options.Model)
	}
	if a.state.guid() != c.s.Account.Guid || len(a.state.Idms) == 0 {
		return nil, nil, emptyPayload, emptyHardware, 0, errors.New("machine authorization device does not match the Store session")
	}
	dsid, err := strconv.ParseUint(c.OwnerId(), 10, 64)
	if err != nil || dsid == 0 {
		return nil, nil, emptyPayload, emptyHardware, 0, errors.New("machine authorization has invalid account DSID")
	}
	now := time.Now().UTC()
	metadata := a.options.requestContext(c.s.Account.StoreFront, now)
	metadata.Actor = ams.Accounts
	headers, err := metadata.Headers()
	if err != nil {
		return nil, nil, emptyPayload, emptyHardware, 0, err
	}
	bag := c.s.Parameters().Bag
	if bag.AuthorizeMachineURL == "" {
		// The current Accounts and Configurator bags omit this endpoint.
		// The native macOS writer used the account's buy pod and this path.
		pod, err := strconv.Atoi(c.s.Account.Pod)
		if err != nil || pod < 1 || pod > 999 {
			return nil, nil, emptyPayload, emptyHardware, 0, errors.New("machine authorization has no valid Store pod")
		}
		bag.AuthorizeMachineURL = fmt.Sprintf("https://p%d-buy.itunes.apple.com/commerce/machine/authorize", pod)
	}
	if !httpx.IsAppleUrl(bag.AuthorizeMachineURL) {
		return nil, nil, emptyPayload, emptyHardware, 0, errors.New("service bag has no valid machine authorization URL")
	}
	hardware := [6]byte(a.state.Uuid[:6])
	body, payload, err := ams.BuildMachineAuthorizationBodyWithPayload(ams.MachineAuthorizationParameters{
		Hardware: hardware[:], Dsid: dsid, MachineName: machineName,
		SecureToken: xToken, RefetchApps: true, NeedDiversity: true,
	})
	if err != nil {
		return nil, nil, emptyPayload, emptyHardware, 0, err
	}
	device, err := a.state.snapshot(a.options, now)
	if err != nil {
		clear(body)
		clear(payload[:])
		return nil, nil, emptyPayload, emptyHardware, 0, err
	}
	for _, name := range []string{"X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-LU", "X-Apple-I-MD-RINFO", "X-Mme-Device-Id", "X-Apple-I-Client-Time", "X-Apple-Locale", "X-Apple-I-TimeZone"} {
		if value, ok := device.Cpd[name].(string); ok && value != "" {
			headers.Set(name, value)
		}
	}
	headers.Set("X-MMe-Client-Info", device.ClientInfo)
	headers.Set("X-FM-Dsid", c.OwnerId())
	headers.Set("X-Dsid", c.OwnerId())
	headers.Set("ICloud-DSID", c.OwnerId())
	headers.Set("X-Token", xToken)
	headers.Set("Content-Type", "application/x-apple-plist")
	if len(a.state.Amd) > 0 {
		provider, err := a.state.amdProvider()
		if err != nil {
			clear(body)
			clear(payload[:])
			return nil, nil, emptyPayload, emptyHardware, 0, err
		}
		amd, err := provider.HeadersAmd(now)
		if err != nil {
			clear(body)
			clear(payload[:])
			return nil, nil, emptyPayload, emptyHardware, 0, err
		}
		headers.Set("X-Apple-AMD", base64.StdEncoding.EncodeToString(amd.Otp))
		headers.Set("X-Apple-AMD-M", base64.StdEncoding.EncodeToString(amd.MachineId))
	}
	request, err := http.NewRequestWithContext(httpx.WithOperation(httpx.WithProfile(ctx, httpx.NativeAuthentication), "authorize_machine"), http.MethodPost, bag.AuthorizeMachineURL, bytes.NewReader(body))
	if err != nil {
		clear(body)
		clear(payload[:])
		return nil, nil, emptyPayload, emptyHardware, 0, err
	}
	// The request's reader owns body until the caller finishes the POST and clears it.
	request.Header = headers
	return request, body, payload, hardware, dsid, nil
}
