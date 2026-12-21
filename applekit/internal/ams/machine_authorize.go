package ams

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/kbsync"
)

// MachineAuthorizationParameters contains values supplied by the Store
// account and the virtual Mac. SecureToken is the account's AMS xToken.
type MachineAuthorizationParameters struct {
	Hardware      []byte
	Dsid          uint64
	MachineName   string
	SecureToken   string
	RefetchApps   bool
	NeedDiversity bool
}

// BuildMachineAuthorizationBody creates the XML plist sent to the bag's
// authorizeMachine endpoint. It performs no network request.
func BuildMachineAuthorizationBody(p MachineAuthorizationParameters) ([]byte, error) {
	body, payload, err := BuildMachineAuthorizationBodyWithPayload(p)
	clear(payload[:])
	return body, err
}

// BuildMachineAuthorizationBodyWithPayload creates the XML plist for
// authorizeMachine and also returns the 52-byte kbsync payload used for
// keybag import. Callers must clear the returned payload when finished.
func BuildMachineAuthorizationBodyWithPayload(p MachineAuthorizationParameters) ([]byte, [52]byte, error) {
	var empty [52]byte
	if len(p.Hardware) != 6 || p.Dsid == 0 || strings.TrimSpace(p.MachineName) == "" {
		return nil, empty, errors.New("machine authorization requires hardware, DSID, and machine name")
	}
	kb, payload, err := kbsync.DeriveMachineAuthorizeWithPayload(p.Hardware, p.Dsid)
	if err != nil {
		return nil, empty, fmt.Errorf("machine authorization kbsync: %w", err)
	}
	defer clear(kb)
	xToken := p.SecureToken
	if xToken == "" {
		xToken = "0"
	}
	needDiv := "0"
	if p.NeedDiversity {
		needDiv = "1"
	}
	fields := map[string]any{
		"kbsync":      base64.StdEncoding.EncodeToString(kb),
		"guid":        strings.ToUpper(hex.EncodeToString(p.Hardware)),
		"machineName": p.MachineName,
		"ownerDsid":   p.Dsid,
		"needDiv":     needDiv,
		"xToken":      xToken,
	}
	if p.RefetchApps {
		fields["reason"] = "refetchApps"
	}
	body, err := plist.Marshal(fields, plist.XMLFormat)
	if err != nil {
		clear(payload[:])
		return nil, empty, err
	}
	return body, payload, nil
}
