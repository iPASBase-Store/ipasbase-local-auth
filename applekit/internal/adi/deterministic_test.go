package adi

import (
	"bytes"
	"io/fs"
	"os"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/cryptoutil"
	"github.com/hyperion-cs/appleseum/applekit/internal/mt19937"
)

var provisioningSeed = cryptoutil.ReadAsset[struct {
	mt19937.SeedParameters
	MaskByte byte
}](os.DirFS(".").(fs.ReadFileFS), "testdata/provisioning-seed.bin")

var provisioningRandomStart = func() mt19937.Generator {
	r := provisioningSeed.NewGenerator()
	for range 32 {
		r.Next()
	}
	return r
}()

var provisioningRandomMask = bytes.Repeat([]byte{provisioningSeed.MaskByte}, 256)

func executeProvisioningStartDeterministic(environmentId int64, spim []byte, hostUuid [16]byte, at time.Time) ([]byte, provisioningSession, error) {
	rng := provisioningRandomStart
	call := 0
	fill := func(dst []byte) error {
		call++
		if call == 5 {
			rng.Next() // Native local session number; it never goes on the wire.
		}
		rng.FillNonzero(dst, provisioningRandomMask)
		return nil
	}
	return executeProvisioningStartWith(environmentId, spim, hostUuid, at, fill)
}

func beginIdmsDeterministic(hostUuid [16]byte, spim []byte, at time.Time) (*IdmsProvisioning, error) {
	cpim, session, err := executeProvisioningStartDeterministic(-2, spim, hostUuid, at)
	if err != nil {
		return nil, err
	}
	return &IdmsProvisioning{provisioningExchange{cpim: cpim, session: session}}, nil
}

func (a *Amd) beginAmdDeterministic(spim []byte, at time.Time) (AmdProvisioningSession, error) {
	return a.beginAmd(spim, at, executeProvisioningStartDeterministic)
}
