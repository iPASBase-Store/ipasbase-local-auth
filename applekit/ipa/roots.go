package ipa

import (
	"crypto/x509"
	_ "embed"
	"fmt"
	"sync"

	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
)

//go:embed assets/certs/apple-root-g2.pem
var appleRootG2 []byte

//go:embed assets/certs/apple-root-g3.pem
var appleRootG3 []byte

var appleCodeSignRoots = sync.OnceValues(func() (*x509.CertPool, error) {
	base, err := httpx.AppleRootPool()
	if err != nil {
		return nil, err
	}
	pool := base.Clone()
	if !pool.AppendCertsFromPEM(appleRootG2) {
		return nil, fmt.Errorf("load embedded Apple Root CA G2")
	}
	if !pool.AppendCertsFromPEM(appleRootG3) {
		return nil, fmt.Errorf("load embedded Apple Root CA G3")
	}
	return pool, nil
})
