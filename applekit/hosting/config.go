// Package hosting discovers installation hosts, builds OTA manifests and links,
// and creates self-signed TLS configurations for local manifest servers.
package hosting

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/hyperion-cs/appleseum/applekit/ipa"
)

const (
	Auto    Resolver = "auto"
	Bonjour Resolver = "bonjour"
	Webrtc  Resolver = "webrtc"
	Nip     Resolver = "nip"
)

// Resolver selects the hostname used for same-device installation.
// Auto uses BonjourName when available, then Safari WebRTC, then Nip;
// its zero value selects Bonjour.
type Resolver string

func (r Resolver) MarshalText() ([]byte, error) { return []byte(r), nil }

// UnmarshalText accepts only the known resolvers, so configuration can be read directly into one.
func (r *Resolver) UnmarshalText(text []byte) error {
	switch value := Resolver(text); value {
	case Auto, Bonjour, Webrtc, Nip:
		*r = value
		return nil
	}
	return fmt.Errorf("resolver must be %s, %s, %s or %s", Auto, Bonjour, Webrtc, Nip)
}

// ValidateWebrtcHost reports whether host is a canonical lowercase <uuid>.local name.
func ValidateWebrtcHost(host string) (string, bool) {
	normalized, err := NormalizeHost(host)
	if err != nil {
		return "", false
	}
	id, ok := strings.CutSuffix(normalized, ".local")
	if !ok || len(id) != 36 {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return "", false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return normalized, true
}

// Config describes caller-owned HTTP endpoints without depending on its server.
// Ish enables same-device installation compatibility for iSH on iOS/iPadOS.
// RemoteHost is a LAN-reachable host (e.g. appleseum.local or a single LAN IP)
// substituted when a non-iSH local request arrives over loopback.
type Config struct {
	Ish, Public            bool
	Resolver               Resolver
	BonjourName            string
	RemoteHost             string
	LocalHosts             []string
	HttpPort, ManifestPort string
}

// Request contains transport facts, not forwarded HTTP headers.
type Request struct {
	Host              string
	ClientIp, LocalIp net.IP
}

// App describes an app and its caller-owned path, without constructing URLs.
type App struct {
	Metadata ipa.Metadata
	Path     string
	IconPath string
}

// Hosts returns the exact names required by the HTTP allowlist and TLS certificate.
// It neither resolves DNS nor changes the caller's host inventory.
func (h Config) Hosts() []string {
	hosts := slices.Clone(h.LocalHosts)
	if h.Ish && !h.Public {
		if h.BonjourName != "" && !slices.Contains(hosts, h.BonjourName) {
			hosts = append(hosts, h.BonjourName)
		}
		if h.NipFallbackAllowed() {
			for _, own := range h.LocalHosts {
				if alias := nipHost(net.ParseIP(own)); alias != "" && !slices.Contains(hosts, alias) {
					hosts = append(hosts, alias)
				}
			}
		}
	}
	return hosts
}

// WebrtcEnabled reports whether Safari WebRTC .local resolution is enabled for this config.
func (h Config) WebrtcEnabled() bool {
	return h.Ish && !h.Public && (h.Resolver == Webrtc || (h.Resolver == Auto && h.BonjourName == ""))
}

// NipFallbackAllowed reports whether nip.io aliases may be used for same-device installation.
func (h Config) NipFallbackAllowed() bool {
	return h.Ish && !h.Public && (h.Resolver == Nip || (h.Resolver == Auto && h.BonjourName == ""))
}

// SameDevice reports whether r originates from this device itself.
func (h Config) SameDevice(r Request) bool {
	if r.ClientIp == nil || r.LocalIp == nil {
		return false
	}
	return r.ClientIp.IsLoopback() || r.ClientIp.Equal(r.LocalIp) || slices.ContainsFunc(h.LocalHosts, func(own string) bool {
		return r.ClientIp.Equal(net.ParseIP(own))
	})
}

// sameDeviceHost is the name iOS uses to reach this server on the same device
// through the local address: the Bonjour name, or that address's nip.io alias.
func (h Config) sameDeviceHost(local net.IP) string {
	switch {
	case h.Resolver == Webrtc:
		return ""
	case h.NipFallbackAllowed():
		return nipHost(local)
	default:
		return h.BonjourName
	}
}

// ManifestOnlyHost identifies normalized names reserved for local HTTPS manifests.
// Callers must still check their host allowlist before accepting these names.
func (h Config) ManifestOnlyHost(host string) bool {
	if h.Public {
		return false
	}
	if host == "nip.io" || strings.HasSuffix(host, ".nip.io") {
		return true
	}
	if h.WebrtcEnabled() {
		_, ok := ValidateWebrtcHost(host)
		return ok
	}
	return false
}

// InstallUrl returns an install link for the manifest at the supplied path.
func (h Config) InstallUrl(r Request, manifestPath string) string {
	return InstallUrl(h.url(r, true, manifestPath))
}

// InstallUrlForHost returns an install link using an explicit manifest hostname.
func (h Config) InstallUrlForHost(r Request, manifestPath, host string) string {
	if host == "" {
		return h.InstallUrl(r, manifestPath)
	}
	path, query, _ := strings.Cut(manifestPath, "?")
	return InstallUrl((&url.URL{
		Scheme:   "https",
		Host:     net.JoinHostPort(host, h.ManifestPort),
		Path:     path,
		RawQuery: query,
	}).String())
}

// RemoteInstallUrl returns an install link reachable from another device, or
// false when a local manifest URL still points to a loopback address.
func (h Config) RemoteInstallUrl(r Request, manifestPath string) (string, bool) {
	manifestUrl := h.url(r, true, manifestPath)
	if !h.Public {
		u, err := url.Parse(manifestUrl)
		if err != nil || u.Hostname() == "" || isLoopbackHost(u.Hostname()) {
			return "", false
		}
	}
	return InstallUrl(manifestUrl), true
}

// Manifest returns the manifest with ready-to-use package URLs.
func (h Config) Manifest(r Request, apps []App) ([]byte, error) {
	items := make([]ManifestItem, len(apps))
	for i, app := range apps {
		var iconUrl string
		if app.IconPath != "" {
			iconUrl = h.url(r, false, app.IconPath)
		}
		items[i] = ManifestItem{Metadata: app.Metadata, Url: h.url(r, false, app.Path), IconUrl: iconUrl}
	}
	return Manifest(items)
}

func (h Config) url(r Request, manifest bool, path string) string {
	// A path may carry a query, such as the trace id of an installation attempt.
	path, query, _ := strings.Cut(path, "?")
	if h.Public {
		return (&url.URL{Scheme: "https", Host: r.Host, Path: path, RawQuery: query}).String()
	}
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	scheme, port := "http", h.HttpPort
	if manifest {
		scheme, port = "https", h.ManifestPort
	}
	if manifest && !h.Public && !h.Ish && isLoopbackHost(host) && h.RemoteHost != "" && slices.Contains(h.Hosts(), h.RemoteHost) {
		host = h.RemoteHost
	}
	if h.Ish {
		// A nip.io alias reached the manifest through outside DNS; the IPA itself
		// is fetched from the address it stands for.
		if ip := h.nipAddress(host); ip != nil {
			host = ip.String()
		}
		if !manifest && h.SameDevice(r) {
			if slices.Contains(h.LocalHosts, "127.0.0.1") {
				host = "127.0.0.1"
			} else if r.LocalIp != nil && !r.LocalIp.IsUnspecified() {
				host = r.LocalIp.String()
			}
		}
		if manifest && h.SameDevice(r) {
			alias := h.sameDeviceHost(r.LocalIp)
			// Never emit a name absent from the allowlist and TLS inventory.
			if alias != "" && slices.Contains(h.Hosts(), alias) {
				host = alias
			}
		}
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: path, RawQuery: query}).String()
}

// nipAddress is the local address that host, a nip.io alias, stands for.
func (h Config) nipAddress(host string) net.IP {
	if !h.NipFallbackAllowed() {
		return nil
	}
	host = strings.TrimSuffix(host, ".")
	for _, own := range h.LocalHosts {
		ip := net.ParseIP(own)
		if alias := nipHost(ip); alias != "" && strings.EqualFold(host, alias) {
			return ip
		}
	}
	return nil
}

func nipHost(ip net.IP) string {
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return hex.EncodeToString(v4) + ".nip.io"
	}
	if ip.To16() == nil {
		return ""
	}
	return "ipv6-" + strings.ReplaceAll(ip.String(), ":", "-") + ".nip.io"
}

func isLoopbackHost(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}
