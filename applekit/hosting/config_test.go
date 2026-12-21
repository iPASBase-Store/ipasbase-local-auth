package hosting_test

import (
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit/hosting"
	"github.com/hyperion-cs/appleseum/applekit/ipa"
	"howett.net/plist"
)

func TestHostingInstallationAddresses(t *testing.T) {
	hosts := []string{"localhost", "127.0.0.1", "192.168.50.10", "::1"}
	for _, test := range []struct {
		name, host, peer, local, want string
		ordinary, public              bool
	}{
		{name: "loopback", host: "127.0.0.1", peer: "127.0.0.1", local: "127.0.0.1", want: "7f000001.nip.io"},
		{name: "localhost", host: "localhost", peer: "127.0.0.1", local: "127.0.0.1", want: "7f000001.nip.io"},
		{name: "same LAN address", host: "192.168.50.10", peer: "192.168.50.10", local: "192.168.50.10", want: "c0a8320a.nip.io"},
		{name: "another phone", host: "192.168.50.10", peer: "192.168.50.11", local: "192.168.50.10", want: "192.168.50.10"},
		{name: "another phone using alias", host: "c0a8320a.nip.io", peer: "192.168.50.11", local: "192.168.50.10", want: "192.168.50.10"},
		{name: "other own interface", host: "127.0.0.1", peer: "192.168.50.10", local: "127.0.0.1", want: "7f000001.nip.io"},
		{name: "IPv4 mapped IPv6", host: "192.168.50.10", peer: "::ffff:192.168.50.10", local: "192.168.50.10", want: "c0a8320a.nip.io"},
		{name: "IPv6 loopback", host: "[::1]", peer: "::1", local: "::1", want: "ipv6---1.nip.io"},
		{name: "ordinary platform", host: "127.0.0.1", peer: "127.0.0.1", local: "127.0.0.1", want: "127.0.0.1", ordinary: true},
		{name: "public", host: "apps.example.test", peer: "127.0.0.1", local: "127.0.0.1", want: "apps.example.test", public: true, ordinary: true},
		{name: "unknown local address", host: "192.168.50.20", peer: "192.168.50.20", local: "192.168.50.20", want: "192.168.50.20"},
		{name: "missing local address", host: "127.0.0.1", peer: "127.0.0.1", want: "127.0.0.1"},
		{name: "invalid peer", host: "127.0.0.1", peer: "invalid", local: "127.0.0.1", want: "127.0.0.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := hosting.Config{Resolver: hosting.Nip, Ish: !test.ordinary, Public: test.public, LocalHosts: hosts, HttpPort: "8080", ManifestPort: "8443"}
			link, err := url.Parse(config.InstallUrl(hosting.Request{Host: test.host + ":8080", ClientIp: net.ParseIP(test.peer), LocalIp: net.ParseIP(test.local)}, "/manifests/hosting.plist"))
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := url.Parse(link.Query().Get("url"))
			if err != nil {
				t.Fatal(err)
			}
			port := "8443"
			if test.public {
				port = "8080"
			}
			if manifest.Scheme != "https" || manifest.Host != net.JoinHostPort(test.want, port) {
				t.Fatalf("unexpected manifest address: %s", manifest)
			}
		})
	}
}

func TestHostingManifestKeepsNumericHttpPackage(t *testing.T) {
	for _, test := range []struct{ host, want string }{
		{"7f000001.nip.io", "127.0.0.1"},
		{"C0A8320A.NIP.IO.", "192.168.50.10"},
		{"192.168.50.10", "192.168.50.10"},
		{"ipv6---1.nip.io", "::1"},
	} {
		t.Run(test.host, func(t *testing.T) {
			h := hosting.Config{Resolver: hosting.Nip, Ish: true, LocalHosts: []string{"127.0.0.1", "192.168.50.10", "::1"}, HttpPort: "8081", ManifestPort: "8444"}
			apps := []hosting.App{{Metadata: ipa.Metadata{Bundle: "test.example.app", Version: "1"}, Path: "/files/app.ipa", IconPath: "/files/app.png"}}
			body, err := h.Manifest(hosting.Request{Host: net.JoinHostPort(test.host, "8444")}, apps)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Items []struct {
					Assets []struct {
						Kind string `plist:"kind"`
						Url  string `plist:"url"`
					} `plist:"assets"`
				} `plist:"items"`
			}
			if _, err := plist.Unmarshal(body, &doc); err != nil || len(doc.Items) != 1 || len(doc.Items[0].Assets) != 3 {
				t.Fatalf("manifest parse: %v", err)
			}
			wantPkg := "http://" + net.JoinHostPort(test.want, "8081") + "/files/app.ipa"
			wantIcon := "http://" + net.JoinHostPort(test.want, "8081") + "/files/app.png"
			if got := doc.Items[0].Assets[0].Url; got != wantPkg {
				t.Fatalf("got %s; want %s", got, wantPkg)
			}
			if doc.Items[0].Assets[1].Kind != "display-image" || doc.Items[0].Assets[1].Url != wantIcon ||
				doc.Items[0].Assets[2].Kind != "full-size-image" || doc.Items[0].Assets[2].Url != wantIcon {
				t.Fatalf("unexpected icon assets: %+v", doc.Items[0].Assets)
			}
		})
	}
}

func TestHostingHostsInventory(t *testing.T) {
	for _, test := range []struct {
		name        string
		ish, public bool
	}{{"ordinary", false, false}, {"ish", true, false}, {"public", false, true}} {
		t.Run(test.name, func(t *testing.T) {
			base := []string{"localhost", "127.0.0.1", "::1", "0.0.0.0", "192.168.50.10", "127.0.0.1"}
			before := append([]string(nil), base...)
			h := hosting.Config{Resolver: hosting.Nip, Ish: test.ish, Public: test.public, LocalHosts: base}
			want := append([]string(nil), base...)
			if test.ish {
				want = append(want, "7f000001.nip.io", "ipv6---1.nip.io", "c0a8320a.nip.io")
			}
			got := h.Hosts()
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(base, before) {
				t.Fatalf("host inventory: %v", got)
			}
			got[0] = "changed.example.test"
			if !reflect.DeepEqual(base, before) {
				t.Fatal("returned hosts alias the input")
			}
		})
	}
}

func TestHostingManifestOnlyHosts(t *testing.T) {
	for _, test := range []struct {
		host string
		want bool
	}{
		{"7f000001.nip.io", true},
		{"ipv6---1.nip.io", true},
		{"nip.io", true},
		{"localhost", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"7f000001.nip.io.attacker.example.test", false},
		{"notnip.io", false},
	} {
		if got := (hosting.Config{Resolver: hosting.Nip, Ish: true}).ManifestOnlyHost(test.host); got != test.want {
			t.Errorf("local host %s: got %t, want %t", test.host, got, test.want)
		}
		if (hosting.Config{Public: true}).ManifestOnlyHost(test.host) {
			t.Errorf("local alias policy applied to public host %s", test.host)
		}
	}
}

func TestHostingPublicManifest(t *testing.T) {
	h := hosting.Config{Public: true, HttpPort: "8080", ManifestPort: "8443"}
	body, err := h.Manifest(hosting.Request{Host: "apps.example.test:9443"}, []hosting.App{{Metadata: ipa.Metadata{Bundle: "test.example.app", Version: "1"}, Path: "/files/a b.ipa", IconPath: "/files/a b.png"}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Items []struct {
			Assets []struct {
				Url string `plist:"url"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	if _, err := plist.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Items[0].Assets) != 3 {
		t.Fatalf("assets = %+v, want 3 entries", doc.Items[0].Assets)
	}
	if got := doc.Items[0].Assets[0].Url; got != "https://apps.example.test:9443/files/a%20b.ipa" {
		t.Fatal(got)
	}
	if got := doc.Items[0].Assets[1].Url; got != "https://apps.example.test:9443/files/a%20b.png" {
		t.Fatal(got)
	}
	if got := doc.Items[0].Assets[2].Url; got != "https://apps.example.test:9443/files/a%20b.png" {
		t.Fatal(got)
	}
}

func TestHostingPreservesTraceQuery(t *testing.T) {
	for _, public := range []bool{false, true} {
		h := hosting.Config{Public: public, HttpPort: "8080", ManifestPort: "8443"}
		request := hosting.Request{Host: "localhost:8080"}
		install, err := url.Parse(h.InstallUrl(request, "/manifests/hosting.plist?trace_id=abc1234"))
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := url.Parse(install.Query().Get("url"))
		if err != nil || manifest.Path != "/manifests/hosting.plist" || manifest.Query().Get("trace_id") != "abc1234" {
			t.Fatalf("manifest URL: %v %v", manifest, err)
		}
		body, err := h.Manifest(request, []hosting.App{{Metadata: ipa.Metadata{Bundle: "test.app", Version: "1"}, Path: "/packages/hosting/file.ipa?trace_id=abc1234"}})
		if err != nil {
			t.Fatal(err)
		}
		asset, err := url.Parse(firstManifestAssetUrl(t, body))
		if err != nil || asset.Path != "/packages/hosting/file.ipa" || asset.Query().Get("trace_id") != "abc1234" {
			t.Fatalf("package URL: %v %v", asset, err)
		}
	}
}

func TestBonjourInstallationAddresses(t *testing.T) {
	config := hosting.Config{Ish: true, BonjourName: "phone-example.local", LocalHosts: []string{"localhost", "127.0.0.1", "192.168.50.10", "::1"}, HttpPort: "8080", ManifestPort: "8443"}
	for _, test := range []struct {
		name, peer, local, want string
	}{
		{name: "same device IPv4", peer: "127.0.0.1", local: "127.0.0.1", want: "phone-example.local"},
		{name: "same device IPv6", peer: "::1", local: "::1", want: "phone-example.local"},
		{name: "same device LAN", peer: "192.168.50.10", local: "192.168.50.10", want: "phone-example.local"},
		{name: "other device", peer: "192.168.50.11", local: "192.168.50.10", want: "192.168.50.10"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := hosting.Request{Host: "192.168.50.10:8080", ClientIp: net.ParseIP(test.peer), LocalIp: net.ParseIP(test.local)}
			link, _ := url.Parse(config.InstallUrl(request, "/manifests/hosting.plist"))
			manifest, _ := url.Parse(link.Query().Get("url"))
			if manifest.Hostname() != test.want || config.RequiresManifestHostCheck(request) {
				t.Fatalf("Bonjour link = %s; unexpected external DNS check", manifest)
			}
		})
	}
	for _, host := range config.Hosts() {
		if strings.HasSuffix(host, ".nip.io") {
			t.Fatalf("unexpected nip hostname %s", host)
		}
	}
	if !slices.Contains(config.Hosts(), config.BonjourName) || config.ManifestOnlyHost(config.BonjourName) {
		t.Fatal("Bonjour must be available to HTTP and HTTPS")
	}
}

func TestRemoteHostSubstitutionAndReachability(t *testing.T) {
	baseHosts := []string{"localhost", "127.0.0.1", "192.168.50.10", "::1", "appleseum.local"}
	config := hosting.Config{
		RemoteHost:   "appleseum.local",
		LocalHosts:   baseHosts,
		HttpPort:     "8080",
		ManifestPort: "8443",
	}
	for _, host := range []string{"localhost:8080", "127.0.0.1:8080", "[::1]:8080"} {
		t.Run("loopback/"+host, func(t *testing.T) {
			req := hosting.Request{Host: host}
			directRaw := config.InstallUrl(req, "/manifests/hosting.plist")
			direct, err := url.Parse(directRaw)
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := url.Parse(direct.Query().Get("url"))
			if err != nil || manifest.Host != "appleseum.local:8443" {
				t.Fatalf("InstallUrl manifest = %v (%v), want appleseum.local:8443", manifest, err)
			}
			remote, ok := config.RemoteInstallUrl(req, "/manifests/hosting.plist")
			if !ok || remote != directRaw {
				t.Fatalf("RemoteInstallUrl = (%q, %t), want (%q, true)", remote, ok, directRaw)
			}
		})
	}

	t.Run("remote host must be in allowlist", func(t *testing.T) {
		unlisted := hosting.Config{
			RemoteHost:   "unlisted.local",
			LocalHosts:   []string{"localhost", "127.0.0.1", "::1"},
			HttpPort:     "8080",
			ManifestPort: "8443",
		}
		req := hosting.Request{Host: "localhost:8080"}
		direct, _ := url.Parse(unlisted.InstallUrl(req, "/manifests/hosting.plist"))
		manifest, _ := url.Parse(direct.Query().Get("url"))
		if manifest.Hostname() != "localhost" {
			t.Fatalf("unexpected substitution for unlisted RemoteHost: %s", manifest)
		}
		if remote, ok := unlisted.RemoteInstallUrl(req, "/manifests/hosting.plist"); ok || remote != "" {
			t.Fatalf("RemoteInstallUrl = (%q, %t), want (\"\", false)", remote, ok)
		}
	})

	t.Run("empty remote host keeps loopback unavailable for QR", func(t *testing.T) {
		noRemote := hosting.Config{
			LocalHosts:   []string{"localhost", "127.0.0.1", "::1"},
			HttpPort:     "8080",
			ManifestPort: "8443",
		}
		req := hosting.Request{Host: "127.0.0.1:8080"}
		if remote, ok := noRemote.RemoteInstallUrl(req, "/manifests/hosting.plist"); ok || remote != "" {
			t.Fatalf("RemoteInstallUrl = (%q, %t), want (\"\", false)", remote, ok)
		}
	})

	t.Run("non-loopback request preserves its own host", func(t *testing.T) {
		for _, host := range []string{"192.168.50.10:8080", "appleseum.local:8080"} {
			req := hosting.Request{Host: host}
			remote, ok := config.RemoteInstallUrl(req, "/manifests/hosting.plist")
			if !ok {
				t.Fatalf("RemoteInstallUrl(%q) returned false", host)
			}
			link, _ := url.Parse(remote)
			manifest, _ := url.Parse(link.Query().Get("url"))
			expectedHost, _, _ := net.SplitHostPort(host)
			if manifest.Host != net.JoinHostPort(expectedHost, "8443") {
				t.Fatalf("manifest host = %s, want %s:8443", manifest.Host, expectedHost)
			}
		}
	})

	t.Run("public mode keeps request host", func(t *testing.T) {
		pub := hosting.Config{Public: true, RemoteHost: "appleseum.local", HttpPort: "8080", ManifestPort: "8443"}
		remote, ok := pub.RemoteInstallUrl(hosting.Request{Host: "apps.example.test"}, "/manifests/hosting.plist")
		if !ok {
			t.Fatal("expected ok in public mode")
		}
		link, _ := url.Parse(remote)
		manifest, _ := url.Parse(link.Query().Get("url"))
		if manifest.String() != "https://apps.example.test/manifests/hosting.plist" {
			t.Fatalf("manifest = %s", manifest)
		}
	})

	t.Run("iSH keeps its own resolver behavior", func(t *testing.T) {
		ishCfg := hosting.Config{
			Ish:          true,
			Resolver:     hosting.Nip,
			RemoteHost:   "appleseum.local",
			LocalHosts:   baseHosts,
			HttpPort:     "8080",
			ManifestPort: "8443",
		}
		req := hosting.Request{Host: "127.0.0.1:8080", ClientIp: net.ParseIP("127.0.0.1"), LocalIp: net.ParseIP("127.0.0.1")}
		link, _ := url.Parse(ishCfg.InstallUrl(req, "/manifests/hosting.plist"))
		manifest, _ := url.Parse(link.Query().Get("url"))
		if manifest.Hostname() != "7f000001.nip.io" {
			t.Fatalf("iSH manifest host = %s, want 7f000001.nip.io", manifest.Hostname())
		}
	})
}

func TestResolverUnmarshalText(t *testing.T) {
	for _, want := range []hosting.Resolver{hosting.Auto, hosting.Bonjour, hosting.Webrtc, hosting.Nip} {
		var r hosting.Resolver
		if err := r.UnmarshalText([]byte(want)); err != nil || r != want {
			t.Fatalf("UnmarshalText(%q) = (%q, %v)", want, r, err)
		}
	}
	for _, bad := range []string{"", "other", "AUTO"} {
		var r hosting.Resolver
		if err := r.UnmarshalText([]byte(bad)); err == nil {
			t.Fatalf("UnmarshalText(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestAutoResolver(t *testing.T) {
	localHosts := []string{"localhost", "127.0.0.1", "192.168.50.10", "::1"}

	t.Run("uses Bonjour when available", func(t *testing.T) {
		cfg := hosting.Config{
			Ish:          true,
			Resolver:     hosting.Auto,
			BonjourName:  "phone-example.local",
			LocalHosts:   localHosts,
			HttpPort:     "8080",
			ManifestPort: "8443",
		}
		for _, host := range cfg.Hosts() {
			if strings.HasSuffix(host, ".nip.io") {
				t.Fatalf("unexpected nip.io host when Bonjour is available: %s", host)
			}
		}
		sameReq := hosting.Request{Host: "127.0.0.1:8080", ClientIp: net.ParseIP("127.0.0.1"), LocalIp: net.ParseIP("127.0.0.1")}
		link, _ := url.Parse(cfg.InstallUrl(sameReq, "/manifests/hosting.plist"))
		manifest, _ := url.Parse(link.Query().Get("url"))
		if manifest.Hostname() != "phone-example.local" || cfg.RequiresManifestHostCheck(sameReq) {
			t.Fatalf("auto with Bonjour = %s, check=%t", manifest, cfg.RequiresManifestHostCheck(sameReq))
		}
		otherReq := hosting.Request{Host: "192.168.50.10:8080", ClientIp: net.ParseIP("192.168.50.11"), LocalIp: net.ParseIP("192.168.50.10")}
		otherLink, _ := url.Parse(cfg.InstallUrl(otherReq, "/manifests/hosting.plist"))
		otherManifest, _ := url.Parse(otherLink.Query().Get("url"))
		if otherManifest.Hostname() != "192.168.50.10" {
			t.Fatalf("other device host = %s, want 192.168.50.10", otherManifest.Hostname())
		}
	})

	t.Run("falls back to nip when Bonjour is empty", func(t *testing.T) {
		cfg := hosting.Config{
			Ish:          true,
			Resolver:     hosting.Auto,
			LocalHosts:   localHosts,
			HttpPort:     "8080",
			ManifestPort: "8443",
		}
		if !slices.Contains(cfg.Hosts(), "7f000001.nip.io") {
			t.Fatalf("missing nip.io alias in Hosts(): %v", cfg.Hosts())
		}
		sameReq := hosting.Request{Host: "127.0.0.1:8080", ClientIp: net.ParseIP("127.0.0.1"), LocalIp: net.ParseIP("127.0.0.1")}
		link, _ := url.Parse(cfg.InstallUrl(sameReq, "/manifests/hosting.plist"))
		manifest, _ := url.Parse(link.Query().Get("url"))
		if manifest.Hostname() != "7f000001.nip.io" || !cfg.RequiresManifestHostCheck(sameReq) {
			t.Fatalf("auto fallback = %s, check=%t", manifest, cfg.RequiresManifestHostCheck(sameReq))
		}
		body, err := cfg.Manifest(hosting.Request{Host: "7f000001.nip.io:8443", ClientIp: net.ParseIP("127.0.0.1"), LocalIp: net.ParseIP("127.0.0.1")}, []hosting.App{{
			Metadata: ipa.Metadata{Bundle: "test.example.app", Name: "Test", Version: "1.0"},
			Path:     "/packages/hosting/app.ipa",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if got := firstManifestAssetUrl(t, body); got != "http://127.0.0.1:8080/packages/hosting/app.ipa" {
			t.Fatalf("IPA URL = %q, want numeric HTTP endpoint", got)
		}
		otherReq := hosting.Request{Host: "192.168.50.10:8080", ClientIp: net.ParseIP("192.168.50.11"), LocalIp: net.ParseIP("192.168.50.10")}
		otherLink, _ := url.Parse(cfg.InstallUrl(otherReq, "/manifests/hosting.plist"))
		otherManifest, _ := url.Parse(otherLink.Query().Get("url"))
		if otherManifest.Hostname() != "192.168.50.10" || cfg.RequiresManifestHostCheck(otherReq) {
			t.Fatalf("other device host = %s, check=%t", otherManifest, cfg.RequiresManifestHostCheck(otherReq))
		}
	})
}

func firstManifestAssetUrl(t *testing.T, body []byte) string {
	t.Helper()
	var doc struct {
		Items []struct {
			Assets []struct {
				Url string `plist:"url"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	if _, err := plist.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Items) == 0 || len(doc.Items[0].Assets) == 0 {
		t.Fatalf("manifest missing asset URL: %s", body)
	}
	return doc.Items[0].Assets[0].Url
}

func TestWebrtcResolverAndSameDevicePackageHost(t *testing.T) {
	const validHost = "12345678-1234-4123-8123-123456789abc.local"
	for _, tc := range []struct {
		raw, want string
		ok        bool
	}{
		{validHost, validHost, true},
		{strings.ToUpper(validHost) + ".", validHost, true},
		{"other.local", "", false},
		{"12345678-1234-4123-8123-123456789abg.local", "", false},
		{"12345678123441238123123456789abc.local", "", false},
		{validHost + ".example.test", "", false},
		{"7f000001.nip.io", "", false},
	} {
		got, ok := hosting.ValidateWebrtcHost(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ValidateWebrtcHost(%q) = (%q, %t), want (%q, %t)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}

	localHosts := []string{"localhost", "127.0.0.1", "192.168.50.10", "::1"}
	webrtcCfg := hosting.Config{
		Ish:          true,
		Resolver:     hosting.Webrtc,
		BonjourName:  "phone-example.local",
		LocalHosts:   localHosts,
		HttpPort:     "8080",
		ManifestPort: "8443",
	}
	if !webrtcCfg.WebrtcEnabled() || webrtcCfg.NipFallbackAllowed() {
		t.Fatalf("unexpected WebRTC capabilities: webrtc=%t nip=%t", webrtcCfg.WebrtcEnabled(), webrtcCfg.NipFallbackAllowed())
	}
	if !slices.Contains(webrtcCfg.Hosts(), "phone-example.local") {
		t.Fatalf("strict WebRTC Hosts() should keep Bonjour web UI host: %v", webrtcCfg.Hosts())
	}
	for _, host := range webrtcCfg.Hosts() {
		if strings.HasSuffix(host, ".nip.io") {
			t.Fatalf("strict WebRTC Hosts() should omit nip.io: %v", webrtcCfg.Hosts())
		}
	}
	nipCfg := hosting.Config{
		Ish:          true,
		Resolver:     hosting.Nip,
		BonjourName:  "phone-example.local",
		LocalHosts:   localHosts,
		HttpPort:     "8080",
		ManifestPort: "8443",
	}
	if !slices.Contains(nipCfg.Hosts(), "phone-example.local") {
		t.Fatalf("strict Nip Hosts() should keep Bonjour web UI host: %v", nipCfg.Hosts())
	}
	nipInstall, _ := url.Parse(nipCfg.InstallUrl(hosting.Request{Host: "phone-example.local:8080", ClientIp: net.ParseIP("192.168.50.10"), LocalIp: net.ParseIP("192.168.50.10")}, "/manifests/hosting.plist"))
	if manifest, _ := url.Parse(nipInstall.Query().Get("url")); manifest.Host != "c0a8320a.nip.io:8443" {
		t.Fatalf("Nip InstallUrl over Bonjour UI host = %s, want c0a8320a.nip.io:8443", manifest.Host)
	}
	if !webrtcCfg.ManifestOnlyHost(validHost) || webrtcCfg.ManifestOnlyHost("other.local") {
		t.Fatal("ManifestOnlyHost did not restrict WebRTC hosts to canonical <uuid>.local")
	}

	autoEmpty := hosting.Config{
		Ish:          true,
		Resolver:     hosting.Auto,
		LocalHosts:   localHosts,
		HttpPort:     "8080",
		ManifestPort: "8443",
	}
	if !autoEmpty.WebrtcEnabled() || !autoEmpty.NipFallbackAllowed() {
		t.Fatal("auto without Bonjour must enable WebRTC and retain nip.io fallback")
	}
	if !slices.Contains(autoEmpty.Hosts(), "7f000001.nip.io") || !autoEmpty.ManifestOnlyHost(validHost) {
		t.Fatal("auto without Bonjour must allow both nip.io and WebRTC hosts")
	}

	sameReq := hosting.Request{Host: "192.168.50.10:8080", ClientIp: net.ParseIP("192.168.50.10"), LocalIp: net.ParseIP("192.168.50.10")}
	otherReq := hosting.Request{Host: "192.168.50.10:8080", ClientIp: net.ParseIP("192.168.50.11"), LocalIp: net.ParseIP("192.168.50.10")}
	link, _ := url.Parse(webrtcCfg.InstallUrlForHost(sameReq, "/manifests/hosting.plist?trace_id=abc1234", validHost))
	manifestUrl, _ := url.Parse(link.Query().Get("url"))
	if manifestUrl.Scheme != "https" || manifestUrl.Host != validHost+":8443" || manifestUrl.Query().Get("trace_id") != "abc1234" {
		t.Fatalf("InstallUrlForHost = %s", manifestUrl)
	}

	apps := []hosting.App{{Metadata: ipa.Metadata{Bundle: "test.example.app", Version: "1"}, Path: "/packages/h/app.ipa", IconPath: "/packages/h/app.png"}}
	for _, tc := range []struct {
		name string
		cfg  hosting.Config
		host string
	}{
		{"bonjour", hosting.Config{Ish: true, Resolver: hosting.Bonjour, BonjourName: "phone-example.local", LocalHosts: localHosts, HttpPort: "8080", ManifestPort: "8443"}, "phone-example.local:8443"},
		{"webrtc", webrtcCfg, validHost + ":8443"},
		{"nip", hosting.Config{Ish: true, Resolver: hosting.Nip, LocalHosts: localHosts, HttpPort: "8080", ManifestPort: "8443"}, "c0a8320a.nip.io:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := sameReq
			req.Host = tc.host
			body, err := tc.cfg.Manifest(req, apps)
			if err != nil {
				t.Fatal(err)
			}
			if got := firstManifestAssetUrl(t, body); got != "http://127.0.0.1:8080/packages/h/app.ipa" {
				t.Fatalf("same-device %s IPA URL = %q, want 127.0.0.1", tc.name, got)
			}
			other := otherReq
			otherBody, err := tc.cfg.Manifest(other, apps)
			if err != nil {
				t.Fatal(err)
			}
			if got := firstManifestAssetUrl(t, otherBody); got != "http://192.168.50.10:8080/packages/h/app.ipa" {
				t.Fatalf("other-device %s IPA URL = %q, want 192.168.50.10", tc.name, got)
			}
		})
	}
}
