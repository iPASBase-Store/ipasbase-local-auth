package storekit

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit/internal/ams"
	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
)

func macAppDispatchBackend(t *testing.T, steps ...applebackemu.Step) (*Session, *applebackemu.Server) {
	t.Helper()
	account := downloadAccount()
	account.Pod = "42"
	s, backend := downloadBackend(t, applebackemu.InMemory, account, fixtureDispatchUrl, steps...)
	return s, backend
}

func probeDispatchStep(t *testing.T, id int64, response applebackemu.Response) applebackemu.Step {
	t.Helper()
	account := downloadAccount()
	account.Pod = "42"
	return dispatchStep(t, account, fixtureDispatchUrl, id, "", "", response)
}

func TestCatalogClassifiesActiveAndDelistedMacApps(t *testing.T) {
	const history = `{"purchases":[{"orderId":"o1","lineItems":[` +
		`{"adamId":"6504287215","kind":"MacApp","nameForDisplay":"Happ - Proxy Utility","purchaseDate":"15 Mar 2026 14:16","artworkUrl":"https://is1-ssl.mzstatic.com/happ/{w}x{h}.{f}"},` +
		`{"adamId":"1037126344","kind":"MacApp","nameForDisplay":"Apple Configurator","purchaseDate":"10 Jan 2023 09:00"},` +
		`{"adamId":"6746188973","kind":"MacApp","nameForDisplay":"Happ - Proxy Utility Plus","purchaseDate":"24 Oct 2025 12:26","artworkUrl":"https://is1-ssl.mzstatic.com/plus/{w}x{h}.{f}"},` +
		`{"adamId":"1590273176","kind":"MacApp","nameForDisplay":"Delisted Mac Tool","purchaseDate":"05 May 2022 10:00"},` +
		`{"adamId":"9999999001","kind":"MacApp","nameForDisplay":"Delisted MacPkg","purchaseDate":"06 May 2022 10:00"},` +
		`{"adamId":"invalid","kind":"MacApp","nameForDisplay":"Bad ID"}` +
		`]}]}`

	const lookupJson = `{"results":[` +
		`{"trackId":6504287215,"kind":"software","fileSizeBytes":"123456","artworkUrl100":"https://is1-ssl.mzstatic.com/happ-live.jpg"},` +
		`{"trackId":1037126344,"kind":"mac-software","fileSizeBytes":"999999"}` +
		`]}`

	plusReply := downloadReply(t, map[string]any{
		"songList": []any{map[string]any{
			"songId": 6_746_188_973,
			"metadata": map[string]any{
				"kind":              "software",
				"product-type":      "ios-app",
				"software-platform": "ios",
			},
		}},
	})
	macOnlyRefusal := downloadReply(t, map[string]any{
		"failureType":     9_610,
		"customerMessage": "License not found.",
	})
	macPkgReply := downloadReply(t, map[string]any{
		"songList": []any{map[string]any{
			"songId": 9_999_999_001,
			"metadata": map[string]any{
				"kind":              "mac-software",
				"software-platform": "macos",
			},
		}},
	})

	s, backend := macAppDispatchBackend(t,
		settingsStep(t, 2_026),
		historyStep(t, 2_026, "", history),
		lookupStep(t, "kz", []int64{6_504_287_215, 1_037_126_344, 6_746_188_973, 1_590_273_176, 9_999_999_001}, lookupJson),
		probeDispatchStep(t, 6_746_188_973, plusReply),
		probeDispatchStep(t, 1_590_273_176, macOnlyRefusal),
		probeDispatchStep(t, 9_999_999_001, macPkgReply),
	)

	resolved := map[int64]bool{}
	var lastProgress float64
	apps, err := s.CatalogWithOptions(context.Background(), CatalogOptions{
		OnPlatformResolved: func(appId int64, isIos bool) {
			resolved[appId] = isIos
		},
	}, func(v float64) {
		lastProgress = v
	})
	if err != nil {
		t.Fatal(err)
	}
	if lastProgress != 100 {
		t.Fatalf("expected final progress 100, got %v", lastProgress)
	}
	if len(backend.Requests()) != 6 {
		t.Fatalf("unexpected request count: %d", len(backend.Requests()))
	}
	if len(apps) != 2 {
		t.Fatalf("expected 2 iOS apps, got %+v", apps)
	}
	if apps[0].Id != 6_504_287_215 || apps[0].Delisted || apps[0].Size == nil || *apps[0].Size != 123_456 {
		t.Fatalf("unexpected active universal app: %+v", apps[0])
	}
	if apps[1].Id != 6_746_188_973 || !apps[1].Delisted || apps[1].ArtworkUrl != "https://is1-ssl.mzstatic.com/plus/120x120.jpg" {
		t.Fatalf("unexpected delisted universal app: %+v", apps[1])
	}
	wantResolved := map[int64]bool{
		6_504_287_215: true,
		1_037_126_344: false,
		6_746_188_973: true,
		1_590_273_176: false,
		9_999_999_001: false,
	}
	if len(resolved) != len(wantResolved) {
		t.Fatalf("resolved mismatch: got %+v want %+v", resolved, wantResolved)
	}
	for id, want := range wantResolved {
		if got, ok := resolved[id]; !ok || got != want {
			t.Fatalf("resolved[%d] = %v (ok=%v), want %v", id, got, ok, want)
		}
	}
}

func TestCatalogUsesKnownIosCacheAndDeduplicates(t *testing.T) {
	const history = `{"purchases":[{"orderId":"o1","lineItems":[` +
		`{"adamId":"6504287215","kind":"MacApp","nameForDisplay":"Happ - Proxy Utility"},` +
		`{"adamId":"1037126344","kind":"MacApp","nameForDisplay":"Apple Configurator"},` +
		`{"adamId":"6746188973","kind":"MacApp","nameForDisplay":"Happ - Proxy Utility Plus"},` +
		`{"adamId":"6746188973","kind":"IOSApp","nameForDisplay":"Happ - Proxy Utility Plus"},` +
		`{"adamId":"5550001","kind":"IOSApp","nameForDisplay":"Only iOS"},` +
		`{"adamId":"5550001","kind":"MacApp","nameForDisplay":"Only iOS"}` +
		`]}]}`

	s, backend := macAppDispatchBackend(t,
		settingsStep(t, 2_026),
		historyStep(t, 2_026, "", history),
		lookupStep(t, "kz", []int64{6_504_287_215, 6_746_188_973, 5_550_001}, `{"results":[{"trackId":6504287215,"kind":"software"}]}`),
	)

	called := false
	apps, err := s.CatalogWithOptions(context.Background(), CatalogOptions{
		KnownIos: map[int64]bool{
			6_504_287_215: true,
			1_037_126_344: false,
		},
		OnPlatformResolved: func(int64, bool) { called = true },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("cached and IOSApp-upgraded items should not re-resolve")
	}
	if len(backend.Requests()) != 3 {
		t.Fatalf("expected no DownloadDispatch probe when all items resolved via cache/IOSApp, got %d requests", len(backend.Requests()))
	}
	if len(apps) != 3 || apps[0].Id != 6_504_287_215 || apps[1].Id != 6_746_188_973 || !apps[1].Delisted || apps[2].Id != 5_550_001 {
		t.Fatalf("unexpected catalog output: %+v", apps)
	}
}

func TestCatalogDoesNotCacheTransientDispatchError(t *testing.T) {
	const history = `{"purchases":[{"orderId":"o1","lineItems":[` +
		`{"adamId":"6746188973","kind":"MacApp","nameForDisplay":"Happ - Proxy Utility Plus"},` +
		`{"adamId":"1441195209","kind":"IOSApp","nameForDisplay":"WireGuard"}` +
		`]}]}`

	s, _ := macAppDispatchBackend(t,
		settingsStep(t, 2_026),
		historyStep(t, 2_026, "", history),
		lookupStep(t, "kz", []int64{6_746_188_973, 1_441_195_209}, `{"results":[]}`),
		probeDispatchStep(t, 6_746_188_973, applebackemu.Response{StatusCode: http.StatusInternalServerError, Body: []byte("<plist/>")}),
	)

	resolved := false
	apps, err := s.CatalogWithOptions(context.Background(), CatalogOptions{
		OnPlatformResolved: func(int64, bool) { resolved = true },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resolved {
		t.Fatal("transient HTTP 500 must not be cached")
	}
	if len(apps) != 1 || apps[0].Id != 1_441_195_209 {
		t.Fatalf("expected regular IOSApp to survive transient MacApp probe failure, got %+v", apps)
	}
}

func TestCatalogAbortsOnExpiredSessionDuringProbe(t *testing.T) {
	const history = `{"purchases":[{"orderId":"o1","lineItems":[` +
		`{"adamId":"6746188973","kind":"MacApp","nameForDisplay":"Happ - Proxy Utility Plus"}` +
		`]}]}`

	s, _ := macAppDispatchBackend(t,
		settingsStep(t, 2_026),
		historyStep(t, 2_026, "", history),
		lookupStep(t, "kz", []int64{6_746_188_973}, `{"results":[]}`),
		probeDispatchStep(t, 6_746_188_973, downloadReply(t, map[string]any{"failureType": "2034"})),
	)
	s.amd = ams.AmdController{Bag: ams.Bag{DownloadURL: fixtureDispatchUrl}}

	_, err := s.CatalogWithOptions(context.Background(), CatalogOptions{}, nil)
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
}

func TestCatalogAcceptsOtherIpaPlatformsAndRejectsMacDpInfo(t *testing.T) {
	const history = `{"purchases":[{"orderId":"o1","lineItems":[` +
		`{"adamId":"6502920973","kind":"TVApp","nameForDisplay":"Sleep Sounds TV"},` +
		`{"adamId":"7000000001","kind":"WatchApp","nameForDisplay":"Watch Timer"},` +
		`{"adamId":"7000000002","kind":"TVApp","nameForDisplay":"Delisted TV"},` +
		`{"adamId":"7000000003","kind":"MacApp","nameForDisplay":"Mac With DpInfo"},` +
		`{"adamId":"7000000005","kind":"MacApp","nameForDisplay":"Mac Pkg Extension"},` +
		`{"adamId":"7000000004","kind":"BaseSubscription","nameForDisplay":"Monthly Plan"}` +
		`]}]}`

	const lookupJson = `{"results":[` +
		`{"trackId":6502920973,"kind":"software","fileSizeBytes":"500000"}` +
		`]}`

	watchReply := downloadReply(t, map[string]any{
		"songList": []any{map[string]any{
			"songId": 7_000_000_001,
			"metadata": map[string]any{
				"kind":              "software",
				"product-type":      "watchos-app",
				"software-platform": "watchos",
			},
		}},
	})
	tvOmittedPlatformReply := downloadReply(t, map[string]any{
		"songList": []any{map[string]any{
			"songId": 7_000_000_002,
			"metadata": map[string]any{
				"kind":         "software",
				"product-type": "ios-app",
			},
			"sinfs": []any{map[string]any{"id": 0, "sinf": []byte("mobile-sinf")}},
		}},
	})
	macDpInfoReply := downloadReply(t, map[string]any{
		"songList": []any{map[string]any{
			"songId": 7_000_000_003,
			"metadata": map[string]any{
				"kind": "software",
			},
			"sinfs": []any{map[string]any{"id": 0, "dpInfo": []byte("mac-dpinfo")}},
		}},
	})
	macPkgExtReply := downloadReply(t, map[string]any{
		"songList": []any{map[string]any{
			"songId": 7_000_000_005,
			"URL":    "https://example.test/app.pkg",
			"metadata": map[string]any{
				"kind":          "software",
				"fileExtension": ".pkg",
			},
		}},
	})

	s, _ := macAppDispatchBackend(t,
		settingsStep(t, 2_026),
		historyStep(t, 2_026, "", history),
		lookupStep(t, "kz", []int64{6_502_920_973, 7_000_000_001, 7_000_000_002, 7_000_000_003, 7_000_000_005}, lookupJson),
		probeDispatchStep(t, 7_000_000_001, watchReply),
		probeDispatchStep(t, 7_000_000_002, tvOmittedPlatformReply),
		probeDispatchStep(t, 7_000_000_003, macDpInfoReply),
		probeDispatchStep(t, 7_000_000_005, macPkgExtReply),
	)

	resolved := map[int64]bool{}
	apps, err := s.CatalogWithOptions(context.Background(), CatalogOptions{
		OnPlatformResolved: func(appId int64, isIos bool) {
			resolved[appId] = isIos
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 3 {
		t.Fatalf("expected 3 non-mac apps, got %+v", apps)
	}
	if apps[0].Id != 6_502_920_973 || apps[1].Id != 7_000_000_001 || apps[2].Id != 7_000_000_002 {
		t.Fatalf("unexpected apps: %+v", apps)
	}
	if !resolved[6_502_920_973] || !resolved[7_000_000_001] || !resolved[7_000_000_002] || resolved[7_000_000_003] || resolved[7_000_000_005] {
		t.Fatalf("unexpected resolved map: %+v", resolved)
	}
	if _, ok := resolved[7_000_000_003]; !ok {
		t.Fatalf("expected macOS dpInfo refusal to be recorded definitively: %+v", resolved)
	}
	if _, ok := resolved[7_000_000_005]; !ok {
		t.Fatalf("expected macOS .pkg refusal to be recorded definitively: %+v", resolved)
	}
}
