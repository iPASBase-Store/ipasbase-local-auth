package storekit

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
)

func TestDownloadKeepsConfiguratorProfileWithAccountsParent(t *testing.T) {
	account := downloadAccount()
	dispatch := dispatchStep(t, account, fixtureDispatchUrl, 1, "synthetic-kbsync", "", downloadReply(t, map[string]any{}))
	asset := applebackemu.DownloadAsset(fixtureAssetUrl, applebackemu.Response{Body: []byte("synthetic archive bytes")})
	s, backend := downloadBackend(t, applebackemu.InMemory, account, fixtureDispatchUrl, dispatch, asset)
	profiles := observeDownloadProfiles(s)
	ctx := httpx.WithProfile(context.Background(), httpx.Accounts)
	if _, _, err := s.volumeStoreDownload(ctx, 1, "synthetic-kbsync", "", false); err != nil {
		t.Fatal(err)
	}
	if err := s.fetchToFile(ctx, fixtureAssetUrl, filepath.Join(t.TempDir(), "archive"), "", nil); err != nil {
		t.Fatal(err)
	}
	if len(backend.Requests()) != 2 {
		t.Fatal("download profile test did not cover both exchanges")
	}
	profiles.check(t, 2)
}

func TestDownloadAssetUsesSessionPlatformUserAgent(t *testing.T) {
	account := downloadAccount()
	platform := httpx.Platform{Model: "Mac16,13", Version: "27.2", Build: "26B123"}
	wantAgent := platform.UserAgent(httpx.Configurator)
	asset := applebackemu.DownloadAsset(fixtureAssetUrl, applebackemu.Response{Body: []byte("synthetic archive bytes")})
	asset.Header.Set("User-Agent", wantAgent)
	s, backend := downloadBackend(t, applebackemu.InMemory, account, fixtureDispatchUrl, asset)
	s.metadata.Platform = platform
	profiles := observeDownloadProfiles(s)
	if err := s.fetchToFile(context.Background(), fixtureAssetUrl, filepath.Join(t.TempDir(), "archive"), "", nil); err != nil {
		t.Fatal(err)
	}
	if len(backend.Requests()) != 1 || len(profiles.agents) != 1 || profiles.agents[0] != wantAgent {
		t.Fatalf("asset download used agents %v, want [%q]", profiles.agents, wantAgent)
	}
}
