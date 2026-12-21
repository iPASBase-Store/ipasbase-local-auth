package hosting

import (
	"fmt"
	"net/url"

	"github.com/hyperion-cs/appleseum/applekit/ipa"
	"howett.net/plist"
)

// ManifestItem describes an IPA hosted by the calling application.
type ManifestItem struct {
	Metadata ipa.Metadata
	Url      string
	IconUrl  string
}

func validAssetUrl(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// Manifest encodes an OTA installation manifest with explicit IPA URLs.
// Config.Manifest derives those URLs from server and connection facts.
func Manifest(items []ManifestItem) ([]byte, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("installation manifest has no apps")
	}
	entries := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if !validAssetUrl(item.Url) {
			return nil, fmt.Errorf("invalid IPA URL")
		}
		if item.Metadata.Bundle == "" || item.Metadata.Version == "" {
			return nil, fmt.Errorf("missing bundle identifier or version")
		}
		assets := []map[string]any{{"kind": "software-package", "url": item.Url}}
		if item.IconUrl != "" {
			if !validAssetUrl(item.IconUrl) {
				return nil, fmt.Errorf("invalid icon URL")
			}
			assets = append(assets,
				map[string]any{"kind": "display-image", "needs-shine": false, "url": item.IconUrl},
				map[string]any{"kind": "full-size-image", "needs-shine": false, "url": item.IconUrl},
			)
		}
		entries = append(entries, map[string]any{
			"metadata": map[string]string{
				"bundle-identifier": item.Metadata.Bundle,
				"bundle-version":    item.Metadata.Version,
				"kind":              "software",
				"title":             item.Metadata.Name,
			},
			"assets": assets,
		})
	}
	return plist.Marshal(map[string]any{"items": entries}, plist.XMLFormat)
}

// InstallUrl encodes an explicit HTTPS manifest URL as an install link.
// Config.InstallUrl selects the manifest address from connection facts.
func InstallUrl(manifestUrl string) string {
	return "itms-services://?action=download-manifest&url=" + url.QueryEscape(manifestUrl)
}
