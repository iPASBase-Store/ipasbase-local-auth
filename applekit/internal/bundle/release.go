package bundle

import (
	"archive/zip"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	// App Store launched in July 2008; earlier ZIP timestamps (e.g. 1980 DOS epoch) are synthetic.
	maxReleaseYear = 2_100
)

var minReleaseTime = time.Date(2_008, 7, 1, 0, 0, 0, 0, time.UTC)

// ReleaseTime extracts the App Store signing/release timestamp from ZIP entry headers.
// Priority: _CodeSignature/CodeResources -> main executable -> Info.plist.
func ReleaseTime(files []*zip.File, appPrefix, executable string) string {
	codeResourcesPath := appPrefix + "_CodeSignature/CodeResources"
	execPath := ""
	if executable != "" {
		execPath = appPrefix + executable
	}
	infoPath := appPrefix + "Info.plist"

	var codeResourcesTime, execTime, infoTime time.Time
	for _, f := range files {
		switch f.Name {
		case codeResourcesPath:
			codeResourcesTime = f.Modified
		case execPath:
			if execPath != "" {
				execTime = f.Modified
			}
		case infoPath:
			infoTime = f.Modified
		}
	}
	for _, candidate := range []time.Time{codeResourcesTime, execTime, infoTime} {
		if validReleaseTime(candidate) {
			return candidate.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func validReleaseTime(t time.Time) bool {
	return !t.IsZero() && !t.Before(minReleaseTime) && t.Year() <= maxReleaseYear
}

// ExtractExternalVersionId reads softwareVersionExternalIdentifier from iTunesMetadata.plist bytes.
func ExtractExternalVersionId(raw []byte) string {
	var fields map[string]any
	if _, err := plistutil.Unmarshal(raw, &fields); err != nil {
		return ""
	}
	return FormatPositiveNumber(fields["softwareVersionExternalIdentifier"])
}

// FormatPositiveNumber converts a numeric plist field into a positive decimal string.
func FormatPositiveNumber(v any) string {
	switch n := v.(type) {
	case string:
		trimmed := strings.TrimSpace(n)
		if parsed, err := strconv.ParseInt(trimmed, 10, 64); err == nil && parsed > 0 {
			return strconv.FormatInt(parsed, 10)
		}
	case int64:
		if n > 0 {
			return strconv.FormatInt(n, 10)
		}
	case uint64:
		if n > 0 {
			return strconv.FormatUint(n, 10)
		}
	case int:
		if n > 0 {
			return strconv.Itoa(n)
		}
	case float64:
		if n >= 1 && n < float64(1<<63) && math.Trunc(n) == n {
			return strconv.FormatInt(int64(n), 10)
		}
	}
	return ""
}
