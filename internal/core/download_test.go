package core

import (
	"encoding/json"
	"fmt"
	"testing"
)

// TestMatchingAssetPrefersPlainBuild pins the asset order: mihomo publishes
// several windows-amd64 builds per release and the GitHub API order is not a
// preference order. The plain build must win over compatible/v2/v3/go1xx.
func TestMatchingAssetPrefersPlainBuild(t *testing.T) {
	osPart, archPart, _ := ostuple()
	prefix := "mihomo-" + osPart + "-" + archPart
	raw := fmt.Sprintf(`{
		"tag_name": "v1.19.34",
		"assets": [
			{"name": "%s-compatible-v1.19.34.zip", "browser_download_url": "compat"},
			{"name": "%s-v3-v1.19.34.zip", "browser_download_url": "v3"},
			{"name": "%s-v1-go124-v1.19.34.zip", "browser_download_url": "go124"},
			{"name": "%s-v1.19.34.zip", "browser_download_url": "plain"}
		]
	}`, prefix, prefix, prefix, prefix)
	var r release
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	tag, url, err := matchingAsset(r)
	if err != nil {
		t.Fatal(err)
	}
	if tag != "v1.19.34" || url != "plain" {
		t.Fatalf("picked %s / %s, want v1.19.34 / plain", tag, url)
	}
}
