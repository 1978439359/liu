package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The "bypass mainland" preset emits GEOSITE,cn and GEOIP,CN rules, and mihomo
// refuses to start a config that references geodata it does not have. The
// databases are ~13 MB, so they are not embedded in the binary: the release
// ZIP carries them, and an install that lacks them fetches them here.
//
// Existing Geo files are optional local data. No network fetch/update is
// performed; config rendering omits GEO rules when these files are absent.
const (
	geoDataRepo = "MetaCubeX/meta-rules-dat"
)

// geoAssets are the files mihomo needs, in download order.
var geoAssets = []struct {
	Name string
	Min  int64
}{
	{"geosite.dat", 512 * 1024},
	{"geoip.metadb", 512 * 1024},
}

// geoProbeConfig exercises every category the bypass preset needs. Running the
// core against it is the only honest integrity check: the file format is
// protobuf, and a cut-off tail is invisible to a size check.
const geoProbeConfig = `mixed-port: 0
mode: rule
log-level: silent
ipv6: false
proxies:
  - name: PROBE
    type: socks5
    server: 127.0.0.1
    port: 9
rules:
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-!cn,PROBE
  - GEOIP,CN,DIRECT
  - MATCH,DIRECT
`

// GeoDataNames lists the files GeoDataReady looks for.
func GeoDataNames() []string {
	out := make([]string, 0, len(geoAssets))
	for _, a := range geoAssets {
		out = append(out, a.Name)
	}
	return out
}

// GeoDataReady reports whether every database mihomo needs is on disk and looks
// complete (a 0-byte placeholder left by a failed download does not count).
// This is the cheap check used by the UI; GeoDataValid is the authoritative one.
func GeoDataReady(dir string) bool {
	for _, a := range geoAssets {
		fi, err := os.Stat(filepath.Join(dir, a.Name))
		if err != nil || fi.Size() < a.Min {
			return false
		}
	}
	return true
}

// GeoDataValid asks the core to parse the databases with the same rule shapes
// the bypass preset renders. A truncated geosite.dat fails here even though it
// passed GeoDataReady's size floor.
func GeoDataValid(dir string) error {
	if !GeoDataReady(dir) {
		return errors.New("geo 数据缺失或文件过小")
	}
	bin := filepath.Join(dir, ExeName())
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("内核缺失: %w", err)
	}
	// The probe file lives in the system temp dir: the core dir may be
	// read-only (a machine-wide install), and -f accepts an absolute path.
	probe, err := os.CreateTemp("", "xehn-geo-probe-*.yaml")
	if err != nil {
		return err
	}
	path := probe.Name()
	defer os.Remove(path)
	if _, err := probe.WriteString(geoProbeConfig); err != nil {
		_ = probe.Close()
		return err
	}
	if err := probe.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-t", "-d", dir, "-f", path)
	hideConsole(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 500 {
			msg = msg[len(msg)-500:]
		}
		if msg == "" {
			return fmt.Errorf("内核无法解析 Geo 数据: %w", err)
		}
		return fmt.Errorf("内核无法解析 Geo 数据: %w: %s", err, msg)
	}
	return nil
}

// geoCheck caches the last validation keyed by the size and mtime of every
// input. Rendering a config and painting the settings page both ask whether the
// data is usable; spawning the core on each of those would be wasteful, while a
// stale answer after a re-download would be wrong.
var geoCheck struct {
	mu  sync.Mutex
	key string
	err error
}

func geoCheckKey(dir string) (string, bool) {
	parts := make([]string, 0, len(geoAssets)+1)
	for _, name := range append(GeoDataNames(), ExeName()) {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			return "", false
		}
		parts = append(parts, fmt.Sprintf("%s:%d:%d", name, fi.Size(), fi.ModTime().UnixNano()))
	}
	return strings.Join(parts, "|"), true
}

// GeoDataValidCached is GeoDataValid with a cache keyed on the files it reads.
func GeoDataValidCached(dir string) error {
	key, ok := geoCheckKey(dir)
	if !ok {
		return errors.New("geo 数据或内核缺失")
	}
	geoCheck.mu.Lock()
	defer geoCheck.mu.Unlock()
	if geoCheck.key == key {
		return geoCheck.err
	}
	err := GeoDataValid(dir)
	geoCheck.key, geoCheck.err = key, err
	return err
}
