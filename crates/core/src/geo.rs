//! Geo database checks (Go `internal/core/geodata.go` + `geoDataReady`).
//!
//! `geo_data_ready` is the cheap size floor; `geo_data_valid` runs the bundled
//! mihomo in test mode (`-t`) against a probe config that references the same
//! GEOSITE/GEOIP categories the bypass preset emits — a truncated database
//! passes the floor but makes mihomo refuse the config.

use std::path::Path;
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Minimum size of each geo asset (512 KiB, same floor as Go).
pub const GEO_SIZE_FLOOR: u64 = 512 * 1024;

/// Probe config exercising every category the bypass preset needs.
const GEO_PROBE_CONFIG: &str = "mixed-port: 0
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
";

fn big_enough(dir: &Path, name: &str) -> bool {
    std::fs::metadata(dir.join(name))
        .map(|m| m.is_file() && m.len() >= GEO_SIZE_FLOOR)
        .unwrap_or(false)
}

/// Whether the databases mihomo needs exist and pass the size floor
/// (`geosite.dat` + `geoip.metadb`, or the legacy `geosite.dat` + `geoip.dat`).
pub fn geo_data_ready(dir: &Path) -> bool {
    if big_enough(dir, "geosite.dat") && big_enough(dir, "geoip.metadb") {
        return true;
    }
    big_enough(dir, "geosite.dat") && big_enough(dir, "geoip.dat")
}

/// Validate the Geo databases directly with X-Core (`geosite.dat` +
/// `geoip.dat`), falling back to `mihomo -t` only when `geoip.dat` is absent
/// and a `geoip.metadb` + mihomo binary pair is present.
pub fn geo_data_valid(dir: &Path, mihomo_bin: &Path) -> Result<(), String> {
    if !geo_data_ready(dir) {
        return Err("geo 数据缺失或文件过小".into());
    }
    let geosite_path = dir.join("geosite.dat");
    let geosite_bytes = std::fs::read(&geosite_path)
        .map_err(|e| format!("读取 geosite.dat 失败: {e}"))?;
    xcore::xcore::geo::validate_geosite_dat(&geosite_bytes)
        .map_err(|e| format!("geosite.dat 校验失败: {e}"))?;
    let geoip_dat = dir.join("geoip.dat");
    if geoip_dat.is_file() {
        let geoip_bytes = std::fs::read(&geoip_dat)
            .map_err(|e| format!("读取 geoip.dat 失败: {e}"))?;
        xcore::xcore::geo::validate_geoip_dat(&geoip_bytes)
            .map_err(|e| format!("geoip.dat 校验失败: {e}"))?;
        return Ok(());
    }
    if !mihomo_bin.is_file() {
        return Err("geoip.dat 缺失且 mihomo 内核不存在".into());
    }
    let probe = std::env::temp_dir().join(format!("xehn-geo-probe-{}.yaml", std::process::id()));
    std::fs::write(&probe, GEO_PROBE_CONFIG)
        .map_err(|e| format!("write geo probe: {e}"))?;
    let mut cmd = Command::new(mihomo_bin);
    cmd.args(["-t", "-d"])
        .arg(dir)
        .arg("-f")
        .arg(&probe);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output();
    let _ = std::fs::remove_file(&probe);
    let out = out.map_err(|e| format!("run mihomo -t: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if msg.is_empty() {
        msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
    }
    if msg.chars().count() > 500 {
        let tail: String = msg.chars().rev().take(500).collect::<Vec<_>>().into_iter().rev().collect();
        msg = tail;
    }
    Err(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_floor_accepts_pair_and_legacy_geoip() {
        let dir = std::env::temp_dir().join(format!("xehnext-geo-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = vec![0u8; GEO_SIZE_FLOOR as usize];
        assert!(!geo_data_ready(&dir));
        std::fs::write(dir.join("geosite.dat"), &big).unwrap();
        assert!(!geo_data_ready(&dir)); // geoip missing
        std::fs::write(dir.join("geoip.dat"), &big).unwrap();
        assert!(geo_data_ready(&dir)); // legacy pair
        std::fs::write(dir.join("geoip.dat"), b"small").unwrap();
        assert!(!geo_data_ready(&dir)); // too small
        std::fs::write(dir.join("geoip.metadb"), &big).unwrap();
        assert!(geo_data_ready(&dir)); // metadb pair
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn geo_data_valid_validates_dat_without_mihomo() {
        fn varint(out: &mut Vec<u8>, mut v: u64) {
            while v >= 0x80 {
                out.push((v as u8 & 0x7f) | 0x80);
                v >>= 7;
            }
            out.push(v as u8);
        }
        fn pb_bytes(out: &mut Vec<u8>, num: u32, data: &[u8]) {
            varint(out, ((num as u64) << 3) | 2);
            varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        fn pb_varint(out: &mut Vec<u8>, num: u32, v: u64) {
            varint(out, ((num as u64) << 3) | 0);
            varint(out, v);
        }

        let dir = std::env::temp_dir().join(format!("xehnext-geo-valid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing_bin = dir.join("no-mihomo.exe");

        // Zero-filled >= 512 KiB files pass size floor but must fail validation.
        let zeros = vec![0u8; GEO_SIZE_FLOOR as usize];
        std::fs::write(dir.join("geosite.dat"), &zeros).unwrap();
        std::fs::write(dir.join("geoip.dat"), &zeros).unwrap();
        assert!(geo_data_ready(&dir));
        assert!(geo_data_valid(&dir, &missing_bin).is_err());

        // Minimal valid protobuf payloads padded with valid repeated entries to >= 512 KiB.
        let mut c1 = Vec::new();
        pb_bytes(&mut c1, 1, &[1, 2, 3, 0]);
        pb_varint(&mut c1, 2, 24);
        let mut geoip_entry = Vec::new();
        pb_bytes(&mut geoip_entry, 1, b"CN");
        pb_bytes(&mut geoip_entry, 2, &c1);
        let mut geoip = Vec::new();
        while geoip.len() < GEO_SIZE_FLOOR as usize {
            pb_bytes(&mut geoip, 1, &geoip_entry);
        }

        let mut d_cn = Vec::new();
        pb_varint(&mut d_cn, 1, 2);
        pb_bytes(&mut d_cn, 2, b"baidu.com");
        let mut gs_cn = Vec::new();
        pb_bytes(&mut gs_cn, 1, b"cn");
        pb_bytes(&mut gs_cn, 2, &d_cn);
        let mut d_nc = Vec::new();
        pb_varint(&mut d_nc, 1, 2);
        pb_bytes(&mut d_nc, 2, b"google.com");
        let mut gs_nc = Vec::new();
        pb_bytes(&mut gs_nc, 1, b"geolocation-!cn");
        pb_bytes(&mut gs_nc, 2, &d_nc);
        let mut geosite = Vec::new();
        pb_bytes(&mut geosite, 1, &gs_nc);
        while geosite.len() < GEO_SIZE_FLOOR as usize {
            pb_bytes(&mut geosite, 1, &gs_cn);
        }

        std::fs::write(dir.join("geoip.dat"), &geoip).unwrap();
        std::fs::write(dir.join("geosite.dat"), &geosite).unwrap();
        assert!(geo_data_valid(&dir, &missing_bin).is_ok());

        // Truncate geoip.dat by 1 byte -> must fail without invoking mihomo.
        std::fs::write(dir.join("geoip.dat"), &geoip[..geoip.len() - 1]).unwrap();
        assert!(geo_data_valid(&dir, &missing_bin).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
