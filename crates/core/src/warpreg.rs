//! WARP account auto-registration, endpoint cache and first-run endpoint scan.
//!
//! The client ships no account or device identity. On first launch
//! [`ensure_account`] registers a fresh WireGuard device (and a MASQUE device
//! on the same profile) against Cloudflare's client API and stores the result
//! in `%LOCALAPPDATA%\XEHN\warpscout-account.json` — the same file shape the
//! Go client's `register.go` / `masque.go` produce.
//!
//! Successful endpoints are cached in `warp-endpoints.json`; the first launch
//! scans the candidate pool in the background and records the working set so
//! later connects start from a known-good endpoint.

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::mihomo;
use crate::sidecar::{ReadyProbe, Sidecar, SidecarSpec};
use crate::warpconf::{self, MasqueAccount, WarpAccount, WarpProto};

const REG_BASE_URL: &str = "https://api.cloudflareclient.com/v0a4005/reg";
const CF_CLIENT_VERSION: &str = "a-6.11-2223";
const CF_USER_AGENT: &str = "okhttp/3.12.1";
const MASQUE_REG_URL: &str = "https://api.cloudflareclient.com/v0a4471/reg";
const MASQUE_CLIENT_VERSION: &str = "a-6.35-4471";
const MASQUE_USER_AGENT: &str = "WARP for Android";
const REG_TIMEOUT: Duration = Duration::from_secs(15);

static ACCOUNT_LOCK: Mutex<()> = Mutex::new(());

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn iso_utc_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

/// SEC1 ECPrivateKey DER (RFC 5915, namedCurve prime256v1 + public key) —
/// identical to Go's `x509.MarshalECPrivateKey`.
fn sec1_private_der(scalar: &[u8], pub_uncompressed: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(120);
    body.extend_from_slice(&[0x02, 0x01, 0x01]); // INTEGER 1
    body.extend_from_slice(&[0x04, 0x20]);
    body.extend_from_slice(scalar); // 32 bytes
    body.extend_from_slice(&[0xA0, 0x0A, 0x06, 0x08]);
    body.extend_from_slice(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]); // prime256v1
    let bit_len = 1 + pub_uncompressed.len();
    body.extend_from_slice(&[0xA1, (bit_len + 2) as u8]);
    body.push(0x03);
    body.push(bit_len as u8);
    body.push(0x00);
    body.extend_from_slice(pub_uncompressed);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.push(0x81);
        out.push(body.len() as u8);
    }
    out.extend_from_slice(&body);
    out
}

/// SubjectPublicKeyInfo DER for a P-256 uncompressed point (id-ecPublicKey +
/// prime256v1) — identical to Go's `x509.MarshalPKIXPublicKey`.
fn spki_public_der(pub_uncompressed: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&[0x30, 0x59]); // SEQUENCE, 89 bytes
    out.extend_from_slice(&[0x30, 0x13]); // AlgorithmIdentifier
    out.extend_from_slice(&[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]); // id-ecPublicKey
    out.extend_from_slice(&[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    out.extend_from_slice(&[0x03, (pub_uncompressed.len() + 1) as u8, 0x00]);
    out.extend_from_slice(pub_uncompressed);
    out
}

fn agent(user_agent: &str) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(REG_TIMEOUT)
        .user_agent(user_agent)
        .build()
}

fn send_json(
    method: &str,
    url: &str,
    token: &str,
    user_agent: &str,
    client_version: &str,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let body = serde_json::to_string(payload).map_err(|e| format!("encode json: {e}"))?;
    let ag = agent(user_agent);
    let mut req = match method {
        "POST" => ag.post(url),
        "PATCH" => ag.request("PATCH", url),
        _ => return Err(format!("unsupported method {method}")),
    };
    req = req
        .set("Content-Type", "application/json")
        .set("CF-Client-Version", client_version)
        .set("Accept", "application/json");
    if !token.is_empty() {
        req = req.set("Authorization", &format!("Bearer {token}"));
    }
    let resp = req.send_string(&body).map_err(|e| match e {
        ureq::Error::Status(code, r) => {
            let mut text = String::new();
            let _ = r.into_reader().take(512).read_to_string(&mut text);
            format!("HTTP {code}: {}", text.trim())
        }
        other => other.to_string(),
    })?;
    let mut text = String::new();
    resp.into_reader()
        .take(1 << 16)
        .read_to_string(&mut text)
        .map_err(|e| format!("read response: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("parse response: {e} (body: {})", text.chars().take(160).collect::<String>()))
}

fn peer_and_addresses(v: &serde_json::Value) -> Result<(String, String, String), String> {
    let cfg = v.get("config").ok_or("response missing config")?;
    let peer = cfg
        .get("peers")
        .and_then(|p| p.get(0))
        .and_then(|p| p.get("public_key"))
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("response missing peer public key")?
        .to_string();
    let addr = cfg.get("interface").and_then(|i| i.get("addresses"));
    let v4 = addr
        .and_then(|a| a.get("v4"))
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let v6 = addr
        .and_then(|a| a.get("v6"))
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    Ok((peer, v4, v6))
}

/// Register a fresh WireGuard device (X25519). Mirrors Go `registerWARP`.
fn register_wg() -> Result<WarpAccount, String> {
    let secret = x25519_dalek::StaticSecret::random();
    let mut priv_bytes = secret.to_bytes();
    // Store the clamped scalar like the Go client does.
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;
    let secret = x25519_dalek::StaticSecret::from(priv_bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    let priv_b64 = b64(&priv_bytes);
    let pub_b64 = b64(public.as_bytes());

    let created = send_json(
        "POST",
        REG_BASE_URL,
        "",
        CF_USER_AGENT,
        CF_CLIENT_VERSION,
        &serde_json::json!({ "key": pub_b64 }),
    )?;
    let id = created
        .get("id")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let token = created
        .get("token")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    if id.is_empty() || token.is_empty() {
        return Err("reg response missing id/token".into());
    }
    let (peer, v4, v6) = peer_and_addresses(&created)?;
    let patch_url = format!("{REG_BASE_URL}/{id}");
    let _ = send_json(
        "PATCH",
        &patch_url,
        &token,
        CF_USER_AGENT,
        CF_CLIENT_VERSION,
        &serde_json::json!({ "warp_enabled": true }),
    )?;
    Ok(WarpAccount {
        id,
        token,
        private_key: priv_b64,
        peer_public_key: peer,
        ipv4: v4,
        ipv6: v6,
        masque: None,
    })
}

/// Register a fresh MASQUE device (ECDSA P-256) on the same profile. Mirrors
/// Go `registerMasque`: first a stock WireGuard-shaped enrolment with a
/// placeholder key, then PATCH the real secp256r1 key and masque tunnel type.
fn register_masque() -> Result<MasqueAccount, String> {
    let mut placeholder_bytes = [0u8; 32];
    getrandom::getrandom(&mut placeholder_bytes).map_err(|e| format!("rng: {e}"))?;
    let mut serial_bytes = [0u8; 8];
    getrandom::getrandom(&mut serial_bytes).map_err(|e| format!("rng: {e}"))?;

    let created = send_json(
        "POST",
        MASQUE_REG_URL,
        "",
        MASQUE_USER_AGENT,
        MASQUE_CLIENT_VERSION,
        &serde_json::json!({
            "key": b64(&placeholder_bytes),
            "install_id": "",
            "fcm_token": "",
            "tos": iso_utc_now(),
            "model": "PC",
            "serial_number": b64(&serial_bytes),
            "os_version": "10",
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "locale": "en_US",
        }),
    )?;
    let id = created
        .get("id")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let token = created
        .get("token")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    if id.is_empty() || token.is_empty() {
        return Err("masque reg missing id/token".into());
    }

    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let mut rng = p256::elliptic_curve::rand_core::OsRng;
    let sk = p256::SecretKey::random(&mut rng);
    let scalar = sk.to_bytes();
    let point = sk.public_key().to_encoded_point(false);
    let pub_uncompressed = point.as_bytes();
    let priv_der = sec1_private_der(&scalar, pub_uncompressed);
    let pub_der = spki_public_der(pub_uncompressed);

    let enrolled = send_json(
        "PATCH",
        &format!("{MASQUE_REG_URL}/{id}"),
        &token,
        MASQUE_USER_AGENT,
        MASQUE_CLIENT_VERSION,
        &serde_json::json!({
            "key": b64(&pub_der),
            "key_type": "secp256r1",
            "tunnel_type": "masque",
            "name": "warpscout",
        }),
    )?;
    let (peer, v4, v6) = peer_and_addresses(&enrolled)?;
    Ok(MasqueAccount {
        id,
        token,
        private_key: b64(&priv_der),
        peer_public_key: peer,
        ipv4: v4,
        ipv6: v6,
    })
}

fn save_account(path: &Path, acct: &WarpAccount) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let json = serde_json::to_vec_pretty(acct).map_err(|e| format!("encode account: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

/// Load the saved account, or auto-register a new device on first launch.
pub fn ensure_account(log: &mut dyn FnMut(&str)) -> Result<(PathBuf, WarpAccount), String> {
    let _guard = ACCOUNT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = warpconf::find_account()
        && let Ok(a) = warpconf::load_account(&p)
        && !a.private_key.is_empty()
        && !a.peer_public_key.is_empty()
        && !a.ipv4.is_empty()
    {
        return Ok((p, a));
    }
    let path = warpconf::account_path();
    log("未找到 WARP 账号，正在自动注册新设备…");
    let mut acct = register_wg().map_err(|e| format!("自动注册 WARP 账号失败: {e}"))?;
    log(&format!("WARP 账号注册成功（id {}），正在注册 MASQUE 设备…", acct.id));
    match register_masque() {
        Ok(m) => {
            log(&format!("MASQUE 设备注册成功（id {}）", m.id));
            acct.masque = Some(m);
        }
        Err(e) => log(&format!("MASQUE 设备注册失败（MASQUE 协议暂不可用）: {e}")),
    }
    save_account(&path, &acct)?;
    log(&format!("WARP 账号已保存到 {}", path.display()));
    Ok((path, acct))
}

// ---------------------------------------------------------------------------
// Endpoint cache
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EndpointEntry {
    proto: String,
    family: String,
    endpoint: String,
    delay_ms: u64,
    /// Kept for compatibility with older cache files; new scans never measure it.
    #[serde(default)]
    speed_mbps: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EndpointCache {
    /// 3 = candidate-connect scan without throughput probes.
    #[serde(default)]
    version: u32,
    #[serde(default)]
    entries: Vec<EndpointEntry>,
}

/// Cache format written by this build. Older files (version 0/1) only hold a
/// handful of fixed endpoints and latency-only ordering, so they are ignored
/// and the bootstrap rescans the Go pools.
const CACHE_VERSION: u32 = 3;
const SCAN_WORKERS: usize = 3;

pub fn endpoint_cache_path() -> PathBuf {
    crate::data_dir().join("warp-endpoints.json")
}

fn load_endpoint_cache() -> EndpointCache {
    std::fs::read(endpoint_cache_path())
        .ok()
        .and_then(|raw| serde_json::from_slice::<EndpointCache>(&raw).ok())
        .unwrap_or_default()
}

fn save_endpoint_cache(cache: &EndpointCache) -> Result<(), String> {
    let path = endpoint_cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let json = serde_json::to_vec_pretty(cache).map_err(|e| format!("encode endpoint cache: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))
}

/// Rank only by the candidate handshake result; no throughput probe is used.
fn entry_better(a: &EndpointEntry, b: &EndpointEntry) -> bool {
    match (a.delay_ms == 0, b.delay_ms == 0) {
        (false, true) => true,
        (true, false) => false,
        _ => a.delay_ms < b.delay_ms,
    }
}
/// True when a scan-version cache exists for this protocol/family. Old caches
/// (latency-only fixed endpoints) return false so the bootstrap rescans.
pub fn cache_is_fresh(proto: WarpProto, family: &str) -> bool {
    // MASQUE-family endpoints are a fixed list (162.159.198.1/.2); there is no
    // pool to scan and scanning them only spawns duplicate sessions on the same
    // device. AWG and GOOL use the same WireGuard endpoint pool as WG, so a
    // fresh WG cache covers them without a second scan.
    if proto.is_masque() {
        return true;
    }
    let cache = load_endpoint_cache();
    if cache.version < CACHE_VERSION {
        return false;
    }
    let keys: &[&str] = match proto {
        WarpProto::Wg => &["wg"],
        WarpProto::Awg | WarpProto::Gool => &["awg", "gool", "wg"],
        _ => &[proto.key()],
    };
    keys.iter().any(|k| {
        cache
            .entries
            .iter()
            .any(|e| e.proto == *k && e.family == family)
    })
}

/// Cached working endpoints for one protocol/family, ordered by candidate result.
pub fn cached_endpoints(proto: WarpProto, family: &str) -> Vec<String> {
    if proto.is_masque() {
        return Vec::new();
    }
    let cache = load_endpoint_cache();
    if cache.version < CACHE_VERSION {
        return Vec::new();
    }
    let key = proto.key();
    let mut group: Vec<EndpointEntry> = cache
        .entries
        .iter()
        .filter(|e| e.proto == key && e.family == family)
        .cloned()
        .collect();
    if group.is_empty() && proto != WarpProto::Wg {
        group = cache
            .entries
            .iter()
            .filter(|e| e.proto == "wg" && e.family == family)
            .cloned()
            .collect();
    }
    group.sort_by(|a, b| {
        if entry_better(a, b) {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    });
    group.into_iter().map(|e| e.endpoint).collect()
}

/// Remember a working endpoint and keep the candidate list bounded locally.
/// This is updated only by the WARP endpoint-selection path.
pub fn record_endpoint(proto: WarpProto, family: &str, endpoint: &str, delay_ms: u64) {
    if endpoint.is_empty() {
        return;
    }
    let mut cache = load_endpoint_cache();
    let key = proto.key();
    let mut group: Vec<EndpointEntry> = cache
        .entries
        .iter()
        .filter(|e| e.proto == key && e.family == family)
        .cloned()
        .collect();
    cache
        .entries
        .retain(|e| !(e.proto == key && e.family == family));
    if let Some(e) = group.iter_mut().find(|e| e.endpoint == endpoint) {
        e.delay_ms = delay_ms;
    } else {
        group.push(EndpointEntry {
            proto: key.to_string(),
            family: family.to_string(),
            endpoint: endpoint.to_string(),
            delay_ms,
            speed_mbps: 0.0,
        });
    }
    group.sort_by(|a, b| {
        if entry_better(a, b) {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    });
    group.truncate(8);
    group.extend(cache.entries);
    cache.entries = group;
    let _ = save_endpoint_cache(&cache);
}

/// Candidate order for a connect: cached working endpoints first, then the
/// built-in pool (known-good seeds + a sample from every Go pool subnet).
pub fn ranked_candidates(proto: WarpProto, family: &str, initial: &str) -> Vec<String> {
    let mut out = cached_endpoints(proto, family);
    for ep in warpconf::candidate_endpoints(proto, family, initial) {
        if !out.iter().any(|x| x == &ep) {
            out.push(ep);
        }
    }
    out
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(0)
}

fn push_log(logs: &std::sync::Arc<Mutex<Vec<String>>>, line: String) {
    if let Ok(mut g) = logs.lock() {
        g.push(line);
    }
}

fn prefer_xcore_for_warp(_proto: WarpProto) -> bool {
    !std::env::var("XEHN_CORE").is_ok_and(|v| v.eq_ignore_ascii_case("mihomo"))
}

/// Select WARP endpoints by testing candidate tunnel connectivity. This is
/// retained only as the WARP endpoint-selection exception; it performs no
/// separate speed test. Working endpoints are written to the local cache.
pub fn scan_endpoints(
    acct: &WarpAccount,
    proto: WarpProto,
    family: &str,
    mtu: i32,
    mihomo_bin: &Path,
    work_dir: &Path,
    log: &mut dyn FnMut(&str),
) -> Vec<(String, u64)> {
    if std::fs::create_dir_all(work_dir).is_err() {
        return Vec::new();
    }
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let candidates = warpconf::scan_candidates(proto, family, seed);
    let logs: std::sync::Arc<Mutex<Vec<String>>> = std::sync::Arc::new(Mutex::new(Vec::new()));
    let results: std::sync::Arc<Mutex<Vec<(String, u64)>>> =
        std::sync::Arc::new(Mutex::new(Vec::new()));
    let workers = SCAN_WORKERS.min(candidates.len()).max(1);
    std::thread::scope(|scope| {
        for wi in 0..workers {
            let logs = logs.clone();
            let results = results.clone();
            let bin = mihomo_bin.to_path_buf();
            let wd = work_dir.to_path_buf();
            let acct = acct.clone();
            let chunk: Vec<String> = candidates
                .iter()
                .skip(wi)
                .step_by(workers)
                .cloned()
                .collect();
            scope.spawn(move || {
                let scan_xcore = prefer_xcore_for_warp(proto);
                let scan_dir = wd.join(format!("warp-scan-{wi}"));
                if !scan_xcore && std::fs::create_dir_all(&scan_dir).is_err() {
                    return;
                }
                for ep in chunk {
                    let started = Instant::now();
                    let res = if scan_xcore {
                        let yaml = match warpconf::render_warp_config(
                            &acct, proto, &ep, family, mtu, 0, 0,
                        ) {
                            Ok(y) => y,
                            Err(e) => {
                                push_log(&logs, format!("scan: 渲染 {ep} 失败: {e}"));
                                continue;
                            }
                        };
                        match xcore::xcore::service::XcoreService::start_isolated(&yaml, 0) {
                            Ok(mut svc) => {
                                let api = svc.api_addr.map(|a| a.port()).unwrap_or(0);
                                let r = if api == 0 {
                                    Err("xcore api not bound".into())
                                } else {
                                    crate::delay::measure_delay(
                                        api,
                                        "WARP",
                                        "http://www.gstatic.com/generate_204",
                                        3000,
                                    )
                                };
                                svc.stop();
                                r
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        let mixed = free_port();
                        let api = free_port();
                        if mixed == 0 || api == 0 || mixed == api {
                            continue;
                        }
                        let yaml = match warpconf::render_warp_config(
                            &acct, proto, &ep, family, mtu, mixed, api,
                        ) {
                            Ok(y) => y,
                            Err(e) => {
                                push_log(&logs, format!("scan: 渲染 {ep} 失败: {e}"));
                                continue;
                            }
                        };
                        if let Err(e) = mihomo::write_config_atomic(&scan_dir, &yaml) {
                            push_log(&logs, format!("scan: 写配置失败: {e}"));
                            continue;
                        }
                        let mut spec = SidecarSpec::new("mihomo-scan", bin.clone());
                        spec.args = vec!["-d".into(), scan_dir.to_string_lossy().into_owned()];
                        spec.cwd = Some(scan_dir.clone());
                        spec.log_path = Some(scan_dir.join("mihomo.log"));
                        spec.ready = ReadyProbe::Http {
                            url: format!("http://127.0.0.1:{api}/version"),
                        };
                        spec.start_timeout = Duration::from_secs(8);
                        spec.stop_timeout = Duration::from_secs(4);
                        spec.ports = vec![mixed, api];
                        spec.env = vec![("SKIP_SYSTEM_IPV6_CHECK".into(), "1".into())];
                        let mut sidecar = Sidecar::new(spec);
                        let r = match sidecar.start(&mut |_| {}) {
                            Ok(_) => crate::delay::measure_delay(
                                api,
                                "WARP",
                                "http://www.gstatic.com/generate_204",
                                3000,
                            ),
                            Err(e) => Err(e),
                        };
                        sidecar.stop(&mut |_| {});
                        r
                    };
                    match res {
                        Ok(ms) => {
                            push_log(
                                &logs,
                                format!(
                                    "scan: {ep} 可用（{ms} ms，{} ms）",
                                    started.elapsed().as_millis()
                                ),
                            );
                            if let Ok(mut g) = results.lock() {
                                g.push((ep, ms));
                            }
                        }
                        Err(e) => push_log(&logs, format!("scan: {ep} 不可用（{e}）")),
                    }
                }
            });
        }
    });
    if let Ok(g) = logs.lock() {
        for l in g.iter() {
            log(l);
        }
    }
    let mut ok: Vec<(String, u64)> = results.lock().map(|g| g.clone()).unwrap_or_default();
    ok.sort_by_key(|(_, ms)| *ms);

    // The candidate connection scan is the only external endpoint-selection
    // exception; never run a separate public speed-test/download phase.
    let mut entries: Vec<EndpointEntry> = ok
        .iter()
        .map(|(ep, ms)| EndpointEntry {
            proto: proto.key().to_string(),
            family: family.to_string(),
            endpoint: ep.clone(),
            delay_ms: *ms,
            speed_mbps: 0.0,
        })
        .collect();
    entries.sort_by(|a, b| {
        if entry_better(a, b) {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    });
    entries.truncate(8);
    let mut cache = load_endpoint_cache();
    if cache.version < CACHE_VERSION {
        // Old-format cache (fixed endpoints, latency only): drop every entry,
        // not just this protocol's, so switching protocol rescans its pools
        // instead of treating the stale entries as fresh.
        cache.entries.clear();
    }
    cache.version = CACHE_VERSION;
    cache
        .entries
        .retain(|e| !(e.proto == proto.key() && e.family == family));
    entries.extend(cache.entries);
    cache.entries = entries;
    if let Err(e) = save_endpoint_cache(&cache) {
        log(&format!("scan: 保存缓存失败: {e}"));
    }
    ok
}

/// Run `f(proxy_port)` through a temporary WARP mihomo instance using the
/// best cached endpoint (tries up to 2 candidates). Lets UI helpers such as
/// the VPN Gate list refresh work even when the app itself is disconnected.
pub fn with_temp_warp<T>(
    proto: WarpProto,
    family: &str,
    mihomo_bin: &Path,
    work_dir: &Path,
    log: &mut dyn FnMut(&str),
    mut f: impl FnMut(u16) -> Result<T, String>,
) -> Result<T, String> {
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let (_p, acct) = ensure_account(&mut |m| log(&format!("underlay: {m}")))?;
    let candidates = ranked_candidates(proto, family, "");
    if candidates.is_empty() {
        return Err("no WARP endpoint for temporary underlay".into());
    }
    let dir = work_dir.join(format!(
        "temp-underlay-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir underlay dir: {e}"))?;
    let use_xcore = prefer_xcore_for_warp(proto);
    let mut last_err = String::new();
    for ep in candidates.iter().take(2) {
        if use_xcore {
            let yaml = match warpconf::render_warp_config(&acct, proto, ep, family, 1280, 0, 0) {
                Ok(y) => y,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let mut svc = match xcore::xcore::service::XcoreService::start_isolated(&yaml, 0) {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let mixed = svc.socks_addr.port();
            log(&format!(
                "temporary X-Core WARP underlay via {ep} ({}); validating via requested data request",
                proto.name()
            ));
            let res = f(mixed);
            svc.stop();
            match res {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e,
            }
            continue;
        }
        let mixed = free_port();
        let api = free_port();
        if mixed == 0 || api == 0 || mixed == api {
            continue;
        }
        let yaml = match warpconf::render_warp_config(&acct, proto, ep, family, 1280, mixed, api) {
            Ok(y) => y,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if let Err(e) = mihomo::write_config_atomic(&dir, &yaml) {
            last_err = e;
            continue;
        }
        let mut spec = SidecarSpec::new("mihomo-underlay", mihomo_bin.to_path_buf());
        spec.args = vec!["-d".into(), dir.to_string_lossy().into_owned()];
        spec.cwd = Some(dir.clone());
        spec.log_path = Some(dir.join("mihomo.log"));
        spec.ready = ReadyProbe::Http {
            url: format!("http://127.0.0.1:{api}/version"),
        };
        spec.start_timeout = Duration::from_secs(8);
        spec.stop_timeout = Duration::from_secs(4);
        spec.ports = vec![mixed, api];
        spec.env = vec![("SKIP_SYSTEM_IPV6_CHECK".into(), "1".into())];
        let mut sidecar = Sidecar::new(spec);
        if let Err(e) = sidecar.start(&mut |_| {}) {
            sidecar.stop(&mut |_| {});
            last_err = e;
            continue;
        }
        log(&format!(
            "temporary WARP underlay via {ep} ({}); validating via requested data request",
            proto.name()
        ));
        let res = f(mixed);
        sidecar.stop(&mut |_| {});
        match res {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_timestamp_shape() {
        let t = iso_utc_now();
        assert_eq!(t.len(), 24, "{t}");
        assert!(t.ends_with('Z'));
        assert_eq!(&t[4..5], "-");
        assert_eq!(&t[10..11], "T");
    }

    #[test]
    fn faster_endpoint_ranks_first() {
        let mk = |ep: &str, delay: u64, speed: f64| EndpointEntry {
            proto: "wg".into(),
            family: "v4".into(),
            endpoint: ep.into(),
            delay_ms: delay,
            speed_mbps: speed,
        };
        // Measured throughput outranks unmeasured even with worse latency.
        assert!(entry_better(&mk("fast", 300, 120.0), &mk("unmeasured", 80, 0.0)));
        // Within 1.5x speed tier, lower latency wins.
        assert!(entry_better(&mk("lowlat", 80, 210.0), &mk("highspd", 300, 240.0)));
        // 1.5x or more is a different tier.
        assert!(entry_better(&mk("highspd", 300, 400.0), &mk("lowlat", 80, 200.0)));
        // A 1786 ms edge must never sit ahead of an 80 ms one when unmeasured.
        assert!(entry_better(&mk("good", 80, 0.0), &mk("bad", 1786, 0.0)));
    }

    #[test]
    fn ranked_candidates_prefers_cache_and_dedups() {
        let _ = endpoint_cache_path();
        let list = ranked_candidates(WarpProto::Wg, "v4", "");
        assert!(list.len() >= 5, "{list:?}");
        assert!(list[0].contains(":2408"));
        let uniq: std::collections::HashSet<_> = list.iter().collect();
        assert_eq!(uniq.len(), list.len());
    }






}
