//! VPN Gate OpenVPN relay list (fetch, parse, cache) for the OpenVPN exit
//! picker. Mirrors the Go client's `vpngate.go`: the CSV comes from
//! `https://www.vpngate.net/api/iphone/` (plain text, no gzip; direct
//! attempts are bounded at 6 s, proxy-backed refreshes at 25 s), each row's
//! OpenVPN profile is base64 and carries the real port/proto.
//!
//! The compiled-in default list (`vpngate_default.json.gz`, 97 relays with
//! full OpenVPN profiles and residential/datacenter classes from 2026-12-17)
//! keeps the picker populated before the first refresh.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::data_dir;

pub const VPNGATE_API_URL: &str = "https://www.vpngate.net/api/iphone/";
pub const VPNGATE_PROXY_TIMEOUT: Duration = Duration::from_secs(25);
const VPNGATE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Gzip-compressed snapshot of the 2026-12-17 VPN Gate list with full OpenVPN
/// profiles (needed for the real handshake probe and for the OpenVPN exit) and
/// the residential/datacenter classification.
const DEFAULT_GZ: &[u8] = include_bytes!("vpngate_default.json.gz");

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VpnGateNode {
    #[serde(default)]
    pub host_name: String,
    pub ip: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub country_long: String,
    #[serde(default)]
    pub country_short: String,
    /// VPN Gate's self-reported ping (milliseconds); only a fallback ordering
    /// hint — it is frequently 1 ms and is not a real measurement.
    #[serde(default)]
    pub ping_ms: i64,
    /// This session's TCP connect latency (0 = not tested, -1 = timeout,
    /// >0 = milliseconds). Runtime only, never persisted.
    #[serde(skip)]
    pub latency_ms: i64,
    #[serde(default)]
    pub speed: i64,
    #[serde(default)]
    pub score: i64,
    #[serde(default)]
    pub operator: String,
    /// Base64 OpenVPN config from the API / mirror pool.
    #[serde(default)]
    pub profile: String,
    /// Mirror-pool config content hash (`pool/configs/<sha>.json`); lets a
    /// relay's OpenVPN profile be downloaded lazily when it is selected or its
    /// country is tested, instead of bundling thousands of profiles up front.
    #[serde(default)]
    pub profile_sha: String,
    /// Two-way line classification: "residential" (家宽) or "datacenter" (机房),
    /// mirroring the Go client's `vpnGateNode.Class` (ip-api evidence, with
    /// `public-vpn-*` hosts always datacenter).
    #[serde(default)]
    pub class: String,
}

impl VpnGateNode {
    pub fn id(&self) -> String {
        format!("{}:{}:{}", self.ip, self.port, self.proto)
    }
    pub fn is_tcp(&self) -> bool {
        self.proto.eq_ignore_ascii_case("tcp")
    }
    pub fn is_udp(&self) -> bool {
        self.proto.eq_ignore_ascii_case("udp")
    }
    pub fn is_datacenter(&self) -> bool {
        self.class.eq_ignore_ascii_case("datacenter")
            || self.host_name.to_ascii_lowercase().starts_with("public-vpn")
    }
    /// Short class tag shown on the relay row ("机房" / "家宽").
    pub fn class_tag(&self, en: bool) -> &'static str {
        if self.is_datacenter() {
            if en { "DC" } else { "机房" }
        } else if en {
            "Home"
        } else {
            "家宽"
        }
    }
}

#[derive(Serialize, Deserialize)]
struct CacheFile {
    at: String,
    nodes: Vec<VpnGateNode>,
}

pub fn cache_path() -> PathBuf {
    data_dir().join("vpngate-nodes.json")
}

fn embedded_nodes() -> Vec<VpnGateNode> {
    let mut decoder = flate2::read::GzDecoder::new(DEFAULT_GZ);
    let mut raw = String::new();
    if decoder.read_to_string(&mut raw).is_err() {
        return Vec::new();
    }
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Heuristic used for freshly fetched rows before/without ip-api enrichment:
/// `public-vpn-*` is the author's datacenter fleet; a hosting keyword in the
/// operator name marks datacenter; everything else is a volunteer home line.
fn classify_node(host: &str, operator: &str) -> String {
    if host.to_ascii_lowercase().starts_with("public-vpn") {
        return "datacenter".into();
    }
    let blob = operator.to_ascii_lowercase();
    const DC_KW: &[&str] = &[
        "hosting", "cloud", "server", "datacenter", "data center", "vps", "dedicated",
        "amazon", "google", "microsoft", "oracle", "digitalocean", "linode", "vultr",
        "hetzner", "ovh", "contabo", "alibaba", "tencent", "cloudflare", "choopa",
        "leaseweb", "m247", "psychz", "quadranet", "colocrossing",
    ];
    if DC_KW.iter().any(|k| blob.contains(k)) {
        "datacenter".into()
    } else {
        "residential".into()
    }
}

fn port_tier(n: &VpnGateNode) -> u8 {
    if !n.is_tcp() {
        return 3;
    }
    match n.port {
        443 => 0,
        80 | 8080 | 995 => 1,
        _ => 2,
    }
}

/// Picker order: measured-reachable nodes first (lowest measured latency),
/// then TCP before UDP, standard ports before random high ports, the API's
/// self-reported ping, and finally the API's speed hint. Mirrors the Go
/// client's `sortVPNGateNodesByLatency` shape without the residential/datacenter
/// classification this client does not carry.
pub fn sort_nodes(nodes: &mut [VpnGateNode]) {
    nodes.sort_by(|a, b| {
        let (am, bm) = (a.latency_ms > 0, b.latency_ms > 0);
        if am != bm {
            return bm.cmp(&am);
        }
        if am && a.latency_ms != b.latency_ms {
            return a.latency_ms.cmp(&b.latency_ms);
        }
        b.is_tcp()
            .cmp(&a.is_tcp())
            .then(port_tier(a).cmp(&port_tier(b)))
            .then(a.ping_ms.cmp(&b.ping_ms))
            .then(b.speed.cmp(&a.speed))
    });
}

fn normalize(mut nodes: Vec<VpnGateNode>) -> Vec<VpnGateNode> {
    sort_nodes(&mut nodes);
    nodes
}

/// Measure TCP connect latency for every TCP relay (UDP profiles are skipped:
/// a TCP handshake says nothing about them, matching the Go client). Runs 8
/// probes concurrently with a 3 s per-node timeout, so a ~100-node list
/// finishes in roughly ten seconds instead of minutes.
pub fn probe_latency(nodes: &mut [VpnGateNode]) -> (usize, usize) {
    const WORKERS: usize = 24;
    const TIMEOUT: Duration = Duration::from_millis(2500);
    let targets: Vec<(usize, String)> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.is_tcp())
        .map(|(i, n)| (i, format!("{}:{}", n.ip, n.port)))
        .collect();
    if targets.is_empty() {
        return (0, 0);
    }
    for n in nodes.iter_mut() {
        if n.is_tcp() {
            n.latency_ms = 0;
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Vec<(usize, i64)>>> =
        (0..WORKERS).map(|_| std::sync::Mutex::new(Vec::new())).collect();
    std::thread::scope(|scope| {
        for slot in results.iter() {
            let next = &next;
            let targets = &targets;
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= targets.len() {
                        break;
                    }
                    let (idx, addr) = &targets[i];
                    let ms = match addr.parse() {
                        Ok(sa) => {
                            let t0 = std::time::Instant::now();
                            match std::net::TcpStream::connect_timeout(&sa, TIMEOUT) {
                                Ok(_) => t0.elapsed().as_millis() as i64,
                                Err(_) => -1,
                            }
                        }
                        Err(_) => -1,
                    };
                    if let Ok(mut g) = slot.lock() {
                        g.push((*idx, ms));
                    }
                }
            });
        }
    });
    let mut ok = 0usize;
    let mut fail = 0usize;
    for slot in &results {
        if let Ok(g) = slot.lock() {
            for (idx, ms) in g.iter() {
                nodes[*idx].latency_ms = *ms;
                if *ms > 0 {
                    ok += 1;
                } else {
                    fail += 1;
                }
            }
        }
    }
    (ok, fail)
}

/// Last refreshed list, or the compiled-in snapshot when no cache exists.
pub fn load_cached() -> Vec<VpnGateNode> {
    if let Ok(raw) = std::fs::read(cache_path())
        && let Ok(file) = serde_json::from_slice::<CacheFile>(&raw)
        && !file.nodes.is_empty()
        && file
            .nodes
            .iter()
            .any(|n| !n.profile.trim().is_empty() || !n.profile_sha.trim().is_empty())
    {
        return normalize(file.nodes);
    }
    normalize(embedded_nodes())
}

/// Persist a freshly fetched list atomically.
pub fn save_cache(nodes: &[VpnGateNode]) -> Result<(), String> {
    let path = cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let file = CacheFile {
        at: format!("unix:{now}"),
        nodes: nodes.to_vec(),
    };
    let json = serde_json::to_vec(&file).map_err(|e| format!("encode vpngate cache: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))
}

/// Parse the VPN Gate CSV payload. Lines before the `*` marker are ignored;
/// the header starts with `#`; each data row carries 15 comma-separated fields
/// (base64 config has no commas).
pub fn parse_csv(raw: &str) -> Vec<VpnGateNode> {
    let mut out = Vec::new();
    let mut started = false;
    for line in raw.lines() {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.starts_with('*') {
            if started {
                break;
            }
            started = true;
            continue;
        }
        if !started || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 15 {
            continue;
        }
        let (port, proto) = profile_transport(cols[14]);
        out.push(VpnGateNode {
            host_name: cols[0].to_string(),
            ip: cols[1].to_string(),
            port,
            proto,
            country_long: cols[5].to_string(),
            country_short: cols[6].to_string(),
            ping_ms: cols[3].parse().unwrap_or(9999),
            latency_ms: 0,
            speed: cols[4].parse().unwrap_or(0),
            score: cols[2].parse().unwrap_or(0),
            operator: cols[12].to_string(),
            profile: cols[14].to_string(),
            profile_sha: String::new(),
            class: classify_node(cols[0], cols[12]),
        });
        if out.len() >= 600 {
            break;
        }
    }
    normalize(out)
}

/// Decode the base64 OpenVPN profile and read `remote <ip> <port>` / `proto`.
fn profile_transport(b64: &str) -> (u16, String) {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let mut port = 443u16;
    let mut proto = "tcp".to_string();
    for line in decoded.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("remote ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2
                && let Ok(p) = parts[1].parse::<u16>()
            {
                port = p;
            }
        } else if let Some(rest) = l.strip_prefix("proto ") {
            let p = rest.trim().to_ascii_lowercase();
            if !p.is_empty() {
                proto = p;
            }
        }
    }
    (port, proto)
}

/// Fetch through the system curl (hidden window): schannel handles the VPN
/// Gate endpoint's TLS where rustls' handshake is closed ("unexpected end of
/// file"), and curl honours the mixed-port HTTP proxy cleanly. Falls back to
/// ureq only when curl.exe is unavailable.
fn fetch_raw(timeout: Duration, proxy_port: Option<u16>) -> Result<String, String> {
    let secs = timeout.as_secs().max(1).to_string();
    let mut cmd = std::process::Command::new("curl.exe");
    cmd.args([
        "-sS",
        "--http1.1",
        "-m",
        &secs,
        "-L",
        "-A",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) xehn/0.1",
    ]);
    if let Some(port) = proxy_port {
        cmd.args(["-x", &format!("http://127.0.0.1:{port}")]);
    } else {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.arg(VPNGATE_API_URL)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.output() {
        Ok(out) if out.status.success() && !out.stdout.is_empty() => {
            let mut bytes = out.stdout;
            bytes.truncate(VPNGATE_MAX_BYTES);
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            // Empty body with status 0 is a timeout/blocked path.
            let msg = err.trim().lines().last().unwrap_or("").to_string();
            return Err(if msg.is_empty() {
                format!("curl exit {:?}", out.status.code())
            } else {
                msg
            });
        }
        Err(e) => {
            // curl.exe missing: fall back to ureq below.
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("curl: {e}"));
            }
        }
    }
    let mut builder = ureq::AgentBuilder::new()
        .timeout(timeout)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) xehn/0.1");
    if let Some(port) = proxy_port {
        let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("proxy: {e}"))?;
        builder = builder.proxy(proxy);
    }
    let agent = builder.build();
    let resp = agent
        .get(VPNGATE_API_URL)
        .set("Accept-Encoding", "identity")
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("HTTP {code}"),
            other => other.to_string(),
        })?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(VPNGATE_MAX_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read vpngate: {e}"))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Fetch the live relay list. Direct first (short timeout: blocked networks
/// fail fast); when that fails and a local mixed-port proxy is available, the
/// longer proxy budget is used (measured 6-25 s for the 1.3 MB payload).
pub fn fetch_nodes(proxy_port: Option<u16>) -> Result<Vec<VpnGateNode>, String> {
    // The relay list must ride a front (WARP base or an active subscription
    // node), never a direct dial: vpngate.net is blocked on the target
    // networks and the product rule is "both exits and their refreshes go
    // through the underlay".
    let Some(port) = proxy_port else {
        return Err("刷新 VPN Gate 节点必须通过前置隧道（WARP / 订阅节点），已禁用直连".into());
    };
    let raw = fetch_raw(VPNGATE_PROXY_TIMEOUT, Some(port))
        .map_err(|e| format!("刷新 VPN Gate 节点失败（经前置）: {e}"))?;
    let nodes = parse_csv(&raw);
    if nodes.is_empty() {
        return Err("刷新 VPN Gate 节点失败：返回列表为空".into());
    }
    Ok(nodes)
}

// ---------------------------------------------------------------------------
// Real OpenVPN handshake latency probe (Go `RunOpenVPNProbe` batch mode)
// ---------------------------------------------------------------------------

const OVPN_BATCH_HANDSHAKE_TO: u32 = 25;

#[derive(Default)]
struct OvpnProfile {
    remote: String,
    port: u16,
    proto: String,
    dev: String,
    cipher: String,
    data_ciphers: Vec<String>,
    auth: String,
    ca: String,
    cert: String,
    key: String,
    tls_auth: String,
    tls_crypt: String,
    tls_crypt_v2: String,
    key_direction: String,
    comp_lzo: String,
    mtu: i32,
    ping: i32,
    ping_restart: i32,
}

fn decode_profile_b64(b64: &str) -> Option<String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    String::from_utf8(raw).ok()
}

fn parse_ovpn_profile(raw: &str) -> Result<OvpnProfile, String> {
    let mut p = OvpnProfile::default();
    let mut blocks: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut cur: Option<String> = None;
    let mut body = String::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
            let tag = line
                .trim_matches(|c| c == '<' || c == '>')
                .to_ascii_lowercase();
            cur = Some(tag);
            body.clear();
            continue;
        }
        if line.starts_with("</") {
            if let Some(tag) = cur.take() {
                blocks.insert(tag, body.clone());
            }
            continue;
        }
        if cur.is_some() {
            body.push_str(line);
            body.push('\n');
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0].to_ascii_lowercase().as_str() {
            "remote" if fields.len() >= 3 && p.remote.is_empty() => {
                if let Ok(port) = fields[2].parse::<u16>() {
                    p.remote = fields[1].to_string();
                    p.port = port;
                }
            }
            "proto" if fields.len() >= 2 => {
                let v = fields[1].to_ascii_lowercase();
                p.proto = if v.starts_with("udp") { "udp".into() } else { "tcp".into() };
            }
            "dev" if fields.len() >= 2 => p.dev = fields[1].to_string(),
            "cipher" if fields.len() >= 2 => p.cipher = fields[1].to_string(),
            "data-ciphers" if fields.len() >= 2 => {
                p.data_ciphers = fields[1].split(':').map(|s| s.to_string()).collect();
            }
            "auth" if fields.len() >= 2 => p.auth = fields[1].to_string(),
            "key-direction" if fields.len() >= 2 => p.key_direction = fields[1].to_string(),
            "comp-lzo" => {
                p.comp_lzo = if fields.len() >= 2 {
                    fields[1].to_string()
                } else {
                    "yes".to_string()
                };
            }
            "mtu" if fields.len() >= 2 => p.mtu = fields[1].parse().unwrap_or(0),
            "ping" if fields.len() >= 2 => p.ping = fields[1].parse().unwrap_or(0),
            "ping-restart" if fields.len() >= 2 => {
                p.ping_restart = fields[1].parse().unwrap_or(0)
            }
            _ => {}
        }
    }
    p.ca = blocks.remove("ca").unwrap_or_default();
    p.cert = blocks.remove("cert").unwrap_or_default();
    p.key = blocks.remove("key").unwrap_or_default();
    p.tls_auth = blocks.remove("tls-auth").unwrap_or_default();
    p.tls_crypt = blocks.remove("tls-crypt").unwrap_or_default();
    p.tls_crypt_v2 = blocks.remove("tls-crypt-v2").unwrap_or_default();
    if p.dev.is_empty() {
        p.dev = "tun".into();
    }
    if p.proto.is_empty() {
        p.proto = "tcp".into();
    }
    if p.remote.is_empty() || p.port == 0 {
        return Err("profile has no remote".into());
    }
    if p.ca.is_empty() || p.cert.is_empty() || p.key.is_empty() {
        return Err("profile missing inline credentials".into());
    }
    Ok(p)
}

fn json_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn ovpn_proxy_yaml(name: &str, p: &OvpnProfile, front: &str) -> String {
    let mut b = String::new();
    b.push_str(&format!(
        "  - name: {}\n    type: openvpn\n    server: {}\n    port: {}\n    proto: {}\n    dev: {}\n",
        json_quote(name),
        json_quote(&p.remote),
        p.port,
        json_quote(&p.proto),
        json_quote(&p.dev)
    ));
    if !p.cipher.is_empty() {
        b.push_str(&format!("    cipher: {}\n", json_quote(&p.cipher)));
    }
    if !p.data_ciphers.is_empty() {
        let arr = serde_json::to_string(&p.data_ciphers).unwrap_or_else(|_| "[]".into());
        b.push_str(&format!("    data-ciphers: {arr}\n"));
    }
    if !p.auth.is_empty() {
        b.push_str(&format!("    auth: {}\n", json_quote(&p.auth)));
    }
    if !p.key_direction.is_empty() {
        b.push_str(&format!("    key-direction: {}\n", json_quote(&p.key_direction)));
    }
    if !p.comp_lzo.is_empty() {
        b.push_str(&format!("    comp-lzo: {}\n", json_quote(&p.comp_lzo)));
    }
    if !p.ca.is_empty() {
        b.push_str(&format!("    ca: {}\n", json_quote(&p.ca)));
    }
    if !p.cert.is_empty() {
        b.push_str(&format!("    cert: {}\n", json_quote(&p.cert)));
    }
    if !p.key.is_empty() {
        b.push_str(&format!("    key: {}\n", json_quote(&p.key)));
    }
    if !p.tls_auth.is_empty() {
        b.push_str(&format!("    tls-auth: {}\n", json_quote(&p.tls_auth)));
    }
    if !p.tls_crypt.is_empty() {
        b.push_str(&format!("    tls-crypt: {}\n", json_quote(&p.tls_crypt)));
    }
    if !p.tls_crypt_v2.is_empty() {
        b.push_str(&format!("    tls-crypt-v2: {}\n", json_quote(&p.tls_crypt_v2)));
    }
    b.push_str(&format!(
        "    udp: true\n    handshake-timeout: {OVPN_BATCH_HANDSHAKE_TO}\n    dialer-proxy: {}\n",
        json_quote(front)
    ));
    b
}

/// Conservative TUN MTU for a TCP OpenVPN relay nested behind the WARP /
/// subscription carrier: smaller inner TCP segments reduce TCP-over-TCP
/// retransmission coupling (single-layer Go used 1160; nested TCP caps 1100).
pub const TCP_NESTED_MTU_CAP: i32 = 1100;

/// Render one VPN Gate relay as mihomo's `openvpn` outbound chained behind
/// `dialer` (the WARP base proxy or the active subscription node). Mirrors the
/// Go client's `mihomoOpenVPNProxy`: inline PEM blocks, keepalive watchdog
/// (`ping`/`ping-restart`), capped MTU for the nested link, `udp: true` and a
/// 30 s handshake ceiling. Both TCP and UDP relays are supported: mihomo's
/// `dialer-proxy` forwards UDP through WireGuard / MASQUE (and UDP-capable
/// subscription nodes), so UDP relays avoid TCP-over-TCP entirely.
pub fn render_openvpn_exit_yaml(
    name: &str,
    profile_b64: &str,
    dialer: &str,
    cap_mtu: i32,
    handshake_timeout: u32,
) -> Result<String, String> {
    let raw = decode_profile_b64(profile_b64)
        .ok_or_else(|| "OpenVPN 节点 profile 不是有效的 base64".to_string())?;
    let mut p = parse_ovpn_profile(&raw)?;
    if p.comp_lzo == "no" {
        p.comp_lzo.clear();
    }
    if p.proto != "tcp" && p.proto != "udp" {
        return Err(format!("不支持的 OpenVPN 传输协议: {}", p.proto));
    }
    // Nested link: the inner TUN MTU must fit the outer carrier (WARP WG /
    // subscription node). TCP relays take a lower cap so each inner TCP
    // segment is smaller (less TCP-over-TCP retransmission coupling); UDP
    // relays (no TCP-over-TCP) keep the normal cap.
    let cap = if p.proto == "udp" {
        cap_mtu
    } else {
        cap_mtu.min(TCP_NESTED_MTU_CAP)
    };
    if cap > 0 && (p.mtu <= 0 || p.mtu > cap) {
        p.mtu = cap;
    }
    let ping = if p.ping > 0 { p.ping } else { 10 };
    let mut restart = if p.ping_restart > 0 { p.ping_restart } else { 60 };
    if restart <= ping {
        restart = ping * 6;
    }
    // UDP relays over the WARP netstack are much less reliable than TCP in
    // practice: cap the handshake wait at 15 s so a dead UDP relay does not
    // eat the whole per-attempt budget.
    let handshake_timeout = if p.proto == "udp" {
        handshake_timeout.min(15)
    } else {
        handshake_timeout
    };
    let mut b = String::new();
    b.push_str(&format!(
        "  - name: {}\n    type: openvpn\n    server: {}\n    port: {}\n    proto: {}\n    dev: {}\n",
        json_quote(name),
        json_quote(&p.remote),
        p.port,
        json_quote(&p.proto),
        json_quote(&p.dev)
    ));
    if !p.cipher.is_empty() {
        b.push_str(&format!("    cipher: {}\n", json_quote(&p.cipher)));
    }
    if !p.data_ciphers.is_empty() {
        let arr = serde_json::to_string(&p.data_ciphers).unwrap_or_else(|_| "[]".into());
        b.push_str(&format!("    data-ciphers: {arr}\n"));
    }
    if !p.auth.is_empty() {
        b.push_str(&format!("    auth: {}\n", json_quote(&p.auth)));
    }
    for (key, val) in [
        ("ca", &p.ca),
        ("cert", &p.cert),
        ("key", &p.key),
        ("tls-auth", &p.tls_auth),
        ("tls-crypt", &p.tls_crypt),
        ("tls-crypt-v2", &p.tls_crypt_v2),
    ] {
        if !val.is_empty() {
            b.push_str(&format!("    {key}: {}\n", json_quote(val)));
        }
    }
    if !p.key_direction.is_empty() {
        b.push_str(&format!(
            "    key-direction: {}\n",
            json_quote(&p.key_direction)
        ));
    }
    if !p.comp_lzo.is_empty() {
        b.push_str(&format!("    comp-lzo: {}\n", json_quote(&p.comp_lzo)));
    }
    if p.mtu > 0 {
        b.push_str(&format!("    mtu: {}\n", p.mtu));
    }
    b.push_str(&format!(
        "    ping: {ping}\n    ping-restart: {restart}\n    udp: true\n    handshake-timeout: {handshake_timeout}\n    dialer-proxy: {}\n",
        json_quote(dialer)
    ));
    Ok(b)
}

// ---------------------------------------------------------------------------
// vpngate-list-mirror rolling pool (GeorgeXie2333/vpngate-list-mirror)
//
// The official API lists ~100 relays / 10-12 countries. The community mirror
// keeps absent observations for up to 7 days (curated pool), ships complete
// OpenVPN configs per content hash, and records server-side real OpenVPN +
// HTTPS verification (`vpn_probe`). We ingest only verified TCP relays,
// ordered by verification latency and capped per country (30), which turns
// 4,949 raw entries into ~180 reliable relays across ~34 countries.
// ---------------------------------------------------------------------------

pub const MIRROR_CONFIG_CDN: &str = "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/";
pub const MIRROR_CONFIG_CDN2: &str = "https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/";
const MIRROR_POOL_URLS: &[&str] = &[
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/pool/servers.json",
    "https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/pool/servers.json",
    "https://gcore.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/pool/servers.json",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/servers.json",
];
/// No per-country cap: every recently verified TCP relay from the mirror pool
/// is kept (user rule: a country with 100 relays must be able to test all 100).
pub const MIRROR_PER_COUNTRY_CAP: usize = usize::MAX;
const MIRROR_VERIFIED_MAX_AGE_SECS: i64 = 7 * 24 * 3600;

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse `YYYY-MM-DDTHH:MM:SS[.fff]Z` into Unix seconds.
fn parse_iso_utc(s: &str) -> Option<i64> {
    let b = s.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> {
        std::str::from_utf8(&b[a..z]).ok()?.parse::<i64>().ok()
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, se) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

/// Fetch the mirror rolling pool through the front proxy, filter to relays
/// with a recent server-side verified TCP probe, cap each country at
/// `MIRROR_PER_COUNTRY_CAP` (sorted by probe connect/https latency then
/// score), and run a provisional ip-api classification (the second API runs
/// when the relay's profile is fetched).
pub fn fetch_mirror_pool(
    proxy_port: u16,
    log: &mut dyn FnMut(&str),
) -> Result<Vec<VpnGateNode>, String> {
    let mut body: Option<String> = None;
    let mut last_err = String::new();
    for url in MIRROR_POOL_URLS {
        match curl_text(proxy_port, &[url], 90) {
            Some(t) if t.len() > 100_000 => {
                log(&format!(
                    "镜像池元数据下载成功（{:.1} MB，{}）",
                    t.len() as f64 / 1048576.0,
                    url.split('/').nth(2).unwrap_or("cdn")
                ));
                body = Some(t);
                break;
            }
            Some(t) => last_err = format!("响应过小（{} 字节）", t.len()),
            None => last_err = format!("{url} 不可达"),
        }
    }
    let body = body.ok_or_else(|| format!("镜像节点池下载失败: {last_err}"))?;
    let root: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("镜像池 JSON 解析失败: {e}"))?;
    let servers = root
        .get("servers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "镜像池缺少 servers 数组".to_string())?;
    let raw_count = servers.len();
    let now = now_secs() as i64;
    let mut by_country: std::collections::BTreeMap<String, Vec<(i64, i64, i64, VpnGateNode)>> =
        std::collections::BTreeMap::new();
    let mut verified_tcp = 0usize;
    let mut verified_udp = 0usize;
    // Verified UDP entries publish no probe_targets: their remote port only
    // exists inside the OpenVPN profile, so their configs are fetched now and
    // parsed for the port (50ish entries, ~13 KB each).
    let mut udp_pending: Vec<UdpPending> = Vec::new();
    for entry in servers {
        let probe = entry.get("vpn_probe").cloned().unwrap_or_default();
        if probe.get("status").and_then(|v| v.as_str()) != Some("verified") {
            continue;
        }
        let protocol = match probe.get("protocol").and_then(|v| v.as_str()) {
            Some("tcp") => "tcp",
            Some("udp") => "udp",
            _ => continue,
        };
        let Some(checked_at) = probe
            .get("checked_at")
            .and_then(|v| v.as_str())
            .and_then(parse_iso_utc)
        else {
            continue;
        };
        if now - checked_at > MIRROR_VERIFIED_MAX_AGE_SECS {
            continue;
        }
        let sha = entry
            .get("openvpn_config_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if sha.is_empty() {
            continue;
        }
        let ip = entry
            .get("ip")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if ip.is_empty() {
            continue;
        }
        let cc = entry
            .get("country_code")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if cc.is_empty() {
            continue;
        }
        let connect_ms = probe.get("connect_ms").and_then(|v| v.as_i64()).unwrap_or(99_999);
        let https_ms = probe.get("https_ms").and_then(|v| v.as_i64()).unwrap_or(99_999);
        let score = entry.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
        if protocol == "udp" {
            verified_udp += 1;
            udp_pending.push(UdpPending {
                host_name: entry
                    .get("hostname")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                ip,
                country_long: entry
                    .get("country_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                country_short: cc,
                ping_ms: entry.get("ping_ms").and_then(|v| v.as_i64()).unwrap_or(9999),
                speed: entry.get("speed_bps").and_then(|v| v.as_i64()).unwrap_or(0),
                score,
                operator: entry
                    .get("operator")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                sha: sha.to_string(),
                connect_ms,
                https_ms,
            });
            continue;
        }
        let port = entry
            .get("probe_targets")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|t| t.get("port"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        if port == 0 {
            continue;
        }
        verified_tcp += 1;
        let node = VpnGateNode {
            host_name: entry
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            ip,
            port,
            proto: "tcp".into(),
            country_long: entry
                .get("country_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            country_short: cc.clone(),
            ping_ms: entry.get("ping_ms").and_then(|v| v.as_i64()).unwrap_or(9999),
            latency_ms: 0,
            speed: entry.get("speed_bps").and_then(|v| v.as_i64()).unwrap_or(0),
            score,
            operator: String::new(),
            profile: String::new(),
            profile_sha: sha.to_string(),
            class: classify_node(
                entry.get("hostname").and_then(|v| v.as_str()).unwrap_or(""),
                entry.get("operator").and_then(|v| v.as_str()).unwrap_or(""),
            ),
        };
        by_country
            .entry(cc)
            .or_default()
            .push((connect_ms, https_ms, -score, node));
    }
    // Fetch the UDP profiles now so their real remote port is known (the
    // mirror's UDP entries carry no probe_targets).
    if !udp_pending.is_empty() {
        let results: std::sync::Mutex<Vec<(usize, String)>> = std::sync::Mutex::new(Vec::new());
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = 16.min(udp_pending.len());
        let pend = &udp_pending;
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let results = &results;
                let next = &next;
                scope.spawn(move || loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k >= pend.len() {
                        break;
                    }
                    if let Some(b64) = fetch_mirror_config_b64(proxy_port, &pend[k].sha)
                        && let Ok(mut g) = results.lock()
                    {
                        g.push((k, b64));
                    }
                });
            }
        });
        let got = results.into_inner().unwrap_or_default();
        for (k, b64) in got {
            let u = &udp_pending[k];
            let Some(raw) = decode_profile_b64(&b64) else {
                continue;
            };
            let Ok(prof) = parse_ovpn_profile(&raw) else {
                continue;
            };
            if prof.proto != "udp" || prof.remote != u.ip || prof.port == 0 {
                continue;
            }
            let node = VpnGateNode {
                host_name: u.host_name.clone(),
                ip: u.ip.clone(),
                port: prof.port,
                proto: "udp".into(),
                country_long: u.country_long.clone(),
                country_short: u.country_short.clone(),
                ping_ms: u.ping_ms,
                latency_ms: 0,
                speed: u.speed,
                score: u.score,
                operator: u.operator.clone(),
                profile: b64,
                profile_sha: u.sha.clone(),
                class: classify_node(&u.host_name, &u.operator),
            };
            let key = node.country_short.clone();
            by_country
                .entry(key)
                .or_default()
                .push((u.connect_ms, u.https_ms, -u.score, node));
        }
    }
    let mut out: Vec<VpnGateNode> = Vec::new();
    let countries = by_country.len();
    for (_, mut list) in by_country {
        list.sort_by_key(|(c, h, neg_s, _)| (*c, *h, *neg_s));
        let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (_, _, _, n) in list {
            if seen_ids.insert(n.id()) {
                out.push(n);
            }
        }
    }
    let provisional = classify_api1_provisional(&mut out, proxy_port);
    log(&format!(
        "镜像池过滤: {} 条原始 → {} 条已验证 TCP + {} 条已验证 UDP（不设每国上限）→ {} 节点 / {} 国（ip-api 初分类更新 {}）",
        raw_count,
        verified_tcp,
        verified_udp,
        out.len(),
        countries,
        provisional
    ));
    Ok(out)
}

/// Batch ip-api lookup through the proxy (API 1). Returns ip -> row.
fn fetch_ipapi_batch(
    ips: &[String],
    proxy_port: u16,
) -> std::collections::HashMap<String, serde_json::Value> {
    let mut map = std::collections::HashMap::new();
    for chunk in ips.chunks(100) {
        let body: Vec<serde_json::Value> = chunk
            .iter()
            .map(|ip| serde_json::json!({ "query": ip }))
            .collect();
        let body = serde_json::to_string(&body).unwrap_or_default();
        let Some(text) = curl_text(
            proxy_port,
            &[
                "-X",
                "POST",
                "http://ip-api.com/batch?fields=status,query,isp,org,as,hosting,proxy,mobile",
                "-H",
                "Content-Type: application/json",
                "-d",
                &body,
            ],
            25,
        ) else {
            continue;
        };
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
            for row in arr {
                if let Some(ip) = row.get("query").and_then(|x| x.as_str()) {
                    map.insert(ip.to_string(), row);
                }
            }
        }
    }
    map
}

fn classify_api1_provisional(nodes: &mut [VpnGateNode], proxy_port: u16) -> usize {
    let mut ips: Vec<String> = Vec::new();
    for n in nodes.iter() {
        if !n.ip.is_empty() && !ips.contains(&n.ip) {
            ips.push(n.ip.clone());
        }
    }
    let api1 = fetch_ipapi_batch(&ips, proxy_port);
    let mut changed = 0usize;
    for n in nodes.iter_mut() {
        let old = n.class.clone();
        let host = n.host_name.to_ascii_lowercase();
        if host.starts_with("public-vpn") {
            n.class = "datacenter".into();
        } else if let Some(v) = api1.get(&n.ip) {
            let hosting = v.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false);
            let proxy = v.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false);
            let blob = format!(
                "{} {} {}",
                v.get("isp").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("org").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("as").and_then(|x| x.as_str()).unwrap_or("")
            )
            .to_ascii_lowercase();
            let asn = v.get("as").and_then(|x| x.as_str()).and_then(parse_asn_num);
            let dc_kw = contains_any(&blob, DC_KEYWORDS)
                || asn.is_some_and(|a| HARD_DC_ASN.contains(&a));
            n.class = if (hosting && dc_kw) || (proxy && dc_kw) || (hosting && !contains_any(&blob, RESIDENTIAL_BRANDS)) {
                "datacenter".into()
            } else {
                "residential".into()
            };
        }
        if n.class != old {
            changed += 1;
        }
    }
    changed
}

/// Lazily download OpenVPN profiles (`pool/configs/<sha>.json`) for mirror
/// nodes that do not have one yet, then run the full two-API class check on
/// the subset (selected country / connect candidates). Updates `nodes` in
/// place and merges the result into the cached node list. Returns the number
/// of profiles fetched.
struct UdpPending {
    host_name: String,
    ip: String,
    country_long: String,
    country_short: String,
    ping_ms: i64,
    speed: i64,
    score: i64,
    operator: String,
    sha: String,
    connect_ms: i64,
    https_ms: i64,
}

/// Download one mirror-pool OpenVPN profile (`pool/configs/<sha>.json`) through
/// the front proxy and return its `openvpn_config_base64`.
fn fetch_mirror_config_b64(proxy_port: u16, sha: &str) -> Option<String> {
    let sha = sha.trim();
    if sha.is_empty() {
        return None;
    }
    for base in [MIRROR_CONFIG_CDN, MIRROR_CONFIG_CDN2] {
        let url = format!("{base}pool/configs/{sha}.json");
        let Some(text) = curl_text(proxy_port, &[&url], 10) else {
            continue;
        };
        if let Some(b64) = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("openvpn_config_base64")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
        {
            return Some(b64);
        }
    }
    None
}

pub fn ensure_mirror_profiles(
    nodes: &mut [VpnGateNode],
    proxy_port: u16,
    max: usize,
    log: &mut dyn FnMut(&str),
) -> usize {
    let need: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.profile.trim().is_empty() && !n.profile_sha.trim().is_empty())
        .map(|(i, _)| i)
        .take(max)
        .collect();
    if need.is_empty() {
        return 0;
    }
    let results: std::sync::Mutex<Vec<(usize, String)>> = std::sync::Mutex::new(Vec::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = 6.min(need.len().max(1));
    let need_shas: Vec<String> = need
        .iter()
        .map(|&i| nodes[i].profile_sha.trim().to_string())
        .collect();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let results = &results;
            let next = &next;
            let need = &need;
            let need_shas = &need_shas;
            scope.spawn(move || loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if k >= need.len() {
                    break;
                }
                let idx = need[k];
                let sha = need_shas[k].clone();
                let b64 = fetch_mirror_config_b64(proxy_port, &sha).unwrap_or_default();
                if !b64.is_empty()
                    && let Ok(mut g) = results.lock()
                {
                    g.push((idx, b64));
                }
            });
        }
    });
    let got = results.into_inner().unwrap_or_default();
    for (idx, b64) in got.iter() {
        nodes[*idx].profile = b64.clone();
    }
    log(&format!(
        "已获取 {}/{} 个节点配置（镜像池懒加载）",
        got.len(),
        need.len()
    ));
    if !got.is_empty() {
        let changed = enrich_classes_with_proxy(nodes, proxy_port, log);
        log(&format!(
            "已对 {} 个节点完成 ip-api + ipwho.is 双 API 校验（分类更新 {}）",
            nodes.len(),
            changed
        ));
        merge_cache_nodes(nodes);
    }
    got.len()
}

/// Merge updated nodes (profile/class/profile_sha) back into the full cache.
pub fn merge_cache_nodes(updated: &[VpnGateNode]) {
    let Ok(raw) = std::fs::read(cache_path()) else {
        return;
    };
    let Ok(file) = serde_json::from_slice::<CacheFile>(&raw) else {
        return;
    };
    if file.nodes.is_empty() {
        return;
    }
    let map: std::collections::HashMap<String, &VpnGateNode> =
        updated.iter().map(|n| (n.id(), n)).collect();
    let mut nodes = file.nodes;
    for n in nodes.iter_mut() {
        if let Some(u) = map.get(&n.id()) {
            if !u.profile.trim().is_empty() {
                n.profile = u.profile.clone();
            }
            if !u.class.trim().is_empty() {
                n.class = u.class.clone();
            }
            if !u.profile_sha.trim().is_empty() {
                n.profile_sha = u.profile_sha.clone();
            }
        }
    }
    let _ = save_cache(&nodes);
}

// ---------------------------------------------------------------------------
// Relay memory: actual local connection failures only.
// ---------------------------------------------------------------------------

const RELAY_FAIL_TTL_SECS: u64 = 10 * 60;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RelayMemory {
    // Unknown legacy speed/degradation fields are ignored when reading old files.
    #[serde(default)]
    failed: std::collections::HashMap<String, u64>,
}

static RELAY_MEMORY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn relay_memory_path() -> PathBuf {
    crate::data_dir().join("vpngate-relay-memory.json")
}

fn load_memory_locked() -> RelayMemory {
    let mut m: RelayMemory = std::fs::read(relay_memory_path())
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    let now = now_secs();
    m.failed
        .retain(|_, at| now.saturating_sub(*at) < RELAY_FAIL_TTL_SECS);
    m
}

fn save_memory_locked(m: &RelayMemory) {
    let path = relay_memory_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(raw) = serde_json::to_vec(m) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, raw).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// Mark a relay as failed (skipped for 10 minutes unless pinned).
pub fn mark_relay_failed(id: &str) {
    if id.is_empty() {
        return;
    }
    let _g = RELAY_MEMORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = load_memory_locked();
    m.failed.insert(id.to_string(), now_secs());
    save_memory_locked(&m);
}

/// Resolve the ordered OpenVPN relay candidates for a connect. A pinned node
/// (`ip:port:proto`) goes first when it still exists; a node that vanished
/// after a refresh is logged and skipped (the user's pin is preserved, Go
/// behaves the same). Then all usable TCP/UDP relays of `region` (ISO code)
/// follow ordered by VPN Gate's published latency and protocol preference;
/// relays that failed to start recently are skipped. Capped at 10.
pub fn resolve_exit_candidates(node_id: &str, region: &str) -> Result<Vec<VpnGateNode>, String> {
    resolve_exit_candidates_pref(node_id, region, false)
}

/// Like [`resolve_exit_candidates`], but with `prefer_tcp` every TCP relay is
/// ranked ahead of every UDP relay. Subscription underlays (WS/gRPC nodes)
/// cannot carry UDP, so the subscription + OpenVPN path must pick TCP first
/// (Android lesson: UDP OpenVPN behind a WS node never links).
pub fn resolve_exit_candidates_pref(
    node_id: &str,
    region: &str,
    prefer_tcp: bool,
) -> Result<Vec<VpnGateNode>, String> {
    let nodes = load_cached();
    let usable = |n: &&VpnGateNode| {
        (n.is_tcp() || n.is_udp())
            && (!n.profile.trim().is_empty() || !n.profile_sha.trim().is_empty())
    };
    let mem = {
        let _g = RELAY_MEMORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        load_memory_locked()
    };
    let mut out: Vec<VpnGateNode> = Vec::new();
    let id = node_id.trim();
    if !id.is_empty() {
        // A pinned (fixed) node is used EXCLUSIVELY: no fallback to other
        // relays, no automatic switching when it stalls. If it vanished from
        // the refreshed list we fail with a clear message so the user can
        // reselect (or switch to Auto, which does rotate candidates).
        return match nodes.iter().find(|n| n.id() == id && usable(n)) {
            Some(n) => {
                log::info!("openvpn: 使用固定节点 {id}（不自动切换其他节点）");
                Ok(vec![n.clone()])
            }
            None => Err(format!(
                "固定节点 {id} 不在当前节点列表中（可能已下线）：请刷新节点后重新选择，或改用「自动选择」"
            )),
        };
    }
    let region_up = region.trim().to_ascii_uppercase();
    let mut base: Vec<VpnGateNode> = Vec::new();
    if !region_up.is_empty() {
        for n in nodes
            .iter()
            .filter(|n| usable(n) && n.country_short.eq_ignore_ascii_case(&region_up))
        {
            base.push(n.clone());
        }
        if base.is_empty() && !out.is_empty() {
            // pinned relay still valid; no extra region relay needed
        } else if base.is_empty() {
            log::warn!("openvpn: {region_up} 地区当前没有可用节点，改用自动选择");
        }
    }
    if base.is_empty() {
        for n in nodes.iter().filter(usable) {
            base.push(n.clone());
        }
    }
    let total_base = base.len();
    // Failure memory: skip relays that just failed, unless that would drop
    // everything (then try them again rather than refusing to connect).
    let mut filtered: Vec<VpnGateNode> = base
        .iter()
        .filter(|n| !mem.failed.contains_key(&n.id()))
        .cloned()
        .collect();
    if filtered.is_empty() {
        filtered = base;
    }
    let _ = total_base;
    // Use only VPN Gate's published node latency and protocol preference; no
    // locally measured exit speed or health score participates in selection.
    let proto_rank = |n: &VpnGateNode| if n.is_tcp() { 0u8 } else { 1u8 };
    let ping_rank = |n: &VpnGateNode| {
        if n.ping_ms >= 0 { n.ping_ms } else { i32::MAX }
    };
    filtered.sort_by(|a, b| {
        if prefer_tcp {
            proto_rank(a)
                .cmp(&proto_rank(b))
                .then_with(|| ping_rank(a).cmp(&ping_rank(b)))
        } else {
            ping_rank(a)
                .cmp(&ping_rank(b))
                .then_with(|| proto_rank(a).cmp(&proto_rank(b)))
        }
    });
    let keyed = filtered;
    for n in keyed {
        if !out.iter().any(|x| x.id() == n.id()) {
            out.push(n);
        }
    }
    if out.is_empty() {
        return Err("当前 VPN Gate 列表没有可用的 TCP 节点，请点击「刷新节点」".into());
    }
    out.truncate(10);
    Ok(out)
}

/// First candidate of [`resolve_exit_candidates`] (legacy helper).
pub fn resolve_exit_node(node_id: &str, region: &str) -> Result<VpnGateNode, String> {
    let mut list = resolve_exit_candidates(node_id, region)?;
    Ok(list.remove(0))
}

// ---------------------------------------------------------------------------
// Cross-API residential / datacenter classification (ip-api.com + ipwho.is)
// ---------------------------------------------------------------------------

const HARD_DC_ASN: &[i64] = &[
    16509, 14618, 15169, 396982, 8075, 13335, 14061, 20473, 63949, 16276, 24940, 51167, 9009,
    36352, 53667, 29802, 40676, 46844, 62240,
];

const DC_KEYWORDS: &[&str] = &[
    "hosting", "cloud", "server", "datacenter", "data center", "data-centre", "colocation",
    " vps", "vps ", "vps.", "dedicated", " idc", "amazon", "google llc", "microsoft", "oracle",
    "digitalocean", "linode", "vultr", "hetzner", "ovh", "contabo", "alibaba", "tencent",
    "cloudflare", "choopa", "leaseweb", "m247", "psychz", "quadranet", "colocrossing",
    "softether", "proton", "ovhcloud", "scaleway", "upcloud", "packethub", "tzulo", "hostwinds",
];

const RESIDENTIAL_BRANDS: &[&str] = &[
    "korea telecom", "kt corporation", "sk broadband", "skb-as-kr", "lg u+", "lgu+", "lg uplus",
    "softbank", "kddi", "comcast", "charter", "spectrum", "frontier", "fidium",
    "consolidated communications", "so-net", "sony network communications", "jcom",
    "chubu telecommunications", "commufa", "ctcx", "asahi net", "asahi-net", "ocn",
    "ntt-me", "wakwak", "xephion", "rostelecom", "er-telecom", "wave broadband",
    "cable & wireless panama", "lg powercomm", "powervis", "lg hellovision", "hellovision",
    "cjckn", "cmb kwangju", "biglobe", "plala", "nifty", "@nifty", "orange", "etisalat",
    "arteria", "hawaiian telcom", "tt dotcom", "ttnet", "ntt docomo", "docomo", "au one net",
    "china telecom", "china unicom", "china mobile", "chinanet",
];

fn contains_any(blob: &str, kws: &[&str]) -> bool {
    kws.iter().any(|k| blob.contains(k))
}

fn parse_asn_num(s: &str) -> Option<i64> {
    let s = s.trim().to_ascii_uppercase();
    let rest = s.strip_prefix("AS")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().ok()
}

fn curl_text(proxy_port: u16, args: &[&str], timeout_secs: u32) -> Option<String> {
    let mut cmd = std::process::Command::new("curl.exe");
    cmd.args([
        "-sS",
        "-L",
        "--http1.1",
        "-m",
        &timeout_secs.to_string(),
        "-x",
        &format!("http://127.0.0.1:{proxy_port}"),
    ]);
    cmd.args(args);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

struct Api2Info {
    asn: i64,
    blob: String,
}

fn fetch_ipwho(ips: &[String], proxy_port: u16) -> std::collections::HashMap<String, Api2Info> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let results: std::sync::Mutex<std::collections::HashMap<String, Api2Info>> =
        std::sync::Mutex::new(std::collections::HashMap::new());
    let next = AtomicUsize::new(0);
    let workers = 10.min(ips.len().max(1));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let results = &results;
            let next = &next;
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= ips.len() {
                    break;
                }
                let ip = &ips[i];
                let url = format!("https://ipwho.is/{ip}");
                let Some(text) = curl_text(proxy_port, &[&url], 8) else {
                    continue;
                };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if v.get("success").and_then(|x| x.as_bool()) != Some(true) {
                    continue;
                }
                let Some(conn) = v.get("connection") else {
                    continue;
                };
                let asn = conn.get("asn").and_then(|x| x.as_i64()).unwrap_or(0);
                let blob = format!(
                    "{} {} {}",
                    conn.get("org").and_then(|x| x.as_str()).unwrap_or(""),
                    conn.get("isp").and_then(|x| x.as_str()).unwrap_or(""),
                    conn.get("domain").and_then(|x| x.as_str()).unwrap_or("")
                )
                .to_ascii_lowercase();
                if let Ok(mut g) = results.lock() {
                    g.insert(ip.clone(), Api2Info { asn, blob });
                }
            });
        }
    });
    results.into_inner().unwrap_or_default()
}

/// Fetch both APIs through the front proxy and classify every relay as
/// `residential` (家宽) or `datacenter` (机房):
/// - API 1: ip-api.com batch (`hosting` / `proxy` / `mobile` / ASN / org)
/// - API 2: ipwho.is (`connection.asn` / org / isp / domain)
///
/// Datacenter requires two independent signals (or one signal with no
/// residential evidence); consumer-ISP brands / mobile flags on either API
/// veto a single hosting guess. `public-vpn-*` hosts stay datacenter.
pub fn enrich_classes_with_proxy(
    nodes: &mut [VpnGateNode],
    proxy_port: u16,
    log: &mut dyn FnMut(&str),
) -> usize {
    let mut ips: Vec<String> = Vec::new();
    for n in nodes.iter() {
        if !n.ip.is_empty() && !ips.contains(&n.ip) {
            ips.push(n.ip.clone());
        }
    }
    if ips.is_empty() {
        return 0;
    }
    // API 1: ip-api batch (max 100 queries per call)
    let mut api1: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    for chunk in ips.chunks(100) {
        let body: Vec<serde_json::Value> = chunk
            .iter()
            .map(|ip| serde_json::json!({ "query": ip }))
            .collect();
        let body = serde_json::to_string(&body).unwrap_or_default();
        let Some(text) = curl_text(
            proxy_port,
            &[
                "-X",
                "POST",
                "http://ip-api.com/batch?fields=status,query,isp,org,as,hosting,proxy,mobile",
                "-H",
                "Content-Type: application/json",
                "-d",
                &body,
            ],
            25,
        ) else {
            log("ip-api batch request failed");
            continue;
        };
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
            for row in arr {
                if let Some(ip) = row.get("query").and_then(|x| x.as_str()) {
                    api1.insert(ip.to_string(), row);
                }
            }
        }
    }
    // API 2: ipwho.is per IP concurrently
    let api2 = fetch_ipwho(&ips, proxy_port);
    log(&format!(
        "class cross-check: ip-api {} ips, ipwho.is {} ips",
        api1.len(),
        api2.len()
    ));
    let mut changed = 0usize;
    for n in nodes.iter_mut() {
        let old = n.class.clone();
        let new_class = classify_cross(n, api1.get(&n.ip), api2.get(&n.ip));
        if new_class != old {
            changed += 1;
        }
        n.class = new_class.to_string();
    }
    changed
}

fn classify_cross(
    n: &VpnGateNode,
    a1: Option<&serde_json::Value>,
    a2: Option<&Api2Info>,
) -> &'static str {
    let host = n.host_name.to_ascii_lowercase();
    let op = n.operator.to_ascii_lowercase();
    if host.starts_with("public-vpn") || op.contains("daiyuu nobori") || op.contains("academic use") {
        return "datacenter";
    }
    let mut dc_score = 0i32;
    let mut res_score = 0i32;
    if let Some(v) = a1 {
        let hosting = v.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false);
        let proxy = v.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false);
        let mobile = v.get("mobile").and_then(|x| x.as_bool()).unwrap_or(false);
        let blob = format!(
            "{} {} {}",
            v.get("isp").and_then(|x| x.as_str()).unwrap_or(""),
            v.get("org").and_then(|x| x.as_str()).unwrap_or(""),
            v.get("as").and_then(|x| x.as_str()).unwrap_or("")
        )
        .to_ascii_lowercase();
        let asn = v.get("as").and_then(|x| x.as_str()).and_then(parse_asn_num);
        if hosting || proxy {
            dc_score += 1;
        }
        if contains_any(&blob, DC_KEYWORDS) || asn.is_some_and(|a| HARD_DC_ASN.contains(&a)) {
            dc_score += 1;
        }
        if mobile || contains_any(&blob, RESIDENTIAL_BRANDS) {
            res_score += 1;
        }
    }
    if let Some(info) = a2 {
        if info.asn > 0 && HARD_DC_ASN.contains(&info.asn) {
            dc_score += 1;
        }
        if contains_any(&info.blob, DC_KEYWORDS) {
            dc_score += 1;
        }
        if contains_any(&info.blob, RESIDENTIAL_BRANDS) {
            res_score += 1;
        }
    }
    // No API data at all: fall back to the offline heuristic.
    if a1.is_none() && a2.is_none() {
        return if classify_node(&n.host_name, &n.operator) == "datacenter" {
            "datacenter"
        } else {
            "residential"
        };
    }
    if dc_score >= 2 || (dc_score >= 1 && res_score == 0) {
        "datacenter"
    } else {
        "residential"
    }
}

#[cfg(test)]
mod tests {
    use super::*;



    #[test]
    fn openvpn_render_accepts_udp_and_caps_tcp_mtu() {
        use base64::Engine;
        let tcp = "client\nproto tcp\nremote 1.2.3.4 443\ndev tun\ncipher AES-128-CBC\nauth SHA1\n<ca>\nCA\n</ca>\n<cert>\nC\n</cert>\n<key>\nK\n</key>\n";
        let udp = "client\nproto udp\nremote 5.6.7.8 1195\ndev tun\ncipher AES-128-CBC\nauth SHA1\n<ca>\nCA\n</ca>\n<cert>\nC\n</cert>\n<key>\nK\n</key>\n";
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let y_tcp = render_openvpn_exit_yaml("X", &b64(tcp), "WG WARP", 1160, 30).unwrap();
        assert!(y_tcp.contains("proto: \"tcp\""), "{y_tcp}");
        assert!(y_tcp.contains("mtu: 1100"), "{y_tcp}");
        let y_udp = render_openvpn_exit_yaml("X", &b64(udp), "WG WARP", 1160, 30).unwrap();
        assert!(y_udp.contains("proto: \"udp\""), "{y_udp}");
        assert!(y_udp.contains("mtu: 1160"), "{y_udp}");
        assert!(y_udp.contains("dialer-proxy: \"WG WARP\""), "{y_udp}");
    }

    #[test]
    fn embedded_list_is_populated() {
        let nodes = load_cached();
        assert!(nodes.len() >= 50, "embedded snapshot nodes={}", nodes.len());
        assert!(nodes.iter().any(|n| n.country_short == "JP"));
        assert!(nodes.iter().all(|n| n.port > 0 && !n.ip.is_empty()));
    }

    #[test]
    #[ignore]
    fn fetch_live_via_local_proxy() {
        let port: u16 = std::env::var("XEHN_TEST_PROXY_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(17995);
        let nodes = fetch_nodes(Some(port)).expect("fetch VPN Gate via proxy");
        assert!(nodes.len() > 20, "nodes={}", nodes.len());
        eprintln!("fetched {} nodes", nodes.len());
    }

    #[test]
    fn parses_csv_rows_and_profile_port() {
        use base64::Engine;
        let profile = base64::engine::general_purpose::STANDARD
            .encode("client\nproto udp\nremote 1.2.3.4 1194\n");
        let line = format!(
            "host,1.2.3.4,100,42,5000000,Japan,JP,10,20,30,40,tcp,op,msg,{profile}"
        );
        let raw = format!("*vpn_servers\n#header\n{line}\n*\n");
        let nodes = parse_csv(&raw);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].port, 1194);
        assert_eq!(nodes[0].proto, "udp");
        assert_eq!(nodes[0].ping_ms, 42);
    }


}
