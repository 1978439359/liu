//! Psiphon egress region table.
//!
//! The built-in list was pulled from Psiphon's live server list on 2026-12-17
//! (`server_list_compressed` -> zlib -> hex JSON -> distinct `region` values)
//! and is shipped as the client's default list so the region picker works
//! before the first Psiphon session updates it. Once a Psiphon session connects
//! successfully the client re-fetches the official list and replaces the
//! cached table (`psiphon-regions.json`), mirroring the Go client's
//! `refreshPsiphonRegionsFromDataStore` / `savePsiphonRegions` flow.
//!
//! Order is grouped by common picks first, then alphabetical.

use std::path::PathBuf;

/// (ISO alpha-2, Chinese name, English name)
pub const PSIPHON_REGIONS: &[(&str, &str, &str)] = &[
    ("US", "美国", "United States"),
    ("GB", "英国", "United Kingdom"),
    ("JP", "日本", "Japan"),
    ("SG", "新加坡", "Singapore"),
    ("DE", "德国", "Germany"),
    ("FR", "法国", "France"),
    ("NL", "荷兰", "Netherlands"),
    ("CA", "加拿大", "Canada"),
    ("AU", "澳大利亚", "Australia"),
    ("IN", "印度", "India"),
    ("AT", "奥地利", "Austria"),
    ("BE", "比利时", "Belgium"),
    ("BR", "巴西", "Brazil"),
    ("CH", "瑞士", "Switzerland"),
    ("CZ", "捷克", "Czechia"),
    ("DK", "丹麦", "Denmark"),
    ("ES", "西班牙", "Spain"),
    ("ID", "印尼", "Indonesia"),
    ("IE", "爱尔兰", "Ireland"),
    ("IT", "意大利", "Italy"),
    ("LT", "立陶宛", "Lithuania"),
    ("NO", "挪威", "Norway"),
    ("PL", "波兰", "Poland"),
    ("RO", "罗马尼亚", "Romania"),
    ("RS", "塞尔维亚", "Serbia"),
    ("SE", "瑞典", "Sweden"),
];

/// Look up a region code in the built-in table.
pub fn psiphon_region(cc: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let cc = cc.trim().to_ascii_uppercase();
    PSIPHON_REGIONS.iter().copied().find(|r| r.0 == cc)
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct RegionsFile {
    #[serde(default)]
    at: String,
    #[serde(default)]
    regions: Vec<String>,
}

pub fn cache_path() -> PathBuf {
    crate::data_dir().join("psiphon-regions.json")
}

fn normalize_codes<I: IntoIterator<Item = String>>(codes: I) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in codes {
        let cc = raw.trim().to_ascii_uppercase();
        if cc.len() == 2
            && cc.chars().all(|c| c.is_ascii_alphabetic())
            && !out.iter().any(|x| x == &cc)
        {
            out.push(cc);
        }
    }
    out
}

/// Cached region codes (empty when no session has refreshed the list yet).
pub fn cached_codes() -> Vec<String> {
    let raw = match std::fs::read(cache_path()) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    serde_json::from_slice::<RegionsFile>(&raw)
        .map(|f| normalize_codes(f.regions))
        .unwrap_or_default()
}

/// Current region table: the cached list when present, otherwise the built-in
/// table. Unknown codes still get a row (code shown as the name) so a newly
/// added Psiphon region is never silently dropped.
pub fn list() -> Vec<(String, String, String)> {
    let codes = cached_codes();
    if codes.is_empty() {
        return PSIPHON_REGIONS
            .iter()
            .map(|(cc, zh, en)| ((*cc).to_string(), (*zh).to_string(), (*en).to_string()))
            .collect();
    }
    let mut known: Vec<(String, String, String)> = Vec::new();
    let mut unknown: Vec<(String, String, String)> = Vec::new();
    for cc in &codes {
        match psiphon_region(cc) {
            Some((_, zh, en)) => known.push((cc.clone(), zh.to_string(), en.to_string())),
            None => unknown.push((cc.clone(), cc.clone(), cc.clone())),
        }
    }
    // Keep the familiar built-in ordering for known regions, then append any
    // new codes alphabetically.
    known.sort_by_key(|(cc, _, _)| {
        PSIPHON_REGIONS
            .iter()
            .position(|r| r.0 == cc)
            .unwrap_or(usize::MAX)
    });
    unknown.sort_by(|a, b| a.0.cmp(&b.0));
    known.extend(unknown);
    known
}

/// Persist a refreshed list atomically; unchanged lists keep the old file so
/// the recorded timestamp stays "when the set last changed".
pub fn save_codes(codes: &[String]) -> Result<(), String> {
    let codes = normalize_codes(codes.iter().cloned());
    if codes.is_empty() {
        return Err("empty Psiphon region list".into());
    }
    if cached_codes() == codes {
        return Ok(());
    }
    let path = cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let file = RegionsFile {
        at: format!("unix:{now}"),
        regions: codes,
    };
    let json = serde_json::to_vec_pretty(&file).map_err(|e| format!("encode regions: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))
}
