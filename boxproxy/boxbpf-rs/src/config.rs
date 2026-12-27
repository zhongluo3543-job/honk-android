//! Parser for BoxProxy `boxbpf` runtime config files.
//!
//! `boxctl` writes the matcher configuration as JSON whose CIDR/UID fields are
//! paths to generated list files. Older builds and tests used a line-oriented
//! `key=value` format with inline CIDRs/UIDs; both formats are accepted here so
//! the component can be rolled out independently.

use crate::bpf_abi::{Lpm4Key, Lpm6Key};
use serde_json::Value;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct BoxBpfConfig {
    pub ipv6: bool,
    pub app_mode: u32,
    pub cidr4: Vec<Lpm4Key>,
    pub cidr6: Vec<Lpm6Key>,
    pub force_uids: Vec<u32>,
    pub app_uids: Vec<u32>,
}

pub fn parse_config_file(path: &Path) -> Result<BoxBpfConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read boxbpf config {}: {e}", path.display()))?;
    parse_config_str_with_base(&raw, path.parent())
}

pub fn parse_config_str(raw: &str) -> Result<BoxBpfConfig, String> {
    parse_config_str_with_base(raw, None)
}

fn parse_config_str_with_base(raw: &str, base: Option<&Path>) -> Result<BoxBpfConfig, String> {
    if raw.trim_start().starts_with('{') {
        parse_json_config(raw, base)
    } else {
        Ok(parse_line_config(raw))
    }
}

fn parse_json_config(raw: &str, base: Option<&Path>) -> Result<BoxBpfConfig, String> {
    let root: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid boxbpf JSON config: {e}"))?;
    let object = root
        .as_object()
        .ok_or_else(|| "boxbpf JSON config must be an object".to_string())?;
    let mut cfg = BoxBpfConfig::default();
    cfg.ipv6 = object
        .get("ipv6")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    cfg.app_mode = object
        .get("appMode")
        .or_else(|| object.get("app_mode"))
        .or_else(|| object.get("mode"))
        .map(parse_app_mode)
        .unwrap_or(0);

    if let Some(path) = json_path(object, "cidr4") {
        for line in read_list_file(&path, base, "cidr4")? {
            if let Some(key) = parse_cidr4(&line) {
                cfg.cidr4.push(key);
            }
        }
    }
    if let Some(path) = json_path(object, "cidr6") {
        for line in read_list_file(&path, base, "cidr6")? {
            if let Some(key) = parse_cidr6(&line) {
                cfg.cidr6.push(key);
            }
        }
    }
    if let Some(path) = json_path(object, "forceUids") {
        for line in read_list_file(&path, base, "forceUids")? {
            if let Ok(uid) = line.parse::<u32>() {
                cfg.force_uids.push(uid);
            }
        }
    }
    if let Some(path) = json_path(object, "appUids") {
        for line in read_list_file(&path, base, "appUids")? {
            if let Ok(uid) = line.parse::<u32>() {
                cfg.app_uids.push(uid);
            }
        }
    }
    cfg.cidr4.sort_by_key(|key| (key.prefixlen, key.data));
    cfg.cidr4.dedup();
    cfg.cidr6.sort_by_key(|key| (key.prefixlen, key.data));
    cfg.cidr6.dedup();
    cfg.force_uids.sort_unstable();
    cfg.force_uids.dedup();
    cfg.app_uids.sort_unstable();
    cfg.app_uids.dedup();
    Ok(cfg)
}

fn json_path(object: &serde_json::Map<String, Value>, key: &str) -> Option<PathBuf> {
    let value = object.get(key)?.as_str()?.trim();
    (!value.is_empty()).then(|| PathBuf::from(value))
}

fn read_list_file(
    path: &Path,
    base: Option<&Path>,
    field: &str,
) -> Result<Vec<String>, String> {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base {
        base.join(path)
    } else {
        path.to_path_buf()
    };
    let text = fs::read_to_string(&resolved).map_err(|e| {
        format!(
            "boxbpf {field} list {} is unreadable: {e}",
            resolved.display()
        )
    })?;
    Ok(text
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn parse_app_mode(value: &Value) -> u32 {
    match value {
        Value::Number(number) => number.as_u64().unwrap_or(0) as u32,
        Value::Bool(true) => 1,
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "whitelist" | "white" | "2" => 2,
            "blacklist" | "black" | "1" => 1,
            _ => 0,
        },
        _ => 0,
    }
}

fn parse_line_config(raw: &str) -> BoxBpfConfig {
    let mut cfg = BoxBpfConfig::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c == '=' || c.is_whitespace());
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts.next().unwrap_or("").trim();
        match key.as_str() {
            "ipv6" => cfg.ipv6 = matches!(val, "1" | "true" | "yes" | "enable"),
            "app_mode" | "mode" => cfg.app_mode = parse_app_mode(&Value::String(val.to_owned())),
            "cidr4" | "v4" => {
                if let Some(k) = parse_cidr4(val) {
                    cfg.cidr4.push(k);
                }
            }
            "cidr6" | "v6" => {
                if let Some(k) = parse_cidr6(val) {
                    cfg.cidr6.push(k);
                }
            }
            "force_uid" | "force" => {
                if let Ok(uid) = val.parse::<u32>() {
                    cfg.force_uids.push(uid);
                }
            }
            "app_uid" | "uid" => {
                if let Ok(uid) = val.parse::<u32>() {
                    cfg.app_uids.push(uid);
                }
            }
            _ => {}
        }
    }
    cfg
}

pub fn parse_cidr4(s: &str) -> Option<Lpm4Key> {
    let (ip_s, plen_s) = match s.split_once('/') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s.trim(), "32"),
    };
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let plen: u32 = plen_s.parse().ok()?;
    if plen > 32 {
        return None;
    }
    let mask = if plen == 0 { 0u32 } else { !0u32 << (32 - plen) };
    let masked = u32::from(ip) & mask;
    Some(Lpm4Key {
        prefixlen: plen,
        data: masked.to_be_bytes(),
    })
}

pub fn parse_cidr6(s: &str) -> Option<Lpm6Key> {
    let (ip_s, plen_s) = match s.split_once('/') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s.trim(), "128"),
    };
    let ip: Ipv6Addr = ip_s.parse().ok()?;
    let plen: u32 = plen_s.parse().ok()?;
    if plen > 128 {
        return None;
    }
    let mask = if plen == 0 {
        0u128
    } else {
        !0u128 << (128 - plen)
    };
    let masked = u128::from(ip) & mask;
    Some(Lpm6Key {
        prefixlen: plen,
        data: masked.to_be_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_cidr_and_uid_config() {
        let cfg = parse_config_str(
            r#"
            ipv6=1
            app_mode=blacklist
            cidr4=10.1.2.3/8
            cidr6=fe80::1/10
            force_uid=10240
            app_uid=10123
            "#,
        )
        .unwrap();
        assert!(cfg.ipv6);
        assert_eq!(cfg.app_mode, 1);
        assert_eq!(cfg.cidr4[0].data, [10, 0, 0, 0]);
        assert_eq!(cfg.cidr4[0].prefixlen, 8);
        assert_eq!(cfg.cidr6[0].prefixlen, 10);
        assert_eq!(cfg.force_uids, vec![10240]);
        assert_eq!(cfg.app_uids, vec![10123]);
    }

    #[test]
    fn parses_boxctl_json_that_references_list_files() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("boxbpf-json-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("cidr4.txt"),
            "# generated\n203.0.113.0/24\n10.1.2.3/8\n",
        )
        .unwrap();
        fs::write(dir.join("cidr6.txt"), "2001:db8::1/32\n").unwrap();
        fs::write(dir.join("force-uids.txt"), "1000\n1001\n").unwrap();
        fs::write(dir.join("app-uids.txt"), "10123\n").unwrap();
        let config_path = dir.join("rule-config.json");
        fs::write(
            &config_path,
            format!(
                r#"{{
                    "ipv6": true,
                    "cidrHitIsMatch": true,
                    "cidr4": "{}",
                    "cidr6": "{}",
                    "forceUids": "{}",
                    "appUids": "{}"
                }}"#,
                dir.join("cidr4.txt").display(),
                dir.join("cidr6.txt").display(),
                dir.join("force-uids.txt").display(),
                dir.join("app-uids.txt").display()
            ),
        )
        .unwrap();

        let cfg = parse_config_file(&config_path).unwrap();
        assert!(cfg.ipv6);
        assert_eq!(cfg.cidr4.len(), 2);
        assert!(
            cfg.cidr4
                .iter()
                .any(|key| key.data == [10, 0, 0, 0] && key.prefixlen == 8)
        );
        assert_eq!(cfg.cidr6.len(), 1);
        assert_eq!(cfg.cidr6[0].prefixlen, 32);
        assert_eq!(cfg.force_uids, vec![1000, 1001]);
        assert_eq!(cfg.app_uids, vec![10123]);
        fs::remove_dir_all(dir).unwrap();
    }
}
