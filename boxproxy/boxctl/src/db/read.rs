use super::*;
use std::collections::HashSet;
use rusqlite::OptionalExtension;

#[derive(Clone, Debug)]
pub struct WifiTriggerRule {
    pub enabled: bool,
    pub ssids: Vec<String>,
    pub bssids: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct WifiTriggerRules {
    pub connect_start: WifiTriggerRule,
    pub connect_stop: WifiTriggerRule,
    pub disconnect_start: WifiTriggerRule,
    pub disconnect_stop: WifiTriggerRule,
}

impl Default for WifiTriggerRules {
    fn default() -> Self {
        let disabled = || WifiTriggerRule { enabled: false, ssids: Vec::new(), bssids: Vec::new() };
        let mut rules = Self {
            connect_start: disabled(),
            connect_stop: disabled(),
            disconnect_start: disabled(),
            disconnect_stop: disabled(),
        };
        // Preserve the established default: stop Honk on Wi-Fi connect and
        // start it again after Wi-Fi disconnect. Empty lists mean any network.
        rules.connect_stop.enabled = true;
        rules.disconnect_start.enabled = true;
        rules
    }
}

pub(super) struct WifiSettings {
    pub(super) network_control_enabled: bool,
    pub(super) use_on_wifi_disconnect: bool,
    pub(super) use_on_wifi_connect: bool,
    pub(super) on_disconnect_action: String,
    pub(super) on_connect_action: String,
    pub(super) enable_ssid_matching: bool,
    pub(super) enable_network_control_log: bool,
    pub(super) list_mode: String,
}

pub(super) struct HotspotSettings {
    pub(super) mac_filter: bool,
    pub(super) mac_mode: String,
}

pub(super) fn load_profile(conn: &Connection) -> Result<RuntimeData> {
    let has_tproxy_port = conn
        .prepare("SELECT tproxy_port FROM runtime_profile WHERE id = 1")
        .is_ok();
    let sql = if has_tproxy_port {
        "SELECT
            core_name, mode, proxy_mode, auto_sync_config, performance_mode,
            clean_vendor_firewall, ipv6_mode,
            config_name, tproxy_port, redir_port, quic, mihomo_dns_forward,
            mihomo_dns_port,
            proxy_tcp, proxy_udp, dns_hijack_tcp, dns_hijack_udp, dns_hijack_mode,
            cgroup_memcg, memcg_limit, taskset_cpu, allow_cpu, cgroup_blkio, weight,
            bypass_cn, tun_device, fake_ip_range, fake_ip6_range,
            cn.bypass_ipv4, cn.bypass_ipv6, cn.ipv4_file, cn.ipv6_file,
            cn.cnip_mode
         FROM runtime_profile
         LEFT JOIN cnip_settings cn ON cn.id = 1
         WHERE runtime_profile.id = 1"
    } else {
        "SELECT
            core_name, mode, proxy_mode, auto_sync_config, performance_mode,
            clean_vendor_firewall, ipv6_mode,
            config_name, '9898' AS tproxy_port, '9797' AS redir_port, quic, mihomo_dns_forward,
            '' AS mihomo_dns_port,
            proxy_tcp, proxy_udp, dns_hijack_tcp, dns_hijack_udp, dns_hijack_mode,
            cgroup_memcg, memcg_limit, taskset_cpu, allow_cpu, cgroup_blkio, weight,
            bypass_cn, '' AS tun_device, '' AS fake_ip_range, '' AS fake_ip6_range,
            cn.bypass_ipv4, cn.bypass_ipv6, cn.ipv4_file, cn.ipv6_file,
            cn.cnip_mode
         FROM runtime_profile
         LEFT JOIN cnip_settings cn ON cn.id = 1
         WHERE runtime_profile.id = 1"
    };
    let row = conn
        .query_row(
            sql,
            [],
            |row| {
                Ok(RuntimeData {
                    log_language: "en".to_string(),
                    core_name: row.get(0)?,
                    mode: row.get(1)?,
                    proxy_mode: row.get(2)?,
                    auto_sync_config: row.get::<_, i64>(3)? != 0,
                    performance_mode: row.get::<_, i64>(4)? != 0,
                    clean_vendor_firewall: row.get::<_, i64>(5)? != 0,
                    ipv6_mode: normalize_ipv6_mode(row.get::<_, Option<String>>(6)?.as_deref()),
                    config_name: row.get(7)?,
                    tproxy_port: row.get(8)?,
                    redir_port: row.get(9)?,
                    quic: row.get(10)?,
                    mihomo_dns_forward: row.get(11)?,
                    mihomo_dns_port: row.get(12)?,
                    proxy_tcp: row.get::<_, i64>(13)? != 0,
                    proxy_udp: row.get::<_, i64>(14)? != 0,
                    dns_hijack_tcp: row.get::<_, i64>(15)? != 0,
                    dns_hijack_udp: row.get::<_, i64>(16)? != 0,
                    dns_hijack_mode: row.get(17)?,
                    cgroup_memcg: row.get::<_, i64>(18)? != 0,
                    memcg_limit: row.get(19)?,
                    taskset_cpu: row.get::<_, i64>(20)? != 0,
                    allow_cpu: row.get(21)?,
                    cgroup_blkio: row.get::<_, i64>(22)? != 0,
                    weight: row.get(23)?,
                    bypass_cn: row.get::<_, i64>(24)? != 0,
                    tun_device: row.get(25)?,
                    fake_ip_range: row.get(26)?,
                    fake_ip6_range: row.get(27)?,
                    bypass_cn_v4: row.get::<_, i64>(28)? != 0,
                    bypass_cn_v6: row.get::<_, i64>(29)? != 0,
                    cn_ip_file: row.get(30)?,
                    cn_ipv6_file: row.get(31)?,
                    cnip_mode: normalize_cnip_mode(row.get::<_, Option<String>>(32)?.as_deref()),
                    selected_uids: Vec::new(),
                    gid_list: Vec::new(),
                    cnip_force_uids: Vec::new(),
                    wifi_network_control_enabled: false,
                    wifi_use_on_disconnect: true,
                    wifi_use_on_connect: true,
                    wifi_on_disconnect_action: "start".to_string(),
                    wifi_on_connect_action: "start".to_string(),
                    wifi_enable_ssid_matching: false,
                    wifi_enable_log: true,
                    wifi_list_mode: "blacklist".to_string(),
                    wifi_ssids: Vec::new(),
                    wifi_bssids: Vec::new(),
                    wifi_trigger_rules: WifiTriggerRules::default(),
                    hotspot_ap_interfaces: Vec::new(),
                    blocked_interfaces: Vec::new(),
                    mac_filter: false,
                    mac_mode: "blacklist".to_string(),
                    macs_list: Vec::new(),
                    intranet_cidrs4: Vec::new(),
                    intranet_cidrs6: Vec::new(),
                })
            },
        )
        .map_err(|err| format!("read database config failed: {err}"))?;
    Ok(row)
}

pub(super) fn read_app_setting(conn: &Connection, key: &str, default: &str) -> String {
    conn.query_row(
        "SELECT value FROM app_settings WHERE key = ?1",
        [key],
        |row| row.get::<_, String>(0),
    )
    .ok()
    .map(|value| normalize_app_language(&value))
    .unwrap_or_else(|| default.to_string())
}

pub(super) fn read_uid_list(conn: &Connection, table: &str, column: &str) -> Vec<String> {
    let sql = format!("SELECT DISTINCT {column} FROM {table} ORDER BY {column}");
    let mut stmt = match conn.prepare(&sql) {
        Ok(stmt) => stmt,
        Err(_) => return Vec::new(),
    };
    let rows = match stmt.query_map([], |row| {
        let value: i64 = row.get(0)?;
        Ok(value.to_string())
    }) {
        Ok(rows) => rows,
        Err(_) => return Vec::new(),
    };

    rows.filter_map(|row| row.ok()).collect()
}

fn wifi_action(value: i64) -> String {
    match value { -1 => "noop", 0 => "stop", _ => "start" }.to_string()
}

pub(super) fn read_wifi_settings(conn: &Connection) -> Result<WifiSettings> {
    for table in ["network_match_settings", "wifi_match_settings"] {
        let sql = format!(
            "SELECT network_control_enabled, use_on_wifi_disconnect, use_on_wifi_connect, \
             enable_ssid_matching, enable_network_control_log, list_mode \
             FROM {table} WHERE id = 1"
        );
        let values = conn.query_row(&sql, [], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        });
        if let Ok((
            network_control_enabled,
            use_on_wifi_disconnect,
            use_on_wifi_connect,
            enable_ssid_matching,
            enable_network_control_log,
            list_mode,
        )) = values
        {
            return Ok(WifiSettings {
                network_control_enabled: network_control_enabled != 0,
                use_on_wifi_disconnect: use_on_wifi_disconnect == 1,
                use_on_wifi_connect: use_on_wifi_connect == 1,
                on_disconnect_action: wifi_action(use_on_wifi_disconnect),
                on_connect_action: wifi_action(use_on_wifi_connect),
                enable_ssid_matching: enable_ssid_matching != 0,
                enable_network_control_log: enable_network_control_log != 0,
                list_mode,
            });
        }
    }
    Ok(WifiSettings {
        network_control_enabled: false,
        use_on_wifi_disconnect: true,
        use_on_wifi_connect: true,
        on_disconnect_action: "start".to_string(),
        on_connect_action: "start".to_string(),
        enable_ssid_matching: false,
        enable_network_control_log: true,
        list_mode: "blacklist".to_string(),
    })
}

pub(super) fn read_wifi_trigger_rules(conn: &Connection) -> Result<WifiTriggerRules> {
    if !table_exists(conn, "network_match_conditions") {
        return Ok(WifiTriggerRules::default());
    }
    let has_new_rules = conn.query_row(
        "SELECT 1 FROM network_match_conditions WHERE lower(type) LIKE 'wifi_rule_%' LIMIT 1",
        [],
        |_| Ok(()),
    ).is_ok();
    if !has_new_rules {
        // One-time compatibility mapping for databases created by the former
        // two-action Wi-Fi UI. Its single match list is carried into the
        // selected connect/disconnect action groups; blacklist/whitelist
        // interpretation is intentionally not retained in the new model.
        let legacy = read_wifi_settings(conn)?;
        let ssids = if legacy.enable_ssid_matching {
            read_network_match_list(conn, "network_match_ssids", "ssid", "wifi_match_ssids")?
        } else { Vec::new() };
        let bssids = if legacy.enable_ssid_matching {
            read_network_match_list(conn, "network_match_bssids", "bssid", "wifi_match_bssids")?
        } else { Vec::new() };
        let rule = |action: &str, expected: &str| WifiTriggerRule {
            enabled: action == expected,
            ssids: ssids.clone(),
            bssids: bssids.clone(),
        };
        return Ok(WifiTriggerRules {
            connect_start: rule(&legacy.on_connect_action, "start"),
            connect_stop: rule(&legacy.on_connect_action, "stop"),
            disconnect_start: rule(&legacy.on_disconnect_action, "start"),
            disconnect_stop: rule(&legacy.on_disconnect_action, "stop"),
        });
    }

    Ok(WifiTriggerRules {
        connect_start: read_wifi_trigger_rule(conn, "connect_start")?,
        connect_stop: read_wifi_trigger_rule(conn, "connect_stop")?,
        disconnect_start: read_wifi_trigger_rule(conn, "disconnect_start")?,
        disconnect_stop: read_wifi_trigger_rule(conn, "disconnect_stop")?,
    })
}

fn read_wifi_trigger_rule(conn: &Connection, name: &str) -> Result<WifiTriggerRule> {
    let enabled = conn.query_row(
        "SELECT value FROM network_match_conditions WHERE lower(type) = ?1 ORDER BY sort_order, id LIMIT 1",
        [format!("wifi_rule_{name}_enabled")],
        |row| row.get::<_, String>(0),
    ).optional().map_err(|err| format!("read Wi-Fi rule {name} enabled state failed: {err}"))?
      .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
      .unwrap_or(false);
    let ssids = read_wifi_rule_values(conn, &format!("wifi_rule_{name}_ssid"))?;
    let bssids = read_wifi_rule_values(conn, &format!("wifi_rule_{name}_bssid"))?;
    Ok(WifiTriggerRule { enabled, ssids, bssids })
}

fn read_wifi_rule_values(conn: &Connection, condition_type: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT value FROM network_match_conditions WHERE lower(type) = ?1 AND enabled != 0 ORDER BY sort_order, id"
    ).map_err(|err| format!("read Wi-Fi rule values failed: {err}"))?;
    let rows = stmt.query_map([condition_type], |row| row.get::<_, String>(0))
        .map_err(|err| format!("read Wi-Fi rule values failed: {err}"))?;
    let mut seen = HashSet::new();
    let mut values = Vec::new();
    for row in rows {
        let value = row.map_err(|err| format!("read Wi-Fi rule value failed: {err}"))?.trim().to_string();
        if !value.is_empty() && seen.insert(value.clone()) { values.push(value); }
    }
    Ok(values)
}

pub(super) fn read_hotspot_settings(conn: &Connection) -> Result<HotspotSettings> {
    for table in ["shared_network_settings", "hotspot_settings"] {
        let sql = format!("SELECT mac_filter, mac_mode FROM {table} WHERE id = 1");
        if let Ok((mac_filter, mac_mode)) = conn.query_row(&sql, [], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        }) {
            return Ok(HotspotSettings {
                mac_filter: mac_filter != 0,
                mac_mode,
            });
        }
    }
    Ok(HotspotSettings {
        mac_filter: false,
        mac_mode: "blacklist".to_string(),
    })
}

pub(super) fn read_preferred_string_list(
    conn: &Connection,
    primary_table: &str,
    legacy_table: &str,
) -> Result<Vec<String>> {
    if table_exists(conn, primary_table) {
        let primary = read_string_list(conn, primary_table, "value")?;
        if !primary.is_empty() || !table_exists(conn, legacy_table) {
            return Ok(primary);
        }
    }
    read_string_list(conn, legacy_table, "value")
}

pub(super) fn read_network_match_list(
    conn: &Connection,
    primary_table: &str,
    condition_type: &str,
    legacy_table: &str,
) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut values = Vec::new();
    if table_exists(conn, primary_table) {
        for v in read_string_list(conn, primary_table, "value")? {
            if seen.insert(v.clone()) {
                values.push(v);
            }
        }
    }
    if table_exists(conn, "network_match_conditions") {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT value FROM network_match_conditions \
             WHERE lower(type) = ?1 AND enabled != 0 \
             ORDER BY sort_order, id",
        ) {
            if let Ok(rows) = stmt.query_map([condition_type], |row| row.get::<_, String>(0)) {
                for v in rows.filter_map(|r| r.ok()) {
                    let trimmed = v.trim().to_string();
                    if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                        values.push(trimmed);
                    }
                }
            }
        }
    }
    if !values.is_empty() {
        return Ok(values);
    }
    // A v4 migration can create an empty primary table beside populated legacy
    // wifi_match_* tables. Fall back until the new table has actual entries.
    read_string_list(conn, legacy_table, "value")
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |_| Ok(()),
    )
    .is_ok()
}

pub(super) fn read_string_list(
    conn: &Connection,
    table: &str,
    column: &str,
) -> Result<Vec<String>> {
    let sql = format!("SELECT {column} FROM {table} ORDER BY id");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Ok(Vec::new());
    };
    let rows = stmt
        .query_map([], |row| {
            let value: String = row.get(0)?;
            Ok(value)
        })
        .map_err(|err| format!("read {table} failed: {err}"))?;

    let mut seen = HashSet::new();
    let mut values = Vec::new();
    for value in rows.filter_map(|row| row.ok()) {
        let value = value.trim().to_string();
        if !value.is_empty() && seen.insert(value.clone()) {
            values.push(value);
        }
    }
    Ok(values)
}

pub(super) fn normalize_app_language(value: &str) -> String {
    if value.trim().eq_ignore_ascii_case("en") {
        "en".to_string()
    } else {
        "zh-CN".to_string()
    }
}

pub(super) fn normalize_ipv6_mode(value: Option<&str>) -> String {
    match value
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "enable" | "enabled" | "true" | "1" => "enable".to_string(),
        "disable" | "disabled" | "system_disable" | "off" => "disable".to_string(),
        "bypass" | "bypassed" | "false" | "0" => "bypass".to_string(),
        _ => "enable".to_string(),
    }
}

pub(super) fn normalize_cnip_mode(value: Option<&str>) -> String {
    match value
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "ebpf" => "ebpf".to_string(),
        _ => "ipset".to_string(),
    }
}
