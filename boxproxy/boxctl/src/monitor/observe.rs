use super::*;

pub(super) fn current_observation(runner: &Runner) -> WifiObservation {
    observe_with_iface(runner, &mut None)
}

pub(super) fn current_observation_cached(
    runner: &Runner,
    iface_cache: &mut Option<String>,
) -> WifiObservation {
    observe_with_iface(runner, iface_cache)
}

fn observe_with_iface(runner: &Runner, iface_cache: &mut Option<String>) -> WifiObservation {
    let wifi_status = run_output(runner, "cmd", &["wifi", "status"]);
    let iface = resolve_wifi_iface(runner, wifi_status.as_deref(), iface_cache);
    let (ssid, bssid) = get_current_link(runner, &iface, wifi_status.as_deref());
    let (connected, ip) = if wifi_status.is_some() {
        let connected = wifi_status_connected(wifi_status.as_deref(), &ssid, &bssid)
            || run_output(runner, "iw", &["dev", &iface, "link"])
                .as_deref()
                .is_some_and(iw_link_connected);
        let ip = connected.then(|| get_wifi_ip(runner, &iface)).flatten();
        (connected, ip)
    } else {
        let address = run_output(runner, "ip", &["addr", "show", &iface]);
        let connected = address
            .as_deref()
            .map(wifi_address_present)
            .unwrap_or(false);
        let ip = address.as_deref().and_then(extract_ip_address);
        (connected, ip)
    };

    WifiObservation {
        connected,
        ssid,
        bssid,
        iface,
        ip,
    }
}

fn resolve_wifi_iface(
    runner: &Runner,
    wifi_status: Option<&str>,
    iface_cache: &mut Option<String>,
) -> String {
    if let Some(iface) = wifi_status.and_then(parse_client_mode_iface) {
        *iface_cache = Some(iface.clone());
        return iface;
    }

    if let Some(cached) = iface_cache.as_deref() {
        if std::path::Path::new("/sys/class/net").join(cached).exists() {
            return cached.to_string();
        }
    }

    let iface = get_wifi_iface(runner, wifi_status);
    *iface_cache = Some(iface.clone());
    iface
}

pub(super) fn get_wifi_iface(runner: &Runner, wifi_status: Option<&str>) -> String {
    if let Some(iface) = wifi_status.and_then(parse_client_mode_iface) {
        return iface;
    }

    if let Some(iface) =
        run_output(runner, "getprop", &["wifi.interface"]).map(|value| value.trim().to_string())
    {
        if is_wifi_iface_name(&iface) && runner.run_ok("ip", &["link", "show", iface.as_str()]) {
            return iface;
        }
    }

    if let Some(text) = run_output(runner, "ip", &["link"]) {
        for line in text.lines() {
            let trimmed = line.trim();
            let Some((_, right)) = trimmed.split_once(": ") else {
                continue;
            };
            if right.starts_with("wlan") || right.starts_with("swlan") {
                let iface = right
                    .split_whitespace()
                    .next()
                    .unwrap_or("wlan0")
                    .trim_end_matches(':')
                    .split('@')
                    .next()
                    .unwrap_or("wlan0");
                if !iface.is_empty() && runner.run_ok("ip", &["link", "show", iface]) {
                    return iface.to_string();
                }
            }
        }
    }

    if let Some(text) = run_output(runner, "ip", &["route"]) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.first() == Some(&"default") {
                for (index, part) in parts.iter().enumerate() {
                    if *part == "dev" {
                        if let Some(iface) = parts.get(index + 1) {
                            if is_wifi_iface_name(iface)
                                && runner.run_ok("ip", &["link", "show", *iface])
                            {
                                return (*iface).to_string();
                            }
                        }
                    }
                }
            }
        }
    }

    "wlan0".to_string()
}

fn get_current_link(runner: &Runner, iface: &str, wifi_status: Option<&str>) -> (String, String) {
    let mut ssid = wifi_status.and_then(|text| parse_quoted_label(text, "SSID"));
    let mut bssid = wifi_status.and_then(parse_bssid_label);

    if option_empty_or(ssid.as_deref(), |value| value == "<unknown ssid>")
        || option_empty_or(bssid.as_deref(), |value| value == "<none>")
    {
        if let Some(text) = run_output(runner, "iw", &["dev", iface, "link"]) {
            if option_empty_or(ssid.as_deref(), |value| value == "<unknown ssid>") {
                ssid = extract_after_prefix(&text, "SSID:").map(|value| {
                    value.trim_matches('"').trim().to_string()
                });
            }
            if option_empty_or(bssid.as_deref(), |value| value == "<none>") {
                bssid = extract_connected_to(&text);
            }
        }
    }

    if option_empty_or(ssid.as_deref(), |value| value == "<unknown ssid>")
        || option_empty_or(bssid.as_deref(), |value| value == "Not-Associated")
    {
        if let Some(text) = run_output(runner, "iwconfig", &[iface]) {
            if option_empty_or(ssid.as_deref(), |value| value == "<unknown ssid>") {
                ssid = extract_after_prefix(&text, "ESSID:").map(|value| {
                    value.trim_matches('"').trim().to_string()
                });
            }
            if option_empty_or(bssid.as_deref(), |value| value == "Not-Associated") {
                bssid = extract_after_prefix(&text, "Access Point:");
            }
        }
    }

    let ssid = match ssid.map(|value| value.trim().to_string()) {
        Some(value) if !value.is_empty() && value != "off/any" => value,
        _ => "unknown".to_string(),
    };
    let bssid = match bssid.map(normalize_bssid) {
        Some(value) if !value.is_empty() && value != "00:00:00:00:00:00" => value,
        _ => "unknown".to_string(),
    };
    (ssid, bssid)
}

pub(super) fn get_wifi_ip(runner: &Runner, iface: &str) -> Option<String> {
    run_output(runner, "ip", &["addr", "show", iface]).and_then(|text| extract_ip_address(&text))
}

fn wifi_address_present(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("inet ")
            || (trimmed.starts_with("inet6 ") && trimmed.contains(" scope global"))
    })
}

pub(super) fn run_output(runner: &Runner, program: &str, args: &[&str]) -> Option<String> {
    // `Runner::run` accepts `&[impl AsRef<str>]`, so the `&[&str]` goes straight
    // through with no intermediate `Vec<String>` allocation on this per-event path.
    runner.run(program, args).ok().and_then(|output| {
        if output.stdout.is_empty() {
            None
        } else {
            Some(output.stdout)
        }
    })
}

pub(super) fn parse_client_mode_iface(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some((_, rest)) = line.split_once("iface=") else {
            continue;
        };
        let iface = rest
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
            .collect::<String>();
        if is_wifi_iface_name(&iface) {
            return Some(iface);
        }
    }
    None
}

pub(super) fn is_wifi_iface_name(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && (trimmed.starts_with("wlan")
            || trimmed.starts_with("swlan")
            || trimmed.starts_with("wifi"))
}

pub(super) fn wifi_status_connected(text: Option<&str>, ssid: &str, bssid: &str) -> bool {
    let Some(text) = text else {
        return false;
    };
    let has_identity = is_valid_ssid(ssid) || is_valid_bssid(bssid);
    if !has_identity {
        return false;
    }
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("Wifi is connected to ")
            || trimmed.contains("Supplicant state: COMPLETED")
    })
}

pub(super) fn parse_quoted_label(text: &str, label: &str) -> Option<String> {
    let prefix = format!("{label}: \"");
    for line in text.lines() {
        let Some((_, rest)) = line.split_once(&prefix) else {
            continue;
        };
        if let Some(value) = rest.split('"').next() {
            if is_valid_ssid(value) {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub(super) fn parse_bssid_label(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some((_, rest)) = line.split_once("BSSID:") else {
            continue;
        };
        let value: String = rest
            .trim_start()
            .chars()
            .take_while(|ch| ch.is_ascii_hexdigit() || *ch == ':')
            .collect();
        if is_valid_bssid(&value) {
            return Some(value);
        }
    }
    None
}

pub(super) fn is_valid_ssid(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed != "<unknown ssid>" && trimmed != "unknown"
}

pub(super) fn is_valid_bssid(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed != "<none>"
        && trimmed != "unknown"
        && trimmed != "00:00:00:00:00:00"
}

pub(super) fn extract_connected_to(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Connected to ") {
            return Some(rest.split_whitespace().next()?.to_string());
        }
    }
    None
}

pub(super) fn extract_after_prefix(text: &str, prefix: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.split_once(prefix).map(|(_, right)| right.trim()) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub(super) fn extract_ip_address(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            return Some(rest.split_whitespace().next()?.split('/').next()?.to_string());
        }
    }

    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.contains(" scope global") {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("inet6 ") else {
            continue;
        };
        let address = rest.split_whitespace().next()?.split('/').next()?;
        let parsed = address.parse::<std::net::Ipv6Addr>().ok()?;
        if !parsed.is_unspecified() && !parsed.is_loopback()
            && !parsed.is_multicast() && !parsed.is_unicast_link_local()
        {
            return Some(parsed.to_string());
        }
    }
    None
}

pub(super) fn iw_link_connected(text: &str) -> bool {
    text.lines().any(|line| line.trim().starts_with("Connected to "))
}

pub(super) fn normalize_bssid(raw: String) -> String {
    raw.split_whitespace()
        .next()
        .unwrap_or("")
        .split('(')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
}

pub(super) fn option_empty_or(value: Option<&str>, predicate: impl FnOnce(&str) -> bool) -> bool {
    match value {
        Some(value) => predicate(value),
        None => true,
    }
}


#[cfg(test)]
mod wifi_observation_tests {
    use super::{extract_after_prefix, extract_ip_address, iw_link_connected};

    #[test]
    fn iw_link_fallback_recognizes_connected_and_disconnected_states() {
        assert!(iw_link_connected("Connected to aa:bb:cc:dd:ee:ff (on wlan0)"));
        assert!(!iw_link_connected("Not connected."));
    }

    #[test]
    fn fallback_ssid_parser_preserves_embedded_spaces() {
        assert_eq!(
            extract_after_prefix("SSID: Home Office Network", "SSID:"),
            Some("Home Office Network".to_string())
        );
    }

    #[test]
    fn address_observation_supports_ipv6_only_wifi() {
        assert_eq!(
            extract_ip_address("inet6 2001:db8::1234/64 scope global dynamic"),
            Some("2001:db8::1234".to_string())
        );
    }

    #[test]
    fn address_observation_prefers_ipv4_on_dual_stack() {
        assert_eq!(
            extract_ip_address("inet 192.0.2.10/24 scope global\\ninet6 2001:db8::1234/64 scope global"),
            Some("192.0.2.10".to_string())
        );
    }

    #[test]
    fn address_observation_ignores_link_local_ipv6() {
        assert_eq!(extract_ip_address("inet6 fe80::1/64 scope link"), None);
    }
}
