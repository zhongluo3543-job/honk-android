use super::*;

pub(super) fn restore_previous_wifi_identity(config: &Config, observation: &mut WifiObservation) {
    if observation.connected {
        return;
    }
    let Some(previous) = fs::read_to_string(config.paths.state.join("last_wifi_state")).ok() else {
        return;
    };
    if let Some((ssid, bssid)) = parse_connected_wifi_identity(&previous) {
        if observation.ssid == "unknown" {
            observation.ssid = ssid;
        }
        if observation.bssid == "unknown" {
            observation.bssid = bssid;
        }
    }
}

fn parse_connected_wifi_identity(value: &str) -> Option<(String, String)> {
    let (ssid, bssid, _) = parse_connected_wifi_snapshot(value)?;
    Some((ssid, bssid))
}

pub(super) fn previous_connected_wifi_snapshot(config: &Config) -> Option<(String, String, Option<String>)> {
    let value = fs::read_to_string(config.paths.state.join("last_wifi_state")).ok()?;
    parse_connected_wifi_snapshot(&value)
}

fn parse_connected_wifi_snapshot(value: &str) -> Option<(String, String, Option<String>)> {
    let value = value.trim();
    let (connected, rest) = value.split_once("|ssid=")?;
    if connected != "connected=true" { return None; }
    let (ssid, rest) = rest.split_once("|bssid=")?;
    let (bssid, ip) = rest.split_once("|ip=")?;
    if ssid.is_empty() || ssid == "unknown" || bssid.is_empty() || bssid == "unknown" {
        return None;
    }
    Some((ssid.to_string(), bssid.to_string(), if ip.is_empty() { None } else { Some(ip.to_string()) }))
}

pub(super) fn save_wifi_state(config: &Config, observation: &WifiObservation) -> Result<()> {
    let path = config.paths.state.join("last_wifi_state");
    crate::atomic_file::write_atomic(&path, wifi_state_key(observation).as_bytes(), None)
        .map_err(|err| format!("save Wi-Fi state {} failed: {err}", path.display()))
}

pub(super) fn wifi_state_matches(config: &Config, observation: &WifiObservation) -> bool {
    let current = wifi_state_key(observation);
    let current_identity = current.split("|ip=").next().unwrap_or(&current);
    fs::read_to_string(config.paths.state.join("last_wifi_state"))
        .ok()
        .map(|value| value.trim().split("|ip=").next().unwrap_or(value.trim()) == current_identity)
        .unwrap_or(false)
}

pub(super) fn wifi_state_key(observation: &WifiObservation) -> String {
    format!(
        "connected={}|ssid={}|bssid={}|ip={}",
        observation.connected,
        observation.ssid,
        observation.bssid,
        observation.ip.as_deref().unwrap_or("")
    )
}

pub(super) fn control_log_key(config: &Config, key: LogKey, args: &[logger::LogArg]) {
    if !config.wifi_enable_log {
        return;
    }
    logger::net_info_key(config, key, args);
}

#[cfg(test)]
mod tests {
    use super::parse_connected_wifi_identity;

    #[test]
    fn disconnect_restores_identity_from_last_connected_snapshot() {
        assert_eq!(
            parse_connected_wifi_identity(
                "connected=true|ssid=Home WiFi|bssid=aa:bb:cc:dd:ee:ff|ip=192.168.1.2"
            ),
            Some(("Home WiFi".to_string(), "aa:bb:cc:dd:ee:ff".to_string()))
        );
    }

    #[test]
    fn does_not_restore_identity_from_disconnected_or_unknown_snapshot() {
        assert_eq!(
            parse_connected_wifi_identity(
                "connected=false|ssid=Home WiFi|bssid=aa:bb:cc:dd:ee:ff|ip="
            ),
            None
        );
        assert_eq!(
            parse_connected_wifi_identity(
                "connected=true|ssid=unknown|bssid=unknown|ip="
            ),
            None
        );
    }

    #[test]
    fn ssid_may_contain_separator_characters() {
        assert_eq!(
            parse_connected_wifi_identity(
                "connected=true|ssid=Home|Office|bssid=aa:bb:cc:dd:ee:ff|ip=192.168.1.2"
            ),
            Some(("Home|Office".to_string(), "aa:bb:cc:dd:ee:ff".to_string()))
        );
    }

    #[test]
    fn previous_snapshot_preserves_ip_for_switch_transition() {
        assert_eq!(
            super::parse_connected_wifi_snapshot(
                "connected=true|ssid=Home|bssid=aa:bb:cc:dd:ee:ff|ip=192.168.1.2"
            ),
            Some((
                "Home".to_string(),
                "aa:bb:cc:dd:ee:ff".to_string(),
                Some("192.168.1.2".to_string())
            ))
        );
    }
}
