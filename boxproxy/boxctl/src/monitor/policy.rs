use super::*;
use crate::control;

pub(super) fn apply_network_control_policy(
    config: &Config,
    runner: &Runner,
    mut observation: WifiObservation,
) -> Result<NetworkPolicyResult> {
    if !config.wifi_network_control_enabled {
        return Ok(NetworkPolicyResult {
            observation,
            handled: true,
        });
    }

    if observation.connected {
        // SSID/BSSID association is sufficient to apply Wi-Fi policy. Do not
        // wait for IPv4: IPv6-only and delayed-DHCP networks must still trigger
        // connect actions. The address is diagnostic/state metadata only.
        refresh_connected_ip(runner, &mut observation);
    }

    if let Some(should_enable) = wifi_policy_action(config, &observation) {
        let action = if should_enable {
            start_service_if_needed(config, runner)
        } else {
            stop_service_if_needed(config, runner)
        };
        match action {
            Ok(action) => control_log_key(config, LogKey::WifiPolicyApplied, &[
                observation_arg(&observation), policy_arg(should_enable), action_arg(action),
            ]),
            Err(err) => {
                control_log_key(config, LogKey::WifiPolicyFailed, &[
                    observation_arg(&observation), policy_arg(should_enable), arg("error", &err),
                ]);
                return Err(err);
            }
        }
    }

    Ok(NetworkPolicyResult {
        observation,
        handled: true,
    })
}

pub(super) fn refresh_connected_ip(runner: &Runner, observation: &mut WifiObservation) {
    if observation.ip.is_none() {
        // The address is diagnostic metadata only; never delay a Wi-Fi action
        // while DHCP/SLAAC is still assigning an address.
        observation.ip = get_wifi_ip(runner, &observation.iface);
    }
}

pub(super) fn run_ip_monitor_once(config: &Config, runner: &Runner) -> Result<()> {
    let mut socket = open_route_event_socket()?;
    let (tx, rx) = mpsc::channel::<Result<()>>();
    let reader_handle = thread::spawn(move || loop {
        match wait_for_route_event(&mut socket) {
            Ok(()) => {
                if tx.send(Ok(())).is_err() {
                    break;
                }
            }
            Err(err) => {
                let _ = tx.send(Err(err));
                break;
            }
        }
    });

    let mut live = LiveConfigCache::new();
    let mut iface_cache: Option<String> = None;

    reconcile_network_state(config, runner, &mut live, &mut iface_cache);

    let mut stream_error = None;
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(())) => {
                if let Err(error) = wait_for_network_event_quiet(&rx) {
                    stream_error = Some(error);
                    break;
                }
            }
            Ok(Err(error)) => {
                stream_error = Some(error);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Android may change Wi-Fi association without delivering a
                // useful route-netlink event. Periodically reconcile as a
                // fallback so disconnect -> start is never dependent on
                // RTM_DELADDR/RTM_NEWLINK being emitted by the vendor stack.
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        reconcile_network_state(config, runner, &mut live, &mut iface_cache);
    }

    // The reader exits after sending an error or when the channel is closed.
    // Always join it before the worker retries, otherwise each netlink reset
    // can leave a detached thread holding an old route socket.
    let _ = reader_handle.join();
    Err(stream_error.unwrap_or_else(|| "route netlink event stream ended".to_string()))
}

fn reconcile_network_state(
    config: &Config,
    runner: &Runner,
    live: &mut LiveConfigCache,
    iface_cache: &mut Option<String>,
) {
    let live_config = live.get(config);
    if let Err(err) = handle_network_change(live_config, runner, iface_cache) {
        logger::warn_key(
            live_config,
            LogKey::NetworkRecalcFailed,
            &[arg("error", err)],
        );
    }
}

const LIVE_CONFIG_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

struct LiveConfigCache {
    cached: Option<Config>,
    revision: Option<RuntimeConfigRevision>,
    checked_at: Option<Instant>,
}

impl LiveConfigCache {
    fn new() -> Self {
        Self {
            cached: None,
            revision: None,
            checked_at: None,
        }
    }

    fn get(&mut self, base: &Config) -> &Config {
        let should_check = self.cached.is_none()
            || self
                .checked_at
                .map(|at| at.elapsed() >= LIVE_CONFIG_RECHECK_INTERVAL)
                .unwrap_or(true);
        if should_check {
            let revision = runtime_config_revision(&base.paths.db);
            if self.cached.is_none() {
                self.cached = Some(base.clone());
            } else if self.revision.as_ref() != Some(&revision) {
                self.cached = Some(load_live_config(base));
            }
            self.revision = Some(revision);
            self.checked_at = Some(Instant::now());
        }
        self.cached.as_ref().unwrap()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuntimeConfigRevision {
    database: FileRevision,
    wal: FileRevision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileRevision {
    modified: Option<std::time::SystemTime>,
    len: Option<u64>,
}

fn runtime_config_revision(path: &std::path::Path) -> RuntimeConfigRevision {
    RuntimeConfigRevision {
        database: file_revision(path),
        wal: file_revision(&sqlite_sidecar_path(path, "-wal")),
    }
}

fn file_revision(path: &std::path::Path) -> FileRevision {
    let metadata = fs::metadata(path).ok();
    FileRevision {
        modified: metadata
            .as_ref()
            .and_then(|metadata| metadata.modified().ok()),
        len: metadata.as_ref().map(|metadata| metadata.len()),
    }
}

fn sqlite_sidecar_path(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    value.into()
}

pub(super) fn wait_for_network_event_quiet(rx: &mpsc::Receiver<Result<()>>) -> Result<()> {
    let started = Instant::now();
    let quiet = Duration::from_millis(WIFI_EVENT_DEBOUNCE_MS);
    let max_wait = Duration::from_millis(WIFI_EVENT_MAX_DEBOUNCE_MS);
    loop {
        match rx.recv_timeout(quiet) {
            Ok(Ok(())) if started.elapsed() < max_wait => continue,
            Ok(Ok(())) => break,
            Ok(Err(err)) => return Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

pub(super) fn start_service_if_needed(config: &Config, runner: &Runner) -> Result<ServiceAction> {
    if service::is_running(config, runner) {
        return Ok(ServiceAction::AlreadyRunning);
    }

    control::up_from_monitor(config, runner)?;
    if !service::is_running(config, runner) {
        return Err("Honk start operation returned without a running core".to_string());
    }
    Ok(ServiceAction::Started)
}

pub(super) fn stop_service_if_needed(config: &Config, runner: &Runner) -> Result<ServiceAction> {
    if !service::is_running(config, runner) {
        return Ok(ServiceAction::AlreadyStopped);
    }

    control::down_from_monitor(config, runner)?;
    Ok(ServiceAction::Stopped)
}

pub(super) fn refresh_local_ip_rules_if_running(config: &Config, runner: &Runner) -> Result<()> {
    control::with_operation_lock(config, || {
        if !service::is_running(config, runner) {
            return Ok(());
        }
        rules::refresh_local_ip_rules(config, runner)
    })
}

pub(super) fn wifi_policy_action(config: &Config, observation: &WifiObservation) -> Option<bool> {
    let (start_rule, stop_rule) = if observation.connected {
        (&config.wifi_trigger_rules.connect_start, &config.wifi_trigger_rules.connect_stop)
    } else {
        (&config.wifi_trigger_rules.disconnect_start, &config.wifi_trigger_rules.disconnect_stop)
    };

    let start_matches = start_rule.enabled && wifi_rule_matches(start_rule, observation);
    let stop_matches = stop_rule.enabled && wifi_rule_matches(stop_rule, observation);

    resolve_wifi_rule_action(start_matches, stop_matches)
}

fn resolve_wifi_rule_action(start_matches: bool, stop_matches: bool) -> Option<bool> {
    // Stop always wins when both actions match the same network transition.
    if stop_matches {
        Some(false)
    } else if start_matches {
        Some(true)
    } else {
        None
    }
}

fn wifi_rule_matches(rule: &crate::db::WifiTriggerRule, observation: &WifiObservation) -> bool {
    if rule.ssids.is_empty() && rule.bssids.is_empty() {
        return true;
    }
    let ssid_matches = rule.ssids.is_empty() || rule.ssids.iter().any(|ssid| ssid == &observation.ssid);
    let bssid_matches = rule.bssids.is_empty() || (
        observation.bssid != "unknown"
            && rule.bssids.iter().any(|bssid| bssid.eq_ignore_ascii_case(&observation.bssid))
    );
    ssid_matches && bssid_matches
}

pub(super) fn observation_arg(observation: &WifiObservation) -> logger::LogArg {
    logger::wifi_observation_arg(
        "observation",
        observation.connected,
        &observation.ssid,
        &observation.bssid,
        &observation.iface,
        observation.ip.as_deref(),
    )
}

pub(super) fn policy_arg(enabled: bool) -> logger::LogArg {
    logger::wifi_policy_arg("policy", enabled)
}

pub(super) fn action_arg(action: ServiceAction) -> logger::LogArg {
    logger::wifi_action_arg("action", action.log_id())
}


#[cfg(test)]
mod wifi_trigger_rule_tests {
    use super::*;

    fn observation() -> WifiObservation {
        WifiObservation {
            connected: true,
            ssid: "test".to_string(),
            bssid: "aa:bb:cc:dd:ee:ff".to_string(),
            iface: "wlan0".to_string(),
            ip: Some("192.168.1.10".to_string()),
        }
    }

    #[test]
    fn stop_wins_when_both_actions_match() {
        assert_eq!(resolve_wifi_rule_action(true, true), Some(false));
    }

    #[test]
    fn a_single_matching_action_is_applied() {
        assert_eq!(resolve_wifi_rule_action(true, false), Some(true));
        assert_eq!(resolve_wifi_rule_action(false, true), Some(false));
        assert_eq!(resolve_wifi_rule_action(false, false), None);
    }

    #[test]
    fn empty_rule_lists_match_any_wifi() {
        let rule = crate::db::WifiTriggerRule {
            enabled: true,
            ssids: Vec::new(),
            bssids: Vec::new(),
        };
        assert!(wifi_rule_matches(&rule, &observation()));
    }

    #[test]
    fn ssid_and_bssid_constraints_are_combined_with_and() {
        let mut rule = crate::db::WifiTriggerRule {
            enabled: true,
            ssids: vec!["test".to_string()],
            bssids: vec!["AA:BB:CC:DD:EE:FF".to_string()],
        };
        assert!(wifi_rule_matches(&rule, &observation()));
        rule.bssids[0] = "00:00:00:00:00:00".to_string();
        assert!(!wifi_rule_matches(&rule, &observation()));
    }
}
