use super::*;

pub(super) fn monitor_worker_requested() -> bool {
    env::var_os(MONITOR_WORKER_ENV).is_some()
}

pub(super) fn monitor_worker(config: &Config, runner: &Runner) -> Result<()> {
    let Some(_lock) = acquire_monitor_lock(config)? else {
        return Ok(());
    };

    if !monitor_required(config, runner) {
        return Ok(());
    }

    loop {
        match run_ip_monitor_once(config, runner) {
            Ok(()) => {}
            Err(err) => {
                let live_config = load_live_config(config);
                logger::warn_key(
                    &live_config,
                    LogKey::NetworkMonitorRetrying,
                    &[arg("error", err)],
                )
            }
        }
        let live_config = load_live_config(config);
        if !monitor_required(&live_config, runner) {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(2));
    }
}

pub(super) fn monitor_required(config: &Config, runner: &Runner) -> bool {
    if config.wifi_network_control_enabled {
        return true;
    }

    service::is_running(config, runner) && config.network_mode != crate::config::NetworkMode::Tun
}

pub(super) fn monitor_worker_running(config: &Config) -> bool {
    let path = monitor_lock_path(config);
    if let Some(identity) = read_monitor_identity(&path) {
        if monitor_identity_matches(&identity) {
            return true;
        }
    }

    if monitor_lock_is_held(&path) {
        return true;
    }
    let _ = fs::remove_file(path);
    false
}

pub(super) fn stop_monitor_worker(config: &Config, runner: &Runner) -> Result<()> {
    let path = monitor_lock_path(config);
    let Some(identity) = read_monitor_identity(&path) else {
        if monitor_lock_is_held(&path) {
            return Err("monitor lock identity is missing or invalid; refusing to signal an unverified process".to_string());
        }
        let _ = fs::remove_file(path);
        return Ok(());
    };

    if !monitor_identity_matches(&identity) {
        if monitor_lock_is_held(&path) {
            return Err(
                "monitor identity cannot be verified; refusing to signal an unverified process"
                    .to_string(),
            );
        }
        let _ = fs::remove_file(path);
        return Ok(());
    }

    logger::info_key(config, LogKey::NetworkMonitorStopped, &[]);
    signal_monitor_process_group(runner, identity.pid, SIGTERM);
    for _ in 0..20 {
        if !monitor_identity_matches(&identity) {
            if monitor_lock_is_held(&path) {
                return Err(
                    "monitor identity cannot be verified after SIGTERM; refusing SIGKILL"
                        .to_string(),
                );
            }
            let _ = fs::remove_file(&path);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }

    if !monitor_identity_matches(&identity) {
        return Err("monitor identity changed before SIGKILL; refusing to signal it".to_string());
    }
    signal_monitor_process_group(runner, identity.pid, SIGKILL);
    for _ in 0..10 {
        if !monitor_identity_matches(&identity) {
            if monitor_lock_is_held(&path) {
                return Err(
                    "monitor identity cannot be verified after SIGKILL; retaining lock".to_string(),
                );
            }
            let _ = fs::remove_file(&path);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }

    Err("monitor remains alive after SIGKILL; retaining lock".to_string())
}

fn signal_monitor_process_group(runner: &Runner, pid: u32, sig: i32) {
    #[cfg(unix)]
    {
        if let Ok(pid_num) = i32::try_from(pid) {
            runner.signal(-pid_num, sig);
            runner.signal(pid_num, sig);
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(pid_num) = i32::try_from(pid) {
            runner.signal(pid_num, sig);
        }
    }
}

pub(super) fn spawn_monitor_worker(config: &Config) -> Result<()> {
    let exe = env::current_exe().unwrap_or_else(|_| config.paths.bin.join("boxctl"));
    let token = generate_monitor_token()?;
    let mut command = Command::new(exe);
    // Reconstruct the exact effective runtime config in the detached worker.
    // Passing only --db silently dropped the caller's --core/--bin-path/--config
    // overrides; that made stop appear to work while automatic start validated
    // or launched a different profile.
    command
        .arg("--home")
        .arg(config.paths.home.as_os_str())
        .arg("--db")
        .arg(config.paths.db.as_os_str())
        .arg("--core")
        .arg(&config.bin_name)
        .arg("--bin-path")
        .arg(config.bin_path.as_os_str())
        .arg("--config")
        .arg(config.source_config_path.as_os_str())
        .arg("--mode")
        .arg(config.network_mode.as_str())
        .arg("monitor")
        .env(MONITOR_WORKER_ENV, "1")
        .env(MONITOR_TOKEN_ENV, token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    unsafe {
        command.pre_exec(|| {
            nix::unistd::setsid()
                .map(|_| ())
                .map_err(std::io::Error::from)
        });
    }

    command
        .spawn()
        .map_err(|err| format!("start network monitor failed: {err}"))?;
    Ok(())
}

pub(super) fn handle_network_change(
    live_config: &Config,
    runner: &Runner,
    iface_cache: &mut Option<String>,
) -> Result<()> {
    let mut observation = current_observation_cached(runner, iface_cache);
    let previous = previous_connected_wifi_snapshot(live_config);

    // Some Android builds report Wi-Fi A -> B as a direct identity change,
    // without an intermediate disconnected observation. Synthesize A's
    // disconnect first, then process B's connect so neither rule is skipped.
    let switched_directly = observation.connected
        && previous.as_ref().map(|snapshot| wifi_identity_changed(snapshot, &observation)).unwrap_or(false);

    if switched_directly {
        if let Some((ssid, bssid, _)) = previous {
            let disconnected = WifiObservation {
                connected: false,
                ssid,
                bssid,
                iface: observation.iface.clone(),
                ip: None,
            };
            let result = apply_network_control_policy(live_config, runner, disconnected)?;
            if result.handled {
                save_wifi_state(live_config, &result.observation)?;
            }
        }
        let result = apply_network_control_policy(live_config, runner, observation)?;
        if result.handled {
            save_wifi_state(live_config, &result.observation)?;
        }
    } else {
        // Android often clears SSID/BSSID before delivering a disconnect event.
        // Recover the last connected identity so disconnect rules can still match.
        restore_previous_wifi_identity(live_config, &mut observation);
        let state_changed = !wifi_state_matches(live_config, &observation);
        if state_changed {
            let result = apply_network_control_policy(live_config, runner, observation)?;
            if result.handled {
                save_wifi_state(live_config, &result.observation)?;
            }
        }
    }

    if crate::service::is_running(live_config, runner) {
        if let Err(err) = crate::ipv6_ula_guard::reconcile(live_config) {
            eprintln!("ipv6-ula monitor: {err}");
        }
    }
    if let Err(err) = refresh_local_ip_rules_if_running(live_config, runner) {
        logger::warn_key(
            live_config,
            LogKey::LocalIpLoopUpdateFailed,
            &[arg("error", err)],
        );
    }
    Ok(())
}

pub(super) fn load_live_config(config: &Config) -> Config {
    Config::load(config.paths.clone(), ConfigOverrides::default()).unwrap_or_else(|err| {
        logger::warn_key(
            config,
            LogKey::RuntimeConfigReadFailed,
            &[arg("error", err)],
        );
        config.clone()
    })
}


fn wifi_identity_changed(previous: &(String, String, Option<String>), current: &WifiObservation) -> bool {
    (previous.0 != current.ssid && current.ssid != "unknown")
        || (previous.1 != current.bssid && current.bssid != "unknown")
}

#[cfg(test)]
mod wifi_switch_tests {
    use super::{wifi_identity_changed, WifiObservation};

    fn current(ssid: &str, bssid: &str) -> WifiObservation {
        WifiObservation {
            connected: true,
            ssid: ssid.to_string(),
            bssid: bssid.to_string(),
            iface: "wlan0".to_string(),
            ip: Some("192.168.1.20".to_string()),
        }
    }

    #[test]
    fn detects_direct_ssid_switch() {
        let previous = ("Home A".to_string(), "aa:aa:aa:aa:aa:aa".to_string(), None);
        assert!(wifi_identity_changed(&previous, &current("Home B", "bb:bb:bb:bb:bb:bb")));
    }

    #[test]
    fn detects_ap_roaming_by_bssid_change() {
        let previous = ("Home".to_string(), "aa:aa:aa:aa:aa:aa".to_string(), None);
        assert!(wifi_identity_changed(&previous, &current("Home", "bb:bb:bb:bb:bb:bb")));
    }

    #[test]
    fn ignores_same_wifi_identity() {
        let previous = ("Home".to_string(), "aa:aa:aa:aa:aa:aa".to_string(), None);
        assert!(!wifi_identity_changed(&previous, &current("Home", "aa:aa:aa:aa:aa:aa")));
    }
}
