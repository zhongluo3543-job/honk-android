use super::*;
use std::collections::BTreeSet;
use std::process::Command;

/// Write Honk's runtime startup config without touching the user's source file.
///
/// Android keeps IPv6 default routes in per-network policy tables. A plain
/// `wan_interface: auto` probe can miss a secondary IPv6-capable cellular/Wi-Fi
/// interface, leaving that interface unhooked by Honk's TC programs. Explicitly
/// adding the currently active global-IPv6 default interfaces next to `auto`
/// keeps Honk bound to every IPv6 exit while still allowing future networks to
/// resolve through `auto`.
pub(in crate::core_config) fn write_runtime_config(config: &Config) -> Result<()> {
    let source = config.source_config_path();
    let runtime = config.runtime_config_path();
    let source_text = fs::read_to_string(source)
        .map_err(|err| format!("read honk config {} failed: {err}", source.display()))?;

    let interfaces = active_ipv6_default_interfaces();
    let runtime_text = if interfaces.is_empty() {
        source_text
    } else {
        extend_auto_wan_interfaces(&source_text, &interfaces)
    };

    logger::info_key(
        config,
        LogKey::CoreConfigSyncBegin,
        &[
            arg("core", "honk"),
            arg("mode", config.network_mode),
            arg("config", runtime.display()),
        ],
    );

    if write_atomic_runtime_config(source, runtime, &runtime_text)? {
        logger::info_key(
            config,
            LogKey::CoreConfigSyncUpdated,
            &[arg("core", "honk")],
        );
    } else {
        logger::debug_key(
            config,
            LogKey::CoreConfigSyncNoChange,
            &[arg("core", "honk")],
        );
    }
    Ok(())
}

fn extend_auto_wan_interfaces(text: &str, interfaces: &[String]) -> String {
    let had_trailing_newline = text.ends_with('\n');
    let mut lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
    let Some(index) = find_wan_interface_line(&lines) else {
        return text.to_owned();
    };
    let line = &lines[index];
    let indent_len = line.len() - line.trim_start().len();
    let indent = &line[..indent_len];
    let (code, comment) = match line.split_once('#') {
        Some((code, comment)) => (code, Some(comment)),
        None => (line.as_str(), None),
    };
    let Some((_, value)) = code.trim_start().split_once(':') else {
        return text.to_owned();
    };
    let mut items: Vec<String> = value
        .split(',')
        .map(|item| item.trim().trim_matches(|ch| ch == '\'' || ch == '"'))
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if !items.iter().any(|item| item.eq_ignore_ascii_case("auto")) {
        return text.to_owned();
    }

    let mut changed = false;
    for interface in interfaces {
        if !items
            .iter()
            .any(|item| item.eq_ignore_ascii_case(interface))
        {
            items.push(interface.clone());
            changed = true;
        }
    }
    if !changed {
        return text.to_owned();
    }

    let mut updated = format!("{indent}wan_interface: {}", items.join(", "));
    if let Some(comment) = comment {
        updated.push_str("  #");
        updated.push_str(comment);
    }
    lines[index] = updated;
    let mut output = lines.join("\n");
    if had_trailing_newline {
        output.push('\n');
    }
    output
}

fn find_wan_interface_line(lines: &[String]) -> Option<usize> {
    lines.iter().position(|line| {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            return false;
        }
        trimmed
            .strip_prefix("wan_interface")
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
    })
}

fn active_ipv6_default_interfaces() -> Vec<String> {
    let global = global_ipv6_interfaces();
    if global.is_empty() {
        return Vec::new();
    }
    let mut names = BTreeSet::new();
    if let Some(text) = ipv6_route_table_output() {
        for line in text.lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.first().copied() != Some("default") {
                continue;
            }
            let Some(index) = tokens.iter().position(|token| *token == "dev") else {
                continue;
            };
            let Some(name) = tokens.get(index + 1) else {
                continue;
            };
            if is_usable_wan_interface(name) && global.contains(*name) {
                names.insert((*name).to_owned());
            }
        }
    }
    if names.is_empty() {
        // Some Android `ip` builds do not implement `route show table all`.
        // `/proc/net/ipv6_route` still exposes default routes without shelling
        // out; add any global-IPv6 interface found there as a bounded fallback.
        if let Ok(text) = fs::read_to_string("/proc/net/ipv6_route") {
            for line in text.lines() {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if tokens.len() < 10
                    || tokens[0] != "00000000000000000000000000000000"
                    || tokens[1] != "00"
                {
                    continue;
                }
                let name = tokens[9];
                if is_usable_wan_interface(name) && global.contains(name) {
                    names.insert(name.to_owned());
                }
            }
        }
    }
    if names.is_empty() {
        // Last-resort fail-safe for ROMs where route enumeration is restricted:
        // bind every running interface that owns a global IPv6 address. This
        // prevents an IPv6-capable cellular path from escaping Honk's TC hooks
        // when Android keeps its default route outside the tables we can read.
        for name in &global {
            if interface_is_up_and_running(name) {
                names.insert(name.clone());
            }
        }
    }
    // Do not drop an unknown WAN when dumpsys is unavailable or the ROM
    // changes its format. This filter applies only to generated additions.
    if !names.is_empty() {
        if let Ok(out) = Command::new("/system/bin/dumpsys")
            .args(["-t", "2", "connectivity"])
            .output()
        {
            if out.status.success() {
                exclude_ims(&mut names, &String::from_utf8_lossy(&out.stdout));
            }
        }
    }
    names.into_iter().collect()
}

fn exclude_ims(names: &mut BTreeSet<String>, dump: &str) {
    let mut ims = BTreeSet::new();
    let mut keep = BTreeSet::new();
    for line in dump
        .lines()
        .map(str::trim_start)
        .filter(|s| s.starts_with("NetworkAgentInfo{network{"))
    {
        let Some((_, lp)) = line.split_once("lp{{InterfaceName: ") else {
            continue;
        };
        let Some(name) = lp.split_whitespace().next() else {
            continue;
        };
        let caps = lp
            .split_once(" nc{[")
            .and_then(|(_, s)| s.split_once("Capabilities: "))
            .and_then(|(_, s)| s.split_whitespace().next())
            .unwrap_or("");
        let mut flags = caps.split('&');
        if flags.clone().any(|v| v == "IMS") && !flags.any(|v| v == "INTERNET") {
            ims.insert(name);
        } else {
            keep.insert(name);
        }
    }
    names.retain(|s| !ims.contains(s.as_str()) || keep.contains(s.as_str()));
}

#[cfg(test)]
mod ims_tests {
    use super::*;
    fn check(caps: &[&str], expected: bool) {
        let mut names = BTreeSet::from(["cell".to_string(), "wifi".to_string()]);
        let dump = caps.iter().map(|c| format!("  NetworkAgentInfo{{network{{1}} lp{{{{InterfaceName: cell X}}}} nc{{[ Transports: CELLULAR Capabilities: {c} X\n")).collect::<String>();
        exclude_ims(&mut names, &dump);
        assert_eq!(names.contains("cell"), expected);
        assert!(names.contains("wifi"));
    }
    #[test]
    fn ims_only() {
        check(&["IMS&VALIDATED"], false)
    }
    #[test]
    fn shared_interface() {
        check(&["IMS", "INTERNET"], true);
        check(&["INTERNET&IMS"], true)
    }
    #[test]
    fn missing_info() {
        check(&[], true);
        check(&["NOT_IMS"], true);
        check(&["IMS", ""], true)
    }
}

fn interface_is_up_and_running(name: &str) -> bool {
    let path = Path::new("/sys/class/net").join(name).join("flags");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(flags) = u32::from_str_radix(raw.trim().trim_start_matches("0x"), 16) else {
        return false;
    };
    const IFF_UP: u32 = 0x1;
    const IFF_RUNNING: u32 = 0x40;
    flags & IFF_UP != 0 && flags & IFF_RUNNING != 0
}

fn ipv6_route_table_output() -> Option<String> {
    for program in ["ip", "/system/bin/ip", "/vendor/bin/ip"] {
        let Ok(output) = Command::new(program)
            .args(["-6", "route", "show", "table", "all"])
            .output()
        else {
            continue;
        };
        if output.status.success() {
            return Some(String::from_utf8_lossy(&output.stdout).into_owned());
        }
    }
    None
}

fn global_ipv6_interfaces() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(text) = fs::read_to_string("/proc/net/if_inet6") else {
        return names;
    };
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 || tokens[3] != "00" {
            continue;
        }
        let name = tokens[5];
        if is_usable_wan_interface(name) {
            names.insert(name.to_owned());
        }
    }
    names
}

fn is_usable_wan_interface(name: &str) -> bool {
    !name.is_empty()
        && name != "lo"
        && name != "dummy0"
        && !name.starts_with("ifb")
        && !name.starts_with("dae")
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_active_ipv6_interfaces_next_to_auto_and_is_idempotent() {
        let text = "global {\n  wan_interface: auto # keep\n  lan_interface: wlan2\n}\n";
        let once = extend_auto_wan_interfaces(
            text,
            &["rmnet_data5".to_string(), "rmnet_data1".to_string()],
        );
        assert!(once.contains("wan_interface: auto, rmnet_data5, rmnet_data1  # keep"));
        let twice = extend_auto_wan_interfaces(
            &once,
            &["rmnet_data5".to_string(), "rmnet_data1".to_string()],
        );
        assert_eq!(once, twice);
    }

    #[test]
    fn leaves_explicit_interfaces_untouched() {
        let text = "global {\n  wan_interface: wlan0\n}\n";
        assert_eq!(
            extend_auto_wan_interfaces(text, &["rmnet_data5".to_string()]),
            text
        );
    }

    #[test]
    fn quoted_auto_is_recognized_and_normalized() {
        let text = "global {\n  wan_interface: 'auto'\n}\n";
        let updated = extend_auto_wan_interfaces(text, &["rmnet_data5".to_string()]);
        assert!(updated.contains("wan_interface: auto, rmnet_data5"));
        assert_eq!(
            updated,
            extend_auto_wan_interfaces(&updated, &["rmnet_data5".to_string()])
        );
    }
}
