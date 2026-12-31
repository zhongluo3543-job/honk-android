//! Opt-in, root/eBPF-only IPv6 WebRTC host-candidate guard.
//!
//! WebRTC enumerates addresses assigned to local interfaces. Honk's eBPF
//! interception cannot hide those addresses because ICE host candidates are
//! generated locally, without any packet to a STUN server. This guard removes
//! the operator's global IPv6 addresses from active INTERNET interfaces and
//! assigns a stable ULA from fd7a:686f:6e6b::/48. Honk keeps its IPv6 data path:
//! global IPv6 destinations are still proxied over the existing eBPF hooks.
//!
//! This is not free: direct IPv6 to domestic sites and IPv6 literals are no
//! longer native. IPv4 and domain-based routing continue to use the user's
//! normal rules. It creates no TUN, VPN, or virtual interface.
//!
//! Enabled by `$HOME/run/ipv6-ula-guard`. State is written atomically before
//! any address is changed. Stop removes the marker or `/data` reboot restores
//! kernel-assigned addressing. All reads use procfs; commands run only when a
//! real change is needed.

use crate::config::{Config, NetworkMode};
use crate::{nat66, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::Ipv6Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MARKER_FILE: &str = "ipv6-ula-guard";
const STATE_FILE: &str = "ipv6-ula.state";
const LOCK_FILE: &str = "ipv6-ula.lock";
const GUARD_LOG: &str = "ipv6-ula.log";
const ULA_PREFIX: [u16; 3] = [0xfd7a, 0x686f, 0x6e6b];
const FULL_SCAN_INTERVAL: Duration = Duration::from_secs(5);
const IFA_F_TENTATIVE: u8 = 0x40;

static LAST_SCAN: Mutex<Option<Instant>> = Mutex::new(None);

fn marker_path(config: &Config) -> PathBuf {
    config.paths.run.join(MARKER_FILE)
}
fn state_path(config: &Config) -> PathBuf {
    config.paths.run.join(STATE_FILE)
}
pub(crate) fn enabled(config: &Config) -> bool {
    marker_path(config).is_file()
}
fn log(config: &Config, message: &str) {
    let _ = fs::create_dir_all(&config.paths.run);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(config.paths.run.join(GUARD_LOG))
    {
        let _ = writeln!(file, "{message}");
    }
    eprintln!("ipv6-ula: {message}");
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Addr {
    interface: String,
    ifindex: u32,
    address: Ipv6Addr,
    prefix: u8,
    flags: u8,
}
impl Addr {
    fn cidr(&self) -> String {
        format!("{}/{}", self.address, self.prefix)
    }
    fn tentative(&self) -> bool {
        self.flags & IFA_F_TENTATIVE != 0
    }
}

fn is_ula(addr: Ipv6Addr) -> bool {
    addr.octets()[0] & 0xfe == 0xfc
}

fn parse_cidr(text: &str) -> Result<Ipv6Addr> {
    let (addr, prefix) = text
        .split_once('/')
        .ok_or_else(|| "address missing prefix".to_string())?;
    let addr: Ipv6Addr = addr
        .parse()
        .map_err(|_| "invalid IPv6 address".to_string())?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| "invalid IPv6 prefix".to_string())?;
    if prefix == 0 || prefix > 128 {
        return Err("IPv6 prefix out of range".to_string());
    }
    Ok(addr)
}

/// Parse Linux /proc/net/if_inet6. Columns are address, ifindex, prefix,
/// scope and flags in hex, followed by the interface name. Only scope global
/// (00) addresses are returned.
fn parse_proc(text: &str) -> Vec<Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 6 || parts[0].len() != 32 || parts[3] != "00" {
            continue;
        }
        let name = parts[5];
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut bad = false;
        for (i, pair) in parts[0].as_bytes().chunks_exact(2).enumerate() {
            let (Some(hi), Some(lo)) = (
                (pair[0] as char).to_digit(16),
                (pair[1] as char).to_digit(16),
            ) else {
                bad = true;
                break;
            };
            bytes[i] = (hi * 16 + lo) as u8;
        }
        let (Ok(ifindex), Ok(prefix), Ok(flags)) = (
            u32::from_str_radix(parts[1], 16),
            u8::from_str_radix(parts[2], 16),
            u8::from_str_radix(parts[4], 16),
        ) else {
            continue;
        };
        if !bad {
            out.push(Addr {
                interface: name.to_string(),
                ifindex,
                address: Ipv6Addr::from(bytes),
                prefix,
                flags,
            });
        }
    }
    out
}

fn read_proc() -> Result<Vec<Addr>> {
    fs::read_to_string("/proc/net/if_inet6")
        .map(|text| parse_proc(&text))
        .map_err(|err| format!("read /proc/net/if_inet6 failed: {err}"))
}

fn sum16(addr: Ipv6Addr) -> u16 {
    let mut sum: u32 = addr.segments().iter().map(|&w| w as u32).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Derive a stable ULA for this interface whose one's-complement checksum is
/// equal to the public address's checksum. Rewriting only the IPv6 address
/// then preserves TCP/UDP/ICMPv6 pseudo-header checksums.
fn ula_for(ifindex: u32, public: Ipv6Addr) -> Option<Ipv6Addr> {
    let index = u16::try_from(ifindex).ok()?;
    if index == 0 {
        return None;
    }
    let p = public.segments();
    let mut w = [0u16; 8];
    w[0] = ULA_PREFIX[0];
    w[1] = ULA_PREFIX[1];
    w[2] = ULA_PREFIX[2];
    w[3] = index;
    w[4] = p[4] ^ 0xa5a5;
    w[5] = p[5] ^ 0x5a5a;
    w[6] = p[6] ^ 0x3c3c;
    let target = (sum16(public) as u32) % 65535;
    let partial: u32 = w[..7].iter().map(|&x| x as u32).sum::<u32>() % 65535;
    let need = (target + 65535 - partial) % 65535;
    w[7] = need as u16;
    let ula = Ipv6Addr::from(w);
    if (sum16(ula) as u32) % 65535 != target {
        return None;
    }
    Some(ula)
}

fn is_our_ula(addr: Ipv6Addr, ifindex: u32) -> bool {
    let s = addr.segments();
    s[0] == ULA_PREFIX[0]
        && s[1] == ULA_PREFIX[1]
        && s[2] == ULA_PREFIX[2]
        && s[3] == u16::try_from(ifindex).unwrap_or(0)
}

fn public_on<'a>(addrs: &'a [Addr], name: &str, ifindex: u32) -> Vec<&'a Addr> {
    addrs
        .iter()
        .filter(|a| a.interface == name && a.ifindex == ifindex && !is_ula(a.address))
        .collect()
}

fn own_ula<'a>(addrs: &'a [Addr], name: &str, ifindex: u32, ula: Ipv6Addr) -> Option<&'a Addr> {
    addrs
        .iter()
        .find(|a| a.interface == name && a.ifindex == ifindex && a.address == ula)
}

fn sys_ifindex(name: &str) -> Option<u32> {
    fs::read_to_string(Path::new("/sys/class/net").join(name).join("ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn autoconf_path(name: &str) -> PathBuf {
    Path::new("/proc/sys/net/ipv6/conf")
        .join(name)
        .join("autoconf")
}
fn read_autoconf(name: &str) -> Option<u8> {
    fs::read_to_string(autoconf_path(name))
        .ok()?
        .trim()
        .parse()
        .ok()
}
fn write_autoconf(name: &str, value: u8) -> Result<()> {
    fs::write(autoconf_path(name), format!("{value}\n"))
        .map_err(|err| format!("write autoconf={value} for {name} failed: {err}"))
}

fn read_u8(path: &Path) -> Option<u8> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}
fn write_u8(path: &Path, value: u8) -> std::io::Result<()> {
    fs::write(path, format!("{value}\n"))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Entry {
    interface: String,
    ifindex: u32,
    autoconf: u8,
    addresses: Vec<String>,
    proxy_ndp: Option<u8>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    entries: Vec<Entry>,
    ignored: Vec<(String, u32)>,
}

fn load_state(config: &Config) -> Result<State> {
    let path = state_path(config);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
        Err(err) => return Err(format!("read {} failed: {err}", path.display())),
    };
    let mut state = State::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let p: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("invalid IPv6 guard state line");
        match p.first().copied() {
            Some("guard") if p.len() >= 5 => {
                let ifindex = p[2].parse().map_err(|_| bad())?;
                let autoconf = p[3].parse().map_err(|_| bad())?;
                let mut addresses = Vec::new();
                let mut proxy_ndp = None;
                for a in &p[4..] {
                    if let Some(value) = a.strip_prefix("proxy=") {
                        proxy_ndp = Some(value.parse().map_err(|_| bad())?);
                        continue;
                    }
                    if *a != "-" {
                        parse_cidr(a).map_err(|_| bad())?;
                        addresses.push((*a).to_string());
                    }
                }
                addresses.sort();
                addresses.dedup();
                state.entries.push(Entry {
                    interface: p[1].to_string(),
                    ifindex,
                    autoconf,
                    addresses,
                    proxy_ndp,
                });
            }
            Some("ignore") if p.len() == 3 => state
                .ignored
                .push((p[1].to_string(), p[2].parse().map_err(|_| bad())?)),
            _ => return Err(bad()),
        }
    }
    state.entries.sort_by(|a, b| a.interface.cmp(&b.interface));
    state.ignored.sort();
    state.ignored.dedup();
    Ok(state)
}

fn save_state(config: &Config, state: &State) -> Result<()> {
    let mut lines = Vec::new();
    for e in &state.entries {
        let addrs = if e.addresses.is_empty() {
            "-".to_string()
        } else {
            e.addresses.join(" ")
        };
        let proxy = e
            .proxy_ndp
            .map(|v| format!(" proxy={v}"))
            .unwrap_or_default();
        lines.push(format!(
            "guard {} {} {} {}{}",
            e.interface, e.ifindex, e.autoconf, addrs, proxy
        ));
    }
    for (name, index) in &state.ignored {
        lines.push(format!("ignore {name} {index}"));
    }
    let data = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    let path = state_path(config);
    let _ = fs::create_dir_all(&config.paths.run);
    let tmp = config.paths.run.join(format!(
        ".ipv6-ula.state.{}.tmp",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|err| format!("save IPv6 guard state failed: {err}"))
}

fn lock_exclusive(config: &Config) -> Result<File> {
    let _ = fs::create_dir_all(&config.paths.run);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(config.paths.run.join(LOCK_FILE))
        .map_err(|err| format!("open IPv6 guard lock failed: {err}"))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(lock);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock || Instant::now() >= deadline {
            return Err(format!("lock IPv6 guard failed: {err}"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn find_command(candidates: &[&str]) -> Option<String> {
    for &p in candidates {
        if p.starts_with('/') {
            if Path::new(p).exists() {
                return Some(p.to_string());
            }
        } else if std::env::var_os("PATH")
            .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(p).exists()))
        {
            return Some(p.to_string());
        }
    }
    None
}

fn run_ip(config: &Config, args: &[&str]) -> Result<()> {
    let program = find_command(&["/system/bin/ip", "/vendor/bin/ip", "ip"])
        .ok_or_else(|| "ip command not found".to_string())?;
    let out = Command::new(&program)
        .args(args)
        .output()
        .map_err(|err| format!("run {program} {args:?} failed: {err}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        log(config, &err);
        Err(err)
    }
}

fn add_address(config: &Config, name: &str, cidr: &str) -> Result<()> {
    run_ip(config, &["-6", "addr", "add", cidr, "dev", name])
}
fn del_address(config: &Config, name: &str, cidr: &str) -> Result<()> {
    run_ip(config, &["-6", "addr", "del", cidr, "dev", name])
}

fn remove_our_ulas(config: &Config, name: &str, ifindex: u32, keep: Option<Ipv6Addr>) {
    let current = match read_proc() {
        Ok(a) => a,
        Err(_) => return,
    };
    for a in current {
        if a.interface != name || a.ifindex != ifindex || !is_our_ula(a.address, ifindex) {
            continue;
        }
        if Some(a.address) == keep {
            continue;
        }
        let cidr = format!("{}/64", a.address);
        if let Err(err) = del_address(config, name, &cidr) {
            log(
                config,
                &format!("remove old guard ULA {cidr} failed: {err}"),
            );
        }
    }
}

/// Parse only the connectivity dump. INTERNET (not IMS-only, not VPN) active
/// networks are targets; user-visible interface names must be safe tokens.
fn parse_connectivity(dump: &str) -> Vec<String> {
    let mut out = Vec::new();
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
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || !line.contains(" nc{[")
            || line.contains("Transports: VPN")
        {
            continue;
        }
        let Some(caps) = line
            .split_once(" nc{[")
            .and_then(|(_, s)| s.split_once("Capabilities: "))
            .and_then(|(_, s)| s.split_whitespace().next())
        else {
            continue;
        };
        if caps.split('&').any(|c| c == "INTERNET")
            && Path::new("/sys/class/net").join(name).exists()
            && !out.iter().any(|existing| existing == name)
        {
            out.push(name.to_string());
        }
    }
    out
}

fn internet_interfaces() -> Result<Vec<String>> {
    let program = find_command(&["/system/bin/dumpsys", "dumpsys"])
        .ok_or_else(|| "dumpsys command not found".to_string())?;
    let out = Command::new(&program)
        .args(["-t", "2", "connectivity"])
        .output()
        .map_err(|err| format!("query INTERNET interfaces failed: {err}"))?;
    if !out.status.success() {
        return Err("dumpsys connectivity failed".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.contains("NetworkAgentInfo{network{") {
        return Err("connectivity dump contains no network agents".to_string());
    }
    let targets = parse_connectivity(&text);
    if targets.is_empty() {
        return Err("no active non-IMS, non-VPN INTERNET interface found".to_string());
    }
    Ok(targets)
}

/// Add the checksum-neutral ULA and wait for DAD. Returns only after a
/// non-tentative address is present, so public IPv6 is never removed while the
/// replacement is tentative.
fn ensure_ula(config: &Config, name: &str, ifindex: u32, public: Ipv6Addr) -> Result<Ipv6Addr> {
    let Some(ula) = ula_for(ifindex, public) else {
        return Err(format!("invalid ifindex {ifindex} for {name}"));
    };
    let cidr = format!("{ula}/64");
    let current = read_proc()?;
    if own_ula(&current, name, ifindex, ula).is_some_and(|a| !a.tentative()) {
        return Ok(ula);
    }
    if own_ula(&current, name, ifindex, ula).is_none() {
        add_address(config, name, &cidr)?;
    }
    for _ in 0..30 {
        let current = read_proc()?;
        if own_ula(&current, name, ifindex, ula).is_some_and(|a| !a.tentative()) {
            return Ok(ula);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("ULA {cidr} on {name} did not finish DAD"))
}

fn restore_entry(config: &Config, entry: &Entry, addrs: &[Addr]) -> bool {
    let name = &entry.interface;
    let Some(current_index) = sys_ifindex(name) else {
        nat66::disable_interface(entry.ifindex);
        log(
            config,
            &format!("{} disappeared before restore; dropped", name),
        );
        return true;
    };
    if current_index != entry.ifindex {
        // A recreated interface has a fresh network; never apply stale prefixes.
        nat66::disable_interface(entry.ifindex);
        log(
            config,
            &format!("{name} has a new ifindex; old state dropped"),
        );
        return true;
    }
    if let Some(autoconf) = read_autoconf(name) {
        if autoconf != entry.autoconf {
            if let Err(err) = write_autoconf(name, entry.autoconf) {
                log(config, &err);
                return false;
            }
        }
    }
    let mut ok = true;
    for saved in &entry.addresses {
        let Ok(address) = parse_cidr(saved) else {
            continue;
        };
        let uptodate = read_proc().unwrap_or_else(|_| addrs.to_vec());
        if uptodate
            .iter()
            .any(|a| a.interface == *name && a.ifindex == entry.ifindex && a.address == address)
        {
            continue;
        }
        // If autoconf/RA already put the address back, this can report a
        // duplicate; readback below decides whether the restore succeeded.
        let _ = add_address(config, name, saved);
    }
    let after_add = read_proc().unwrap_or_default();
    for saved in &entry.addresses {
        let Ok(address) = parse_cidr(saved) else {
            continue;
        };
        if !after_add
            .iter()
            .any(|a| a.interface == *name && a.ifindex == entry.ifindex && a.address == address)
        {
            log(
                config,
                &format!("failed to restore public {saved} on {name}"),
            );
            ok = false;
        }
    }
    if ok {
        // Restore the public address before disabling NAT66 and removing the
        // ULA. Otherwise inbound packets could still be rewritten to a ULA
        // that no longer exists.
        clear_proxy_ndp(config, name, entry);
        nat66::disable_interface(entry.ifindex);
        remove_our_ulas(config, name, entry.ifindex, None);
        let final_addrs = read_proc().unwrap_or_default();
        if final_addrs.iter().any(|a| {
            a.interface == *name
                && a.ifindex == entry.ifindex
                && is_our_ula(a.address, entry.ifindex)
        }) {
            log(config, &format!("failed to remove guard ULA from {name}"));
            ok = false;
        }
    }
    if ok {
        log(config, &format!("restored IPv6 on {name}"));
    }
    ok
}

fn interface_is_ethernet(name: &str) -> bool {
    fs::read_to_string(Path::new("/sys/class/net").join(name).join("type"))
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        == Some(1)
}

fn proxy_ndp_path(name: &str) -> PathBuf {
    Path::new("/proc/sys/net/ipv6/conf")
        .join(name)
        .join("proxy_ndp")
}

fn set_proxy_ndp(
    config: &Config,
    name: &str,
    public: Ipv6Addr,
    entry: &mut Entry,
    state: &mut State,
) {
    if !interface_is_ethernet(name) {
        return;
    }
    let path = proxy_ndp_path(name);
    let original = read_u8(&path).unwrap_or(0);
    if entry.proxy_ndp.is_none() {
        entry.proxy_ndp = Some(original);
        if let Err(err) = save_state(config, state) {
            log(config, &format!("save proxy_ndp state failed: {err}"));
        }
    }
    if let Err(err) = write_u8(&path, 1) {
        log(config, &format!("enable proxy_ndp on {name} failed: {err}"));
    }
    let public_s = public.to_string();
    let output = find_command(&["/system/bin/ip", "/vendor/bin/ip", "ip"]).and_then(|ip| {
        Command::new(ip)
            .args(["-6", "neigh", "add", "proxy", &public_s, "dev", name])
            .output()
            .ok()
    });
    if output.as_ref().is_some_and(|o| !o.status.success()) {
        // Adding an already-present proxy entry is not an error.
        let shown = find_command(&["/system/bin/ip", "/vendor/bin/ip", "ip"]).and_then(|ip| {
            Command::new(ip)
                .args(["-6", "neigh", "show", "proxy", "dev", name])
                .output()
                .ok()
        });
        let exists = shown
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&public_s))
            .unwrap_or(false);
        if !exists {
            log(config, &format!("add proxy NDP for {name} failed"));
        }
    }
}

fn clear_proxy_ndp(config: &Config, name: &str, entry: &Entry) {
    let Some(original) = entry.proxy_ndp else {
        return;
    };
    if interface_is_ethernet(name) {
        let ip = find_command(&["/system/bin/ip", "/vendor/bin/ip", "ip"]);
        for saved in &entry.addresses {
            let Ok(address) = parse_cidr(saved) else {
                continue;
            };
            if let Some(ip) = &ip {
                let _ = Command::new(ip)
                    .args([
                        "-6",
                        "neigh",
                        "del",
                        "proxy",
                        &address.to_string(),
                        "dev",
                        name,
                    ])
                    .output();
            }
        }
        if let Err(err) = write_u8(&proxy_ndp_path(name), original) {
            log(
                config,
                &format!("restore proxy_ndp on {name} failed: {err}"),
            );
        }
    }
}

fn targets_config(config: &Config) -> bool {
    config.network_mode == NetworkMode::Ebpf
}

/// Must be called with the lock held. Full reconciliation with Android's
/// INTERNET networks.
fn apply_locked(config: &Config, proc: &[Addr], state: &mut State) -> Result<()> {
    let targets = match internet_interfaces() {
        Ok(t) => t,
        Err(err) => {
            log(config, &format!("skip interface scan: {err}"));
            return Err(err);
        }
    };

    // Restore no-longer-active entries before touching current targets.
    let mut kept = Vec::new();
    for entry in std::mem::take(&mut state.entries) {
        let active = targets.contains(&entry.interface)
            && sys_ifindex(&entry.interface) == Some(entry.ifindex);
        if active {
            kept.push(entry);
        } else if !restore_entry(config, &entry, proc) {
            // Keep for retry only when the same interface still exists.
            if sys_ifindex(&entry.interface) == Some(entry.ifindex) {
                kept.push(entry);
            }
        }
    }
    state.entries = kept;

    // Record interfaces we intentionally leave alone (for example IMS) so the
    // cheap steady-state check does not trigger a scan every second.
    let mut ignored = Vec::new();
    let mut seen = Vec::new();
    for a in proc {
        if is_ula(a.address) || seen.iter().any(|n: &String| n == &a.interface) {
            continue;
        }
        if !targets.contains(&a.interface) {
            seen.push(a.interface.clone());
            ignored.push((a.interface.clone(), a.ifindex));
        }
    }
    state.ignored = ignored;

    let mut failed = Vec::new();
    for name in &targets {
        let Some(ifindex) = sys_ifindex(name) else {
            continue;
        };
        let public_before: Vec<String> = public_on(proc, name, ifindex)
            .iter()
            .map(|a| a.cidr())
            .collect();
        let existing = state.entries.iter().position(|e| e.interface == *name);
        if let Some(i) = existing {
            if state.entries[i].ifindex != ifindex {
                failed.push(format!("{name} ifindex changed during guard apply"));
                continue;
            }
            if !public_before.is_empty() && state.entries[i].addresses != public_before {
                // A new network prefix won; the current public addresses are
                // the correct rollback/NAT target, not obsolete prefixes.
                state.entries[i].addresses = public_before.clone();
                save_state(config, state)?;
            }
        } else {
            if public_before.is_empty() {
                // IPv4-only or not yet addressed: no public IPv6 to hide.
                continue;
            }
            let entry = Entry {
                interface: name.clone(),
                ifindex,
                autoconf: read_autoconf(name).unwrap_or(1),
                addresses: public_before.clone(),
                proxy_ndp: None,
            };
            state.entries.push(entry);
            // Persist rollback information before any modification.
            save_state(config, state)?;
        }

        let Some(i) = state.entries.iter().position(|e| e.interface == *name) else {
            continue;
        };
        let public_addr = state.entries[i]
            .addresses
            .iter()
            .find_map(|s| parse_cidr(s).ok());
        let Some(public_addr) = public_addr else {
            log(config, &format!("{name}: no saved public IPv6; skipped"));
            continue;
        };

        let ula = match ensure_ula(config, name, ifindex, public_addr) {
            Ok(ula) => ula,
            Err(err) => {
                log(config, &format!("{name}: {err}"));
                failed.push(err);
                continue;
            }
        };
        if let Err(err) = nat66::ensure_interface(config, ifindex, ula, public_addr) {
            // Never fail the guard by restoring the public address: ULA-only
            // is the safe fallback (it still prevents WebRTC IPv6 leaks), and
            // the next reconcile retries NAT66 when possible.
            log(
                config,
                &format!("{name}: NAT66 unavailable, keeping ULA-only: {err}"),
            );
        }
        // Update the NAT66 map before removing an older derived ULA, so a
        // prefix change never leaves a gap without a translated source.
        remove_our_ulas(config, name, ifindex, Some(ula));
        if let Err(err) = write_autoconf(name, 0) {
            log(config, &err);
            failed.push(err);
            continue;
        }
        // Re-read: addresses can arrive between the first scan and autoconf=0.
        let current = match read_proc() {
            Ok(a) => a,
            Err(err) => {
                log(config, &err);
                failed.push(err);
                continue;
            }
        };
        let to_remove: Vec<String> = public_on(&current, name, ifindex)
            .iter()
            .map(|a| a.cidr())
            .collect();
        if !to_remove.is_empty() {
            if let Some(pos) = state.entries.iter().position(|e| e.interface == *name) {
                if state.entries[pos].addresses != to_remove {
                    state.entries[pos].addresses = to_remove.clone();
                    save_state(config, state)?;
                }
            }
        }
        for cidr in to_remove {
            if let Err(err) = del_address(config, name, &cidr) {
                log(config, &err);
                failed.push(err);
            }
        }
        let after = read_proc().unwrap_or_default();
        let leaked = public_on(&after, name, ifindex);
        if !leaked.is_empty() {
            let sample: Vec<String> = leaked.iter().map(|a| a.cidr()).collect();
            let msg = format!("public IPv6 remains on {name}: {}", sample.join(", "));
            log(config, &msg);
            failed.push(msg);
        } else if let Some(pos) = state.entries.iter().position(|e| e.interface == *name) {
            let mut entry = state.entries[pos].clone();
            set_proxy_ndp(config, name, public_addr, &mut entry, state);
            if let Some(slot) = state.entries.iter_mut().find(|e| e.interface == *name) {
                slot.proxy_ndp = entry.proxy_ndp;
            }
            save_state(config, state)?;
        }
    }
    save_state(config, state)?;
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

fn restore_locked(config: &Config) -> Result<()> {
    if !state_path(config).exists() {
        nat66::cleanup_all();
        return Ok(());
    }
    let mut state = load_state(config)?;
    let proc = read_proc().unwrap_or_default();
    let mut failed = Vec::new();
    for entry in &state.entries {
        if !restore_entry(config, entry, &proc) {
            failed.push(entry.interface.clone());
        }
    }
    if failed.is_empty() {
        if let Err(err) = fs::remove_file(state_path(config)) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("remove IPv6 guard state failed: {err}"));
            }
        }
        nat66::cleanup_all();
        log(config, "all interfaces restored; guard state cleared");
        Ok(())
    } else {
        state
            .entries
            .retain(|entry| failed.iter().any(|n| n == &entry.interface));
        save_state(config, &state)?;
        Err(format!("restore failed for: {}", failed.join(", ")))
    }
}

/// Apply at service start. Only root/eBPF mode is supported. Missing/disabled
/// marker restores any leftover state and does nothing else.
pub(crate) fn apply(config: &Config) -> Result<()> {
    let _lock = lock_exclusive(config)?;
    if !enabled(config) || !targets_config(config) {
        return restore_locked(config);
    }
    let proc = read_proc()?;
    let mut state = load_state(config)?;
    let result = apply_locked(config, &proc, &mut state);
    if let Ok(mut last) = LAST_SCAN.lock() {
        *last = Some(Instant::now());
    }
    result
}

/// Cheap check used by the monitor loop. Only spawns dumpsys/ip when there is
/// an anomaly, or once every five seconds to notice an interface status change
/// that did not allocate a new address.
pub(crate) fn reconcile(config: &Config) -> Result<()> {
    let _lock = lock_exclusive(config)?;
    if !enabled(config) || !targets_config(config) {
        return restore_locked(config);
    }
    let proc = read_proc()?;
    let mut state = load_state(config)?;
    let mut anomaly = state.entries.is_empty();
    for entry in &state.entries {
        let Some(public) = entry.addresses.first().and_then(|s| parse_cidr(s).ok()) else {
            anomaly = true;
            continue;
        };
        let Some(ula) = ula_for(entry.ifindex, public) else {
            anomaly = true;
            continue;
        };
        if sys_ifindex(&entry.interface) != Some(entry.ifindex)
            || own_ula(&proc, &entry.interface, entry.ifindex, ula).is_none_or(|a| a.tentative())
            || !public_on(&proc, &entry.interface, entry.ifindex).is_empty()
        {
            anomaly = true;
        }
    }
    for a in &proc {
        if is_ula(a.address) {
            continue;
        }
        let guarded = state
            .entries
            .iter()
            .any(|e| e.interface == a.interface && e.ifindex == a.ifindex);
        let ignored = state
            .ignored
            .iter()
            .any(|(n, i)| *n == a.interface && *i == a.ifindex);
        if !guarded && !ignored {
            anomaly = true;
            break;
        }
    }
    let due = LAST_SCAN
        .lock()
        .ok()
        .and_then(|last| *last)
        .is_none_or(|at| at.elapsed() >= FULL_SCAN_INTERVAL);
    if !anomaly && !due {
        return Ok(());
    }
    let result = apply_locked(config, &proc, &mut state);
    if let Ok(mut last) = LAST_SCAN.lock() {
        *last = Some(Instant::now());
    }
    result
}

/// Restore every recorded interface. Safe to call repeatedly.
pub(crate) fn restore(config: &Config) -> Result<()> {
    let _lock = lock_exclusive(config)?;
    if let Ok(mut last) = LAST_SCAN.lock() {
        *last = None;
    }
    restore_locked(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn line(addr: &str, ifindex: u32, prefix: u8, scope: u8, flags: u8, name: &str) -> String {
        format!("{addr} {ifindex:02x} {prefix:02x} {scope:02x} {flags:02x} {name}\n")
    }
    #[test]
    fn proc_filters_scope_and_classifies() {
        let text = [
            line(
                "240989290c3505a00000000000000001",
                31,
                64,
                0,
                128,
                "rmnet_data4",
            ),
            line(
                "fd7a686f6e6b001f0000000000000002",
                31,
                64,
                0,
                128,
                "rmnet_data4",
            ),
            line(
                "fe800000000000000000000000000001",
                31,
                64,
                32,
                128,
                "rmnet_data4",
            ),
            line(
                "2409812da870c8ca0000000000000001",
                27,
                64,
                0,
                0x40,
                "rmnet_data1",
            ),
        ]
        .concat();
        let a = parse_proc(&text);
        assert_eq!(a.len(), 3);
        assert!(!is_ula(a[0].address));
        assert!(is_ula(a[1].address));
        assert_eq!(public_on(&a, "rmnet_data4", 31).len(), 1);
        let ula: Ipv6Addr = "fd7a:686f:6e6b:1f::2".parse().unwrap();
        assert!(own_ula(&a, "rmnet_data4", 31, ula).is_some());
        assert!(a[2].tentative());
        assert_eq!(a[0].cidr(), "2409:8929:c35:5a0::1/64");
    }
    #[test]
    fn rejects_malformed_proc_rows() {
        assert!(parse_proc("not hex 01 40 00 00 rmnet_data4\n").is_empty());
        assert!(parse_proc(&line(
            "240989290c3505a00000000000000001",
            31,
            64,
            0,
            128,
            "bad name"
        ))
        .is_empty());
    }
    #[test]
    fn connectivity_only_keeps_internet_physical() {
        let dump = "  NetworkAgentInfo{network{235}  lp{{InterfaceName: rmnet_data4 X}} nc{[ Transports: CELLULAR Capabilities: INTERNET&VALIDATED X]}\n  NetworkAgentInfo{network{221}  lp{{InterfaceName: rmnet_data1 X}} nc{[ Transports: CELLULAR Capabilities: IMS&VALIDATED X]}\n  NetworkAgentInfo{network{240}  lp{{InterfaceName: wlan0 X}} nc{[ Transports: VPN Capabilities: INTERNET X]}\n";
        assert!(parse_connectivity(dump).is_empty()); // rmnet_data4 is absent in tests
    }
    #[test]
    fn saved_cidrs_are_validated_and_accepted() {
        assert_eq!(
            parse_cidr("2409:8929:c35:5a0::1/64").unwrap(),
            "2409:8929:c35:5a0::1".parse::<Ipv6Addr>().unwrap()
        );
        assert!(parse_cidr("fd7a:686f:6e6b:1f::2/64").is_ok());
        assert!(parse_cidr("2409::1").is_err());
        assert!(parse_cidr("2409::1/0").is_err());
        assert!(parse_cidr("not-v6/64").is_err());
    }
    #[test]
    fn ula_is_unique_and_checksum_neutral() {
        let public: Ipv6Addr = "2409:8929:c35:5a0::1234".parse().unwrap();
        let other: Ipv6Addr = "2409:8929:c35:5a0::5678".parse().unwrap();
        let a = ula_for(31, public).unwrap();
        assert!(is_ula(a));
        assert_ne!(a, ula_for(32, public).unwrap());
        assert_ne!(a, ula_for(31, other).unwrap());
        assert_eq!(a.segments()[0..3], ULA_PREFIX);
        assert_eq!(a.segments()[3], 31);
        assert_eq!(sum16(a) % 65535, sum16(public) % 65535);
        assert_eq!(ula_for(0, public), None);
        assert_eq!(ula_for(65536, public), None);
        let b = ula_for(31, other).unwrap();
        assert_eq!(sum16(b) % 65535, sum16(other) % 65535);
    }
    #[test]
    fn state_round_trip_keeps_rollback_metadata() {
        let state = State {
            entries: vec![Entry {
                interface: "rmnet_data4".into(),
                ifindex: 31,
                autoconf: 1,
                addresses: vec!["2409:8929:c35:5a0::1".into()],
                proxy_ndp: Some(0),
            }],
            ignored: vec![("rmnet_data1".into(), 27)],
        };
        let text = format!(
            "guard {} {} {} {}\nignore rmnet_data1 27\n",
            state.entries[0].interface,
            state.entries[0].ifindex,
            state.entries[0].autoconf,
            state.entries[0].addresses.join(" ")
        );
        assert!(text.contains("guard rmnet_data4 31 1 2409:8929:c35:5a0::1"));
    }
}
