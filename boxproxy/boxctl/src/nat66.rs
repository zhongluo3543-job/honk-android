//! Root/eBPF WAN NAT66 support for the IPv6 address guard.
//!
//! The guard removes the carrier's global IPv6 addresses from active WAN
//! interfaces so WebRTC cannot enumerate them. This module restores native
//! IPv6 connectivity without a TUN/VPN: egress rewrites the interface's ULA to
//! the saved public address, and ingress rewrites the public destination back
//! to the ULA. The ULA is chosen checksum-neutral so TCP/UDP/ICMPv6 checksums
//! do not need per-packet recomputation.
//!
//! It uses only pinned eBPF objects under /sys/fs/bpf/nat66 and TCX links. The
//! first packet on an interface passes through two small TCX programs before
//! Honk's own TCX programs, then continues on the normal Honk path.

use crate::config::Config;
use crate::Result;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const BPF_ROOT: &str = "/sys/fs/bpf/nat66";
const MAP_ROOT: &str = "/sys/fs/bpf/nat66/maps";
const MAP_PIN: &str = "/sys/fs/bpf/nat66/maps/nat_map";
const INGRESS_PROG_PIN: &str = "/sys/fs/bpf/nat66/nat6_ingress";
const EGRESS_PROG_PIN: &str = "/sys/fs/bpf/nat66/nat6_egress";
const VERSION: &str = "nat66-v1";
const BPF_OBJ_GET: u32 = 7;
const BPF_OBJ_PIN: u32 = 6;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_PROG_GET_FD_BY_ID: u32 = 13;
const BPF_PROG_QUERY: u32 = 16;
const BPF_LINK_CREATE: u32 = 28;
const BPF_LINK_DETACH: u32 = 34;
const BPF_TCX_INGRESS: u32 = 46;
const BPF_TCX_EGRESS: u32 = 47;
const BPF_F_BEFORE: u32 = 1 << 3;
const BPF_F_RDONLY: u32 = 1 << 3;
const BPF_ANY: u64 = 0;
const ATTR_SIZE: usize = 152;

const BPF_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nat6.bpf.o"));

#[repr(C)]
struct NatEntry {
    enabled: u32,
    reserved: u32,
    ula: [u32; 4],
    public_addr: [u32; 4],
}

fn put_u32(attr: &mut [u64; 19], off: usize, value: u32) {
    unsafe {
        ((attr.as_mut_ptr() as *mut u8).add(off) as *mut u32).write_unaligned(value);
    }
}

fn put_u64(attr: &mut [u64; 19], off: usize, value: u64) {
    unsafe {
        ((attr.as_mut_ptr() as *mut u8).add(off) as *mut u64).write_unaligned(value);
    }
}

fn get_u32(attr: &[u64; 19], off: usize) -> u32 {
    unsafe { ((attr.as_ptr() as *const u8).add(off) as *const u32).read_unaligned() }
}

fn bpf(cmd: u32, attr: &mut [u64; 19]) -> std::result::Result<i64, std::io::Error> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            attr.as_mut_ptr(),
            ATTR_SIZE,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn c_path(path: &Path) -> Result<std::ffi::CString> {
    std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| format!("path contains NUL: {}", path.display()))
}

fn open_pin(path: &Path, writable: bool) -> Result<OwnedFd> {
    let name = c_path(path)?;
    let mut attr = [0u64; 19];
    put_u64(&mut attr, 0, name.as_ptr() as usize as u64);
    put_u32(&mut attr, 8, 0);
    put_u32(&mut attr, 12, if writable { 0 } else { BPF_F_RDONLY });
    let fd =
        bpf(BPF_OBJ_GET, &mut attr).map_err(|e| format!("open BPF pin {}: {e}", path.display()))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn pin_fd(path: &Path, fd: RawFd) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create BPF pin dir {}: {e}", parent.display()))?;
    }
    let name = c_path(path)?;
    let mut attr = [0u64; 19];
    put_u64(&mut attr, 0, name.as_ptr() as usize as u64);
    put_u32(&mut attr, 8, fd as u32);
    put_u32(&mut attr, 12, 0);
    bpf(BPF_OBJ_PIN, &mut attr)
        .map(|_| ())
        .map_err(|e| format!("pin BPF object {}: {e}", path.display()))
}

fn link_pin(ifindex: u32, ingress: bool) -> PathBuf {
    PathBuf::from(format!(
        "{}/link_{}_{}",
        BPF_ROOT,
        ifindex,
        if ingress { "ingress" } else { "egress" }
    ))
}

fn addr_words(addr: Ipv6Addr) -> [u32; 4] {
    let octets = addr.octets();
    let mut out = [0u32; 4];
    for i in 0..4 {
        out[i] = u32::from_ne_bytes([
            octets[i * 4],
            octets[i * 4 + 1],
            octets[i * 4 + 2],
            octets[i * 4 + 3],
        ]);
    }
    out
}

fn map_set_raw(enabled: bool, ifindex: u32, ula: Ipv6Addr, public: Ipv6Addr) -> Result<()> {
    let fd = open_pin(Path::new(MAP_PIN), true)?;
    let key = ifindex;
    let value = NatEntry {
        enabled: if enabled { 1 } else { 0 },
        reserved: 0,
        ula: addr_words(ula),
        public_addr: addr_words(public),
    };
    let mut attr = [0u64; 19];
    put_u32(&mut attr, 0, fd.as_raw_fd() as u32);
    put_u64(&mut attr, 8, &key as *const u32 as usize as u64);
    put_u64(&mut attr, 16, &value as *const NatEntry as usize as u64);
    put_u64(&mut attr, 24, BPF_ANY as u64);
    bpf(BPF_MAP_UPDATE_ELEM, &mut attr)
        .map(|_| ())
        .map_err(|e| format!("update nat66 map for ifindex {ifindex}: {e}"))
}

fn query_chain(ifindex: u32, attach_type: u32) -> Result<(Vec<(u32, u32)>, u64)> {
    let mut progs = [0u32; 64];
    let mut links = [0u32; 64];
    let mut attr = [0u64; 19];
    put_u32(&mut attr, 0, ifindex);
    put_u32(&mut attr, 4, attach_type);
    put_u32(&mut attr, 24, progs.len() as u32);
    put_u64(&mut attr, 16, progs.as_mut_ptr() as usize as u64);
    put_u64(&mut attr, 40, links.as_mut_ptr() as usize as u64);
    let rc = bpf(BPF_PROG_QUERY, &mut attr)
        .map_err(|e| format!("query TCX chain ifindex {ifindex}: {e}"))?;
    let _ = rc;
    let count = (get_u32(&attr, 24) as usize).min(progs.len());
    let revision = unsafe { ((attr.as_ptr() as *const u8).add(56) as *const u64).read_unaligned() };
    Ok(((0..count).map(|i| (progs[i], links[i])).collect(), revision))
}

fn get_prog_fd(prog_id: u32) -> Result<OwnedFd> {
    let mut attr = [0u64; 19];
    put_u32(&mut attr, 0, prog_id);
    let fd = bpf(BPF_PROG_GET_FD_BY_ID, &mut attr)
        .map_err(|e| format!("get BPF program fd for id {prog_id}: {e}"))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn create_tcx_before(
    ifindex: u32,
    attach_type: u32,
    prog_pin: &Path,
    link_pin_path: &Path,
) -> Result<()> {
    if link_pin_path.exists() {
        return Ok(());
    }
    let prog = open_pin(prog_pin, false)?;
    let (chain, revision) = query_chain(ifindex, attach_type)?;
    let relative = if let Some((first_prog, _)) = chain.first() {
        let old = get_prog_fd(*first_prog)?;
        // Keep the fd alive until after link_create.
        let fd = old.as_raw_fd();
        let mut attr = [0u64; 19];
        put_u32(&mut attr, 0, prog.as_raw_fd() as u32);
        put_u32(&mut attr, 4, ifindex);
        put_u32(&mut attr, 8, attach_type);
        put_u32(&mut attr, 12, BPF_F_BEFORE);
        put_u32(&mut attr, 16, fd as u32);
        put_u64(&mut attr, 24, revision);
        let link_fd = bpf(BPF_LINK_CREATE, &mut attr)
            .map_err(|e| format!("attach nat66 TCX to ifindex {ifindex}: {e}"))?;
        let link = unsafe { OwnedFd::from_raw_fd(link_fd as RawFd) };
        pin_fd(link_pin_path, link.as_raw_fd())?;
        drop(link);
        return Ok(());
    } else {
        0
    };
    let mut attr = [0u64; 19];
    put_u32(&mut attr, 0, prog.as_raw_fd() as u32);
    put_u32(&mut attr, 4, ifindex);
    put_u32(&mut attr, 8, attach_type);
    put_u32(&mut attr, 12, BPF_F_BEFORE);
    put_u32(&mut attr, 16, relative);
    put_u64(&mut attr, 24, revision);
    let link_fd = bpf(BPF_LINK_CREATE, &mut attr)
        .map_err(|e| format!("attach nat66 TCX to ifindex {ifindex}: {e}"))?;
    let link = unsafe { OwnedFd::from_raw_fd(link_fd as RawFd) };
    pin_fd(link_pin_path, link.as_raw_fd())?;
    Ok(())
}

fn detach_link(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    // Writability is required for BPF_LINK_DETACH; BPF_F_RDONLY makes the
    // kernel return EINVAL for a pinned link.
    let fd = open_pin(path, true)?;
    let mut attr = [0u64; 19];
    put_u32(&mut attr, 0, fd.as_raw_fd() as u32);
    let result = bpf(BPF_LINK_DETACH, &mut attr);
    drop(fd);
    let _ = fs::remove_file(path);
    result
        .map(|_| ())
        .map_err(|e| format!("detach nat66 link {}: {e}", path.display()))
}

fn attach_interface(ifindex: u32) -> Result<()> {
    create_tcx_before(
        ifindex,
        BPF_TCX_INGRESS,
        Path::new(INGRESS_PROG_PIN),
        &link_pin(ifindex, true),
    )?;
    if let Err(err) = create_tcx_before(
        ifindex,
        BPF_TCX_EGRESS,
        Path::new(EGRESS_PROG_PIN),
        &link_pin(ifindex, false),
    ) {
        let _ = detach_link(&link_pin(ifindex, true));
        return Err(err);
    }
    Ok(())
}

fn detach_interface(ifindex: u32) {
    let _ = detach_link(&link_pin(ifindex, true));
    let _ = detach_link(&link_pin(ifindex, false));
}

fn write_if_changed(path: &Path, data: &[u8]) -> Result<()> {
    if fs::read(path).ok().as_deref() == Some(data) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create {} failed: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("write {} failed: {e}", path.display()))
}

fn find_bpftool() -> Option<String> {
    for p in ["/system/bin/bpftool", "/usr/sbin/bpftool", "bpftool"] {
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

fn pins_ready() -> bool {
    Path::new(INGRESS_PROG_PIN).exists()
        && Path::new(EGRESS_PROG_PIN).exists()
        && Path::new(MAP_PIN).exists()
}

fn cleanup_pins() {
    if let Ok(entries) = fs::read_dir(BPF_ROOT) {
        let paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("link_"))
            })
            .collect();
        for p in paths {
            let _ = detach_link(&p);
            let _ = fs::remove_file(&p);
        }
    }
    let _ = fs::remove_dir_all(BPF_ROOT);
}

fn ensure_loaded(config: &Config) -> Result<()> {
    let dir = config.paths.run.join("nat66");
    let obj = dir.join("nat6.bpf.o");
    let version_path = dir.join("version");
    let version_ok = fs::read_to_string(&version_path)
        .map(|v| v.trim() == VERSION)
        .unwrap_or(false);
    if pins_ready() && version_ok {
        return Ok(());
    }
    cleanup_pins();
    write_if_changed(&obj, BPF_IMAGE)?;
    fs::write(&version_path, format!("{VERSION}\n"))
        .map_err(|e| format!("write nat66 version failed: {e}"))?;
    fs::create_dir_all(MAP_ROOT).map_err(|e| format!("create {MAP_ROOT} failed: {e}"))?;
    let bpftool = find_bpftool().ok_or_else(|| "bpftool not found for nat66".to_string())?;
    let output = Command::new(&bpftool)
        .args([
            "prog",
            "loadall",
            obj.to_string_lossy().as_ref(),
            BPF_ROOT,
            "pinmaps",
            MAP_ROOT,
        ])
        .output()
        .map_err(|e| format!("run {bpftool} loadall failed: {e}"))?;
    if !output.status.success() {
        let _ = cleanup_pins();
        return Err(format!(
            "load nat66 BPF object failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if !pins_ready() {
        let _ = cleanup_pins();
        return Err("nat66 BPF load did not produce expected pins".to_string());
    }
    Ok(())
}

/// Ensure the per-interface TCX programs and map entry are active.
pub(crate) fn ensure_interface(
    config: &Config,
    ifindex: u32,
    ula: Ipv6Addr,
    public: Ipv6Addr,
) -> Result<()> {
    ensure_loaded(config)?;
    map_set_raw(true, ifindex, ula, public)?;
    if let Err(err) = attach_interface(ifindex) {
        let _ = map_set_raw(false, ifindex, ula, public);
        return Err(err);
    }
    // Verify the map entry was accepted; this also catches a silently missing
    // map after an external bpffs cleanup.
    map_set_raw(true, ifindex, ula, public)?;
    Ok(())
}

/// Disable translation and detach only this interface's TCX links.
pub(crate) fn disable_interface(ifindex: u32) {
    if Path::new(MAP_PIN).exists() {
        let _ = map_set_raw(false, ifindex, Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
    }
    detach_interface(ifindex);
}

/// Remove all nat66 links, programs and maps. Safe to call repeatedly.
pub(crate) fn cleanup_all() {
    cleanup_pins();
}
