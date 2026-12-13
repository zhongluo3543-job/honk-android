from pathlib import Path


def replace_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise SystemExit(f"expected exactly one {label} anchor, found {count}: {old[:120]!r}")
    return source.replace(old, new, 1)


config_path = Path("src/crates/honk-config/src/config.rs")
text = config_path.read_text()

old_interface_host_cidrs = '''fn interface_host_cidrs(iface: &str) -> Vec<String> {
    let iface = iface.trim();
    let owned;
    let iface = if is_auto_interface(iface) {
        owned = default_route_interface().unwrap_or_default();
        if owned.is_empty() {
            return Vec::new();
        }
        owned.as_str()
    } else {
        iface
    };'''
new_interface_host_cidrs = '''fn interface_host_cidrs(iface: &str) -> Vec<String> {
    let iface = iface.trim();
    let interface_names = if is_auto_interface(iface) {
        let names = default_route_interfaces();
        if names.is_empty() {
            return Vec::new();
        }
        names
    } else {
        vec![iface.to_owned()]
    };'''
text = replace_once(
    text,
    old_interface_host_cidrs,
    new_interface_host_cidrs,
    "interface_host_cidrs",
)
text = replace_once(
    text,
    '            if name == iface && !ifa.ifa_addr.is_null() {',
    '            if interface_names.iter().any(|candidate| candidate.as_str() == name.as_ref())\n                && !ifa.ifa_addr.is_null()\n            {',
    "interface name filter",
)

old_route_probe = '''pub fn default_route_interface_by_socket_probe() -> Option<String> {
    if let Some(iface) = probe_default_interface_via_udp_connect() {
        return Some(iface);
    }
    if let Ok(trie) = std::fs::read_to_string("/proc/thread-self/net/fib_trie")
        .or_else(|_| std::fs::read_to_string("/proc/net/fib_trie"))
        && let Some(ifindex) = parse_android_netd_default_ifindex(&trie)
        && let Some(name) = ifindex_to_name(ifindex)
    {
        return Some(name);
    }
    None
}'''
new_route_probe = '''pub fn default_route_interface_v4_by_socket_probe() -> Option<String> {
    if let Some(iface) = probe_default_interface_via_udp_connect() {
        return Some(iface);
    }
    let trie = std::fs::read_to_string("/proc/thread-self/net/fib_trie")
        .or_else(|_| std::fs::read_to_string("/proc/net/fib_trie"))
        .ok()?;
    let ifindex = parse_android_netd_default_ifindex(&trie)?;
    ifindex_to_name(ifindex)
}

pub fn default_route_interface_v6_by_socket_probe() -> Option<String> {
    probe_default_interface_via_udp_connect_v6()
}

pub fn default_route_interface_by_socket_probe() -> Option<String> {
    default_route_interface_v4_by_socket_probe()
        .or_else(default_route_interface_v6_by_socket_probe)
}'''
text = replace_once(text, old_route_probe, new_route_probe, "IPv4 route probe")

old_default_route = '''pub fn default_route_interface() -> Option<String> {
    if let Ok(text) = std::fs::read_to_string("/proc/net/route")
        && let Some(iface) = default_route_interface_from(&text)
    {
        return Some(iface);
    }
    default_route_interface_by_socket_probe()
}'''
new_default_route = '''pub fn default_route_interfaces() -> Vec<String> {
    let mut routes = Vec::with_capacity(2);
    let ipv4 = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|text| default_route_interface_from(&text))
        .or_else(default_route_interface_v4_by_socket_probe);
    if let Some(name) = ipv4 {
        routes.push(name);
    }
    if let Some(name) = default_route_interface_v6_by_socket_probe()
        && !routes.iter().any(|existing| existing == &name)
    {
        routes.push(name);
    }
    routes
}

pub fn default_route_interface() -> Option<String> {
    default_route_interfaces().into_iter().next()
}'''
text = replace_once(text, old_default_route, new_default_route, "default route interface")

anchor = '''/// Extract the interface index from Android netd's per-network routing tables'''
insert = '''/// Probe IPv6 policy routing when no usable IPv4 route exists. UDP connect does
/// not transmit; getsockname reports the source selected by active kernel rules.
fn probe_default_interface_via_udp_connect_v6() -> Option<String> {
    use std::net::{SocketAddr, UdpSocket};

    for target in ["[2001:4860:4860::8888]:53", "[2606:4700:4700::1111]:53"] {
        let Ok(target) = target.parse::<SocketAddr>() else { continue };
        let Ok(socket) = UdpSocket::bind("[::]:0") else { return None };
        if socket.connect(target).is_err() { continue; }
        let Ok(SocketAddr::V6(local)) = socket.local_addr() else { continue };
        let source = *local.ip();
        if usable_ipv6_route_source(&source)
            && let Some(interface) = interface_for_ipv6_address(source)
        {
            return Some(interface);
        }
    }
    None
}

fn usable_ipv6_route_source(address: &std::net::Ipv6Addr) -> bool {
    !address.is_unspecified() && !address.is_loopback()
        && !address.is_multicast() && !address.is_unicast_link_local()
}

fn usable_route_interface_name(name: &str) -> bool {
    !name.is_empty() && name != "lo" && name != "dummy0" && !name.starts_with("dae")
}

fn interface_for_ipv6_address(address: std::net::Ipv6Addr) -> Option<String> {
    let wanted = address.octets();
    // SAFETY: getifaddrs returns a linked list freed before returning; AF_INET6
    // addresses are read only after checking the family and the pointer.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 { return None; }
        let mut found = None;
        let mut current = head;
        while !current.is_null() {
            let entry = &*current;
            if !entry.ifa_addr.is_null()
                && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET6
            {
                let source = (*(entry.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr;
                if source == wanted {
                    let name = std::ffi::CStr::from_ptr(entry.ifa_name)
                        .to_string_lossy().into_owned();
                    if usable_route_interface_name(&name) { found = Some(name); break; }
                }
            }
            current = entry.ifa_next;
        }
        libc::freeifaddrs(head);
        found
    }
}

#[cfg(test)]
mod android_ipv6_default_route_tests {
    use super::{usable_ipv6_route_source, usable_route_interface_name};
    use std::net::Ipv6Addr;

    #[test]
    fn accepts_global_and_ula_route_sources() {
        for address in ["2001:4860::2", "fd00:686f:6e6b::2"] {
            assert!(usable_ipv6_route_source(&address.parse::<Ipv6Addr>().unwrap()));
        }
    }

    #[test]
    fn rejects_non_routable_sources() {
        for address in ["::", "::1", "fe80::1", "ff02::1"] {
            assert!(!usable_ipv6_route_source(&address.parse::<Ipv6Addr>().unwrap()), "{address}");
        }
    }

    #[test]
    fn rejects_loopback_dummy_and_honk_owned_interfaces() {
        for name in ["", "lo", "dummy0", "dae0", "dae0peer"] {
            assert!(!usable_route_interface_name(name), "{name:?}");
        }
        for name in ["wlan0", "rmnet_data0", "v4-rmnet_data0", "eth0.100"] {
            assert!(usable_route_interface_name(name), "{name:?}");
        }
    }
}

'''
if anchor not in text:
    raise SystemExit("IPv6 interface helper insertion anchor not found")
text = text.replace(anchor, insert + anchor, 1)
config_path.write_text(text)

interface_path = Path("src/crates/honk-core/src/ebpf/interface.rs")
text = interface_path.read_text()
old_topology_route = '''        default_route(std::fs::read_to_string("/proc/thread-self/net/route"))?
            .or_else(honk_config::config::default_route_interface_by_socket_probe)
            .or_else(|| {
                let trie = std::fs::read_to_string("/proc/thread-self/net/fib_trie")
                    .or_else(|_| std::fs::read_to_string("/proc/net/fib_trie"))
                    .ok()?;
                let ifindex = honk_config::config::parse_android_netd_default_ifindex(&trie)?;
                links
                    .iter()
                    .find(|l| l.ifindex.get() == ifindex)
                    .map(|l| l.name.clone())
            })'''
new_topology_route = '''        let mut routes = Vec::with_capacity(2);
        if let Some(name) = default_route(std::fs::read_to_string("/proc/thread-self/net/route"))?
            .or_else(honk_config::config::default_route_interface_v4_by_socket_probe)
        {
            routes.push(name);
        }
        if let Some(name) = honk_config::config::default_route_interface_v6_by_socket_probe()
            && !routes.iter().any(|existing| existing == &name)
        {
            routes.push(name);
        }
        (!routes.is_empty()).then(|| routes.join("\\n"))'''
text = replace_once(text, old_topology_route, new_topology_route, "topology default route")
old_resolve = '''        let name = if is_auto_interface(entry) {
            match default_route {
                Some(name) => name,
                None => {
                    note_unbound(unbound, entry, UnboundReason::AutoUnresolved);
                    continue;
                }
            }
        } else {
            entry.as_str()
        };
        if !resolved.iter().any(|(existing, _)| existing == name) {
            resolved.push((name.to_string(), entry.clone()));
        }'''
new_resolve = '''        if is_auto_interface(entry) {
            let mut found = false;
            if let Some(routes) = default_route {
                for name in routes.split('\\n').filter(|name| !name.is_empty()) {
                    found = true;
                    if !resolved.iter().any(|(existing, _)| existing == name) {
                        resolved.push((name.to_string(), entry.clone()));
                    }
                }
            }
            if !found {
                note_unbound(unbound, entry, UnboundReason::AutoUnresolved);
            }
            continue;
        }
        let name = entry.as_str();
        if !resolved.iter().any(|(existing, _)| existing == name) {
            resolved.push((name.to_string(), entry.clone()));
        }'''
text = replace_once(text, old_resolve, new_resolve, "auto interface resolution")
interface_path.write_text(text)

state_path = Path("src/crates/honk-core/src/ebpf/real/interface_state.rs")
text = state_path.read_text()
old_auto_match = '''                        || (honk_config::config::is_auto_interface(entry)
                            && topology.default_route.as_ref() == Some(*name))'''
new_auto_match = '''                        || (honk_config::config::is_auto_interface(entry)
                            && topology.default_route.as_deref().is_some_and(|routes| {
                                routes.split('\\n').any(|route| route == name)
                            }))'''
text = replace_once(text, old_auto_match, new_auto_match, "auto interface sysctl target")
state_path.write_text(text)

# Keep a pure planner regression test for two independent family exits.
tests_path = Path("src/crates/honk-core/src/ebpf/interface/tests.rs")
text = tests_path.read_text()
test_anchor = '''#[test]
fn absent_names_are_unbound_and_not_bound_entries() {'''
test_insert = '''#[test]
fn resolved_auto_includes_independent_ipv4_and_ipv6_routes() {
    let mut topo = topology(&[base()]);
    topo.default_route = Some("ens3\\neth1".into());
    let plan = planned(&["auto"], &[], &topo);
    assert_eq!(plan.lan, ["ens3", "eth1"]);
    assert_eq!(
        set(&plan),
        [
            "2 in lan_ingress_l2",
            "2 eg lan_egress_l2",
            "3 in lan_ingress_l2",
            "3 eg lan_egress_l2",
        ]
    );
}

'''
text = replace_once(text, test_anchor, test_insert + test_anchor, "dual-stack auto planner test")
tests_path.write_text(text)

print("Applied reproducible dual-stack IPv4/IPv6 auto-WAN transform")
