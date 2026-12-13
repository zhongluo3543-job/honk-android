from pathlib import Path

path = Path("src/crates/honk-config/src/config.rs")
text = path.read_text()

def replace_once(old: str, new: str) -> None:
    global text
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"expected exactly one source anchor, found {count}: {old[:100]!r}")
    text = text.replace(old, new, 1)

old_probe = '''pub fn default_route_interface_by_socket_probe() -> Option<String> {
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
new_probe = '''pub fn default_route_interface_by_socket_probe() -> Option<String> {
    // UDP connect performs route/source selection locally; it sends no packet.
    // IPv4 remains first for dual-stack networks. IPv6-only Android networks
    // (no CLAT/default IPv4 route) use the active IPv6 policy route instead
    // of falling through to a guessed per-network table.
    if let Some(iface) = probe_default_interface_via_udp_connect() {
        return Some(iface);
    }
    if let Some(iface) = probe_default_interface_via_udp_connect_v6() {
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
replace_once(old_probe, new_probe)

anchor = '''/// Extract the interface index from Android netd's per-network routing tables'''
insert = '''/// Probe Android/Linux IPv6 policy routing when no usable IPv4 route exists.
/// UDP connect does not transmit; getsockname reports the source address selected
/// by the kernel's active IPv6 rules. Mapping that address back to getifaddrs
/// avoids guessing an interface from an unrelated or inactive routing table.
fn probe_default_interface_via_udp_connect_v6() -> Option<String> {
    use std::net::{Ipv6Addr, SocketAddr, UdpSocket};

    for target in ["[2001:4860:4860::8888]:53", "[2606:4700:4700::1111]:53"] {
        let Ok(target) = target.parse::<SocketAddr>() else {
            continue;
        };
        let Ok(socket) = UdpSocket::bind("[::]:0") else {
            return None;
        };
        if socket.connect(target).is_err() {
            continue;
        }
        let Ok(SocketAddr::V6(local)) = socket.local_addr() else {
            continue;
        };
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
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !address.is_unicast_link_local()
}

fn usable_route_interface_name(name: &str) -> bool {
    !name.is_empty() && name != "lo" && name != "dummy0" && !name.starts_with("dae")
}

fn interface_for_ipv6_address(address: Ipv6Addr) -> Option<String> {
    let wanted = address.octets();
    // SAFETY: getifaddrs returns a linked list which is freed before returning;
    // each address is checked for null and only sockaddr_in6 is read for AF_INET6.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut found = None;
        let mut current = head;
        while !current.is_null() {
            let entry = &*current;
            if !entry.ifa_addr.is_null()
                && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET6
            {
                let source = (*(entry.ifa_addr as *const libc::sockaddr_in6))
                    .sin6_addr
                    .s6_addr;
                if source == wanted {
                    let name = std::ffi::CStr::from_ptr(entry.ifa_name)
                        .to_string_lossy()
                        .into_owned();
                    if usable_route_interface_name(&name) {
                        found = Some(name);
                        break;
                    }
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
    fn ipv6_default_route_probe_accepts_global_and_ula_sources() {
        for address in ["2001:4860::2", "fd00:686f:6e6b::2"] {
            assert!(usable_ipv6_route_source(&address.parse::<Ipv6Addr>().unwrap()));
        }
    }

    #[test]
    fn ipv6_default_route_probe_rejects_non_routable_sources() {
        for address in ["::", "::1", "fe80::1", "ff02::1"] {
            assert!(!usable_ipv6_route_source(&address.parse::<Ipv6Addr>().unwrap()), "{address}");
        }
    }

    #[test]
    fn ipv6_default_route_probe_rejects_honk_owned_and_loopback_links() {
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
if "fn probe_default_interface_via_udp_connect_v6()" not in text:
    text = text.replace(anchor, insert + anchor, 1)
path.write_text(text)
print("Applied guarded IPv6-only default-route fallback")
