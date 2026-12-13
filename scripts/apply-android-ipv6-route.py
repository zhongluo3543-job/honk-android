from pathlib import Path

config_path = Path("src/crates/honk-config/src/config.rs")
text = config_path.read_text()


def replace_once(source: str, old: str, new: str) -> str:
    count = source.count(old)
    if count != 1:
        raise SystemExit(f"expected exactly one source anchor, found {count}: {old[:100]!r}")
    return source.replace(old, new, 1)


old_probe = '''pub fn default_route_interface_by_socket_probe() -> Option<String> {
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
new_probe = '''pub fn default_route_interface_v4_by_socket_probe() -> Option<String> {
    if let Some(iface) = probe_default_interface_via_udp_connect() {
        return Some(iface);
    }
    let trie = std::fs::read_to_string("/proc/thread-self/net/fib_trie")
        .or_else(|_| std::fs::read_to_string("/proc/net/fib_trie")).ok()?;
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
if old_probe in text:
    text = replace_once(text, old_probe, new_probe)
elif "pub fn default_route_interface_v4_by_socket_probe()" not in text:
    raise SystemExit("default route probe anchor not found")
config_path.write_text(text)

interface_path = Path("src/crates/honk-core/src/ebpf/interface.rs")
text = interface_path.read_text()
old_route = '''        default_route(std::fs::read_to_string("/proc/thread-self/net/route"))?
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
new_route = '''        let ipv4 = default_route(std::fs::read_to_string("/proc/thread-self/net/route"))?
            .or_else(honk_config::config::default_route_interface_v4_by_socket_probe);
        let ipv6 = honk_config::config::default_route_interface_v6_by_socket_probe();
        match (ipv4, ipv6) {
            (Some(v4), Some(v6)) if v4 != v6 => Some(format!("{v4}\\n{v6}")),
            (Some(v4), _) => Some(v4),
            (None, Some(v6)) => Some(v6),
            (None, None) => None,
        }'''
text = replace_once(text, old_route, new_route)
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
text = replace_once(text, old_resolve, new_resolve)
interface_path.write_text(text)

state_path = Path("src/crates/honk-core/src/ebpf/real/interface_state.rs")
text = state_path.read_text()
old_match = '''                        || (honk_config::config::is_auto_interface(entry)
                            && topology.default_route.as_ref() == Some(*name))'''
new_match = '''                        || (honk_config::config::is_auto_interface(entry)
                            && topology.default_route.as_deref().is_some_and(|routes| {
                                routes.split('\\n').any(|route| route == name)
                            }))'''
text = replace_once(text, old_match, new_match)
state_path.write_text(text)
print("Applied independent IPv4/IPv6 auto-WAN route detection and binding")
