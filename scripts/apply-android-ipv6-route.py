#!/usr/bin/env python3
"""Verify permanent Android dual-stack default-route support.

The implementation belongs in the Rust sources so CI, local and self-hosted
builds all compile the same code. This guard replaces the former CI-only source
rewriter and fails early if the implementation is accidentally removed.
"""
from pathlib import Path

checks = {
    "src/crates/honk-config/src/config.rs": [
        "pub fn default_route_interfaces() -> Vec<String>",
        "pub fn default_route_interface_v4_by_socket_probe() -> Option<String>",
        "pub fn default_route_interface_v6_by_socket_probe() -> Option<String>",
        "fn probe_default_interface_via_udp_connect_v6() -> Option<String>",
    ],
    "src/crates/honk-core/src/ebpf/interface.rs": [
        "default_route_interface_v4_by_socket_probe",
        "default_route_interface_v6_by_socket_probe",
        "routes.split('\\n')",
    ],
    "src/crates/honk-core/src/ebpf/real/interface_state.rs": [
        "routes.split('\\n')",
    ],
    "src/crates/honk-core/src/ebpf/interface/tests.rs": [
        "fn resolved_auto_includes_independent_ipv4_and_ipv6_routes()",
    ],
}

for filename, needles in checks.items():
    source = Path(filename).read_text()
    missing = [needle for needle in needles if needle not in source]
    if missing:
        raise SystemExit(f"{filename}: missing permanent dual-stack implementation: {missing}")

print("Verified: IPv4 and IPv6 auto-WAN hooks are implemented in Rust source.")
