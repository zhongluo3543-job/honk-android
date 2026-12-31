// SPDX-License-Identifier: GPL-2.0
// Prototype: checksum-neutral IPv6 NAT66 at WAN TCX ingress/egress.
// Address rewrites are performed before Honk's TCX programs.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_IFINDEX 1024
#define ETH_HLEN 14
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#define TC_ACT_UNSPEC (-1)

struct ipv6_addr { __u32 w[4]; };

struct nat_entry {
    __u32 enabled;
    __u32 reserved;
    struct ipv6_addr ula;
    struct ipv6_addr public_addr;
};

struct nat_stats {
    __u64 seen;
    __u64 egress_rewrites;
    __u64 ingress_rewrites;
    __u64 errors;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_IFINDEX);
    __type(key, __u32);
    __type(value, struct nat_entry);
} nat_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_IFINDEX);
    __type(key, __u32);
    __type(value, struct nat_stats);
} nat_stats_map SEC(".maps");

static __always_inline int addr_eq(const struct ipv6_addr *a, const struct ipv6_addr *b)
{
    return a->w[0] == b->w[0] && a->w[1] == b->w[1] &&
           a->w[2] == b->w[2] && a->w[3] == b->w[3];
}

// Same approach as Honk's l3_link_h_len: the kernel's network-header position
// is authoritative, not packet bytes alone. Returns 0 (bare IP), 14 (Ethernet),
// or -1 when the layout cannot be determined.
static __always_inline int l3_link_h_len(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    __u32 head = (__u32)((long)data_end - (long)data);
    if (head < ETH_HLEN + 1 || head > ETH_HLEN + 1 + 0xffff)
        return 0;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;
    if (eth->h_proto != (__be16)skb->protocol)
        return 0;
    __u32 offset = head - ETH_HLEN - 1;
    __u8 probe = 0;
    if (bpf_skb_load_bytes_relative(skb, offset, &probe, 1, BPF_HDR_START_NET) != 0)
        return 0;
    if (bpf_skb_load_bytes_relative(skb, offset, &probe, 2, BPF_HDR_START_NET) == 0)
        return 0;
    return ETH_HLEN;
}

static __always_inline int is_ipv6(struct __sk_buff *skb, int off)
{
    __u8 first = 0;
    if (bpf_skb_load_bytes(skb, off, &first, 1) != 0)
        return 0;
    return (first >> 4) == 6;
}

static __always_inline int do_egress(struct __sk_buff *skb, struct nat_entry *e, int off)
{
    struct ipv6_addr cur;
    if (bpf_skb_load_bytes(skb, off + 8, &cur, sizeof(cur)) != 0)
        return TC_ACT_UNSPEC;
    if (!addr_eq(&cur, &e->ula))
        return TC_ACT_UNSPEC;
    struct ipv6_addr pub = e->public_addr;
    // Checksum-neutral ULA: replacing the 128-bit source leaves the
    // one's-complement sum unchanged, so TCP/UDP/ICMPv6 checksums stay valid.
    if (bpf_skb_store_bytes(skb, off + 8, &pub, sizeof(pub), 0) != 0)
        return TC_ACT_SHOT;
    return TC_ACT_UNSPEC;
}

static __always_inline int do_ingress(struct __sk_buff *skb, struct nat_entry *e, int off)
{
    struct ipv6_addr cur;
    if (bpf_skb_load_bytes(skb, off + 24, &cur, sizeof(cur)) != 0)
        return TC_ACT_UNSPEC;
    if (!addr_eq(&cur, &e->public_addr))
        return TC_ACT_UNSPEC;
    struct ipv6_addr ula = e->ula;
    if (bpf_skb_store_bytes(skb, off + 24, &ula, sizeof(ula), 0) != 0)
        return TC_ACT_SHOT;
    return TC_ACT_UNSPEC;
}

static __always_inline int process(struct __sk_buff *skb, int ingress)
{
    __u32 key = skb->ifindex;
    if (key >= MAX_IFINDEX)
        return TC_ACT_UNSPEC;
    struct nat_entry *e = bpf_map_lookup_elem(&nat_map, &key);
    if (!e || !e->enabled)
        return TC_ACT_UNSPEC;
    int off = l3_link_h_len(skb);
    if (off < 0 || !is_ipv6(skb, off))
        return TC_ACT_UNSPEC;

    struct nat_stats *st = bpf_map_lookup_elem(&nat_stats_map, &key);
    if (st)
        __sync_fetch_and_add(&st->seen, 1);

    int ret = ingress ? do_ingress(skb, e, off) : do_egress(skb, e, off);
    if (ret == TC_ACT_SHOT) {
        if (st)
            __sync_fetch_and_add(&st->errors, 1);
        return TC_ACT_UNSPEC;
    }
    return TC_ACT_UNSPEC;
}

SEC("tc/egress")
int nat6_egress(struct __sk_buff *skb)
{
    return process(skb, 0);
}

SEC("tc/ingress")
int nat6_ingress(struct __sk_buff *skb)
{
    return process(skb, 1);
}

char LICENSE[] SEC("license") = "GPL";
