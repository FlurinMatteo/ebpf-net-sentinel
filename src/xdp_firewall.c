#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stdint.h>

#ifndef __section
#define __section(NAME) __attribute__((section(NAME), used))
#endif

struct packet_stats {
    uint64_t rx_packets;
    uint64_t dropped_syn_flood;
    uint64_t dropped_malformed;
};

static __always_inline int parse_ipv4(void *data, void *data_end, struct iphdr **iph) {
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return -1;
    }
    if (eth->h_proto != __builtin_bswap16(ETH_P_IP)) {
        return -1;
    }
    *iph = (struct iphdr *)(eth + 1);
    if ((void *)(*iph + 1) > data_end) {
        return -1;
    }
    if ((*iph)->ihl < 5) {
        return -1;
    }
    return 0;
}

__section("xdp")
int xdp_sentinel_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct iphdr *iph = NULL;

    if (parse_ipv4(data, data_end, &iph) < 0) {
        return XDP_PASS;
    }

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)iph + (iph->ihl * 4);
        if ((void *)(tcph + 1) > data_end) {
            return XDP_DROP;
        }
        /* Drop invalid Xmas / NULL TCP flag combinations at NIC driver level */
        if ((tcph->fin && tcph->syn) || (tcph->syn && tcph->rst)) {
            return XDP_DROP;
        }
    }

    return XDP_PASS;
}

char _license[] __section("license") = "GPL";
