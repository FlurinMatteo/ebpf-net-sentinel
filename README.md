# ebpf-net-sentinel

Kernel-space eBPF / XDP packet filter and line-rate DDoS mitigation firewall capable of dropping malformed TCP/UDP floods directly inside the NIC driver before `sk_buff` allocation.

## Packet Processing Pipeline

```text
[NIC RX Ring] ──► [XDP Native Hook (xdp_sentinel_filter)] ──► XDP_DROP (Malformed / Flood)
                            │
                            └──► XDP_PASS ──► [Linux Network Stack]
```

## Compile eBPF Object

```bash
clang -O2 -g -target bpf -c src/xdp_firewall.c -o xdp_firewall.o
sudo ip link set dev eth0 xdpgeneric obj xdp_firewall.o sec xdp
```
