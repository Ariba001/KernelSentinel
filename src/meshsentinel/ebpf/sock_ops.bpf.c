// SPDX-License-Identifier: GPL-2.0
/*
 * MeshSentinel-GNN: eBPF Socket Operations Telemetry Probe
 * Intercepts TCP connection establishment and termination events
 */

#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct flow_event_t {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u32 pid;
    __u32 tg_id;
    __u64 cgroup_id;
    __u64 bytes_sent;
    __u64 bytes_received;
    __u32 srtt_us;
    __u32 tcp_state;
    __u64 timestamp_ns;
};

// 16MB Ring Buffer for low-latency kernel-to-userspace event stream
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB
} flow_events SEC(".maps");

// Active flow tracking map keyed by socket cookie
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64); // Socket Cookie
    __type(value, struct flow_event_t);
} active_flows SEC(".maps");

SEC("sockops")
int bpf_sockmap_tracer(struct bpf_sock_ops *skops) {
    __u32 op = skops->op;
    __u64 sock_cookie = bpf_get_socket_cookie(skops);

    switch (op) {
        case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
        case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB: {
            struct flow_event_t event = {};
            if (skops->family != 2) return 0; // IPv4 only

            event.src_ip = skops->local_ip4;
            event.dst_ip = skops->remote_ip4;
            event.src_port = bpf_ntohl(skops->local_port);
            event.dst_port = bpf_ntohl(skops->remote_port >> 16);
            event.pid = bpf_get_current_pid_tgid() >> 32;
            event.tg_id = (__u32)bpf_get_current_pid_tgid();
            event.cgroup_id = bpf_get_current_cgroup_id();
            event.timestamp_ns = bpf_ktime_get_ns();
            event.tcp_state = BPF_TCP_ESTABLISHED;
            event.srtt_us = skops->srtt_us >> 3;

            bpf_map_update_elem(&active_flows, &sock_cookie, &event, BPF_ANY);
            break;
        }

        case BPF_SOCK_OPS_STATE_CB: {
            int new_state = skops->args[1];

            if (new_state == BPF_TCP_CLOSE) {
                struct flow_event_t *ev = bpf_map_lookup_elem(&active_flows, &sock_cookie);
                if (ev) {
                    ev->bytes_sent = skops->bytes_acked;
                    ev->bytes_received = skops->bytes_received;
                    ev->tcp_state = BPF_TCP_CLOSE;
                    ev->timestamp_ns = bpf_ktime_get_ns();

                    struct flow_event_t *out = bpf_ringbuf_reserve(&flow_events, sizeof(struct flow_event_t), 0);
                    if (out) {
                        *out = *ev;
                        bpf_ringbuf_submit(out, 0);
                    }
                    bpf_map_delete_elem(&active_flows, &sock_cookie);
                }
            }
            break;
        }
    }
    return 0;
}

char _license[] SEC("license") = "GPL";
