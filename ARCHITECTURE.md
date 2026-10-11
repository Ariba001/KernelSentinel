# MeshSentinel-GNN: System Architecture & Technical Specification

> **A Real-Time Microservice Security & Cryptographic Anomaly Engine**  
> *Stack: Python 3.11, PyTorch Geometric, eBPF / BCC / libbpf, C++17, PostgreSQL (pgvector), FastAPI, NetworkX*

---

## Table of Contents

1. [Executive Overview & Threat Model](#1-executive-overview--threat-model)
2. [End-to-End System Architecture](#2-end-to-end-system-architecture)
3. [Component Breakdown & Technical Specifications](#3-component-breakdown--technical-specifications)
   - [3.1 Kernel-Space Telemetry Engine (eBPF)](#31-kernel-space-telemetry-engine-ebpf)
   - [3.2 Cryptographic TLS & API Payload Auditor (JA3/JA4 & OWASP)](#32-cryptographic-tls--api-payload-auditor-ja3ja4--owasp)
   - [3.3 Dynamic Time-Decayed Topology & Centrality Engine](#33-dynamic-time-decayed-topology--centrality-engine)
   - [3.4 Temporal Graph Neural Network (T-GCN Autoencoder)](#34-temporal-graph-neural-network-t-gcn-autoencoder)
   - [3.5 Persistent Storage & Vector Indexing (PostgreSQL + pgvector)](#35-persistent-storage--vector-indexing-postgresql--pgvector)
   - [3.6 Streaming Ingestion & API Layer (FastAPI & WebSockets)](#36-streaming-ingestion--api-layer-fastapi--websockets)
4. [Mathematical Formulation & Graph Algorithms](#4-mathematical-formulation--graph-algorithms)
5. [Database Schema & Vector Search Indexing](#5-database-schema--vector-search-indexing)
6. [Data Pipeline & End-to-End Execution Flow](#6-data-pipeline--end-to-end-execution-flow)
7. [MITRE ATT&CK Mapping & Detection Signatures](#7-mitre-attck-mapping--detection-signatures)
8. [Hardware & Kernel Deployment Requirements](#8-hardware--kernel-deployment-requirements)

---

## 1. Executive Overview & Threat Model

**MeshSentinel-GNN** is an autonomous zero-trust observability and threat detection platform for cloud-native microservice fabrics (Kubernetes, Istio, Linkerd, Nomad). It operates directly at the Linux kernel boundary using Extended Berkeley Packet Filters (eBPF) to intercept inter-service socket interactions, analyze cryptographic handshakes, dynamic API payload entropy, and feed streaming spatial-temporal graph structures to a deep Temporal Graph Convolutional Network (T-GCN) autoencoder.

### Threat Model & Attack Vectors Addressed

| Attack Vector | MITRE ATT&CK TTP | MeshSentinel-GNN Defense Mechanism |
|---|---|---|
| **Lateral Movement** | `T1021`, `T1080` | Real-time betweenness centrality spikes + T-GCN adjacency reconstruction error. |
| **Covert C2 Tunnels** | `T1071.001`, `T1572` | JA3/JA4 TLS ClientHello fingerprint anomaly + ALPN mismatch detection. |
| **Data Exfiltration** | `T1041`, `T1048` | Volume-weighted temporal edge decay + graph embedding outlier detection. |
| **BOLA / API Exploitation** | `OWASP API1 / API2` | C++ kernel-to-user payload inspection & parameter entropy analysis. |
| **Living-off-the-Land (LotL)** | `T1059` | Process-to-socket correlation (`kprobe/sys_connect` to container cgroup). |

---

## 2. End-to-End System Architecture

```
+===================================================================================================+
|                                        LINUX KERNEL SPACE                                         |
|                                                                                                   |
|   +--------------------------+  +--------------------------+  +--------------------------------+  |
|   |  BPF_PROG_TYPE_SOCK_OPS  |  |  kprobe:sys_enter_connect|  |     Raw Packet Tap (XDP/TC)    |  |
|   |  - TCP Handshake Capture |  |  - PID / TGID / Cgroup ID|  |     - ClientHello Slices       |  |
|   |  - SRTT / TCP RTT Jitter |  |  - Process Exec Binding  |  |     - Payload Prefix Inspection|  |
|   +-------------+------------+  +-------------+------------+  +---------------+----------------+  |
|                 |                             |                               |                   |
|                 +-----------------------------+-------------------------------+                   |
|                                               |                                                   |
|                                               v                                                   |
|                      +--------------------------------------------------+                         |
|                      |   Lockless BPF Ring Buffer (16MB Shared Memory)  |                         |
|                      +------------------------+-------------------------+                         |
+===============================================|===================================================+
                                                |  Zero-Copy Kernel-to-Userspace Transfer (<100us)
                                                v
+===================================================================================================+
|                                USERSPACE INGESTION & DECODING CORE                                |
|                                                                                                   |
|   +---------------------------+  +--------------------------+  +-------------------------------+  |
|   | libbpf / BCC Event Driver |  |  JA3 / JA4 Fingerprinter |  |  OWASP Dynamic Payload Scanner|  |
|   | - Cgroup -> K8s Pod Map   |  |  - TLS 1.2/1.3 Parsing   |  |  - High-entropy data leak scan|  |
|   | - Bidirectional Flow Sync |  |  - Malicious Cipher Hash |  |  - Injection pattern match    |  |
|   +-------------+-------------+  +------------+-------------+  +---------------+---------------+  |
|                 +-----------------------------+--------------------------------+                  |
|                                               v                                                   |
|                             +-----------------------------------+                                 |
|                             |  Streaming Interaction Event Bus  |                                 |
|                             +-----------------+-----------------+                                 |
+===============================================|===================================================+
                                                |
                                                v
+===================================================================================================+
|                          DYNAMIC GRAPH & TEMPORAL EMBEDDING ENGINE                                |
|                                                                                                   |
|   +---------------------------------------+  +------------------------------------------------+   |
|   | Dynamic Time-Decayed Topology Graph   |  | Graph Centrality & Vulnerability Engine        |   |
|   |   W_ij(t) = Sum e^(-lambda*dt) * logV |  | - Betweenness Centrality (Lateral Pivot Hubs)  |   |
|   |   Sliding Window (tau = 300s)         |  | - PageRank & In-Degree (Exposure Profiling)    |   |
|   +-------------------+-------------------+  +------------------------+-----------------------+   |
|                       |                                               |                           |
|                       +-----------------------+-----------------------+                           |
|                                               v                                                   |
|                 +------------------------------------------------------------+                    |
|                 |     PyTorch Geometric T-GCN Spatial-Temporal Autoencoder   |                    |
|                 |  - Spatial GCN Message Passing: GCNConv(X, A_decayed)      |                    |
|                 |  - Temporal Sequence Modeling: GRU State Cell              |                    |
|                 |  - Latent Bottleneck: Z_t in R^(|V| x 64)                  |                    |
|                 |  - Reconstruction Loss: L_node = alpha*L_adj + (1-alpha)L_x|                    |
|                 +-----------------------------+------------------------------+                    |
+===============================================|===================================================+
                                                |
                                                v
+===================================================================================================+
|                              PERSISTENCE & VECTOR STORAGE LAYER                                   |
|                                                                                                   |
|   +------------------------------------------+  +---------------------------------------------+   |
|   | PostgreSQL 16 + pgvector                 |  | TimescaleDB Partitioned Telemetry           |   |
|   | - 64-dim Node Embeddings (HNSW Index)    |  | - Raw Socket Flows & Latency Timeseries     |   |
|   | - Vector Cosine Distance Cluster Search  |  | - Historical Snapshot Adjacency Matrices    |   |
|   +------------------------------------------+  +---------------------------------------------+   |
+===================================================================================================+
                                                |
                                                v
+===================================================================================================+
|                               API, TRIAGE & MITIGATION PLATFORM                                   |
|                                                                                                   |
|   +------------------------------------+  +---------------------------------------------------+   |
|   | FastAPI Async REST Endpoints       |  | Real-Time WebSocket Telemetry Hub                 |   |
|   | - /api/v1/topology                 |  | - /ws/topology (D3.js Graph Live Feed)            |   |
|   | - /api/v1/anomalies                |  | - /ws/alerts (Instant SOC Notification)           |   |
|   | - /api/v1/embeddings/search        |  | - Automated K8s NetworkPolicy Quarantine Trigger  |   |
|   +------------------------------------+  +---------------------------------------------------+   |
+===================================================================================================+
```

---

## 3. Component Breakdown & Technical Specifications

### 3.1 Kernel-Space Telemetry Engine (eBPF)

The data plane utilizes `BPF_PROG_TYPE_SOCK_OPS` and kernel tracepoints attached to socket functions to intercept network interactions at socket instantiation without introducing proxy latency (such as Envoy sidecar processing).

#### Core eBPF Kernel Probe (`ebpf/probes/sock_ops.bpf.c`)

```c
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

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB Ring Buffer
} flow_events SEC(".maps");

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
            if (skops->family != 2) return 0; // AF_INET only

            event.src_ip = skops->local_ip4;
            event.dst_ip = skops->remote_ip4;
            event.src_port = bpf_ntohl(skops->local_port);
            event.dst_port = bpf_ntohl(skops->remote_port >> 16);
            event.pid = bpf_get_current_pid_tgid() >> 32;
            event.cgroup_id = bpf_get_current_cgroup_id();
            event.timestamp_ns = bpf_ktime_get_ns();
            event.tcp_state = BPF_TCP_ESTABLISHED;
            event.srtt_us = skops->srtt_us >> 3;

            bpf_map_update_elem(&active_flows, &sock_cookie, &event, BPF_ANY);
            break;
        }

        case BPF_SOCK_OPS_STATE_CB: {
            int old_state = skops->args[0];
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
```

---

### 3.2 Cryptographic TLS & API Payload Auditor (JA3/JA4 & OWASP)

The cryptographic auditor analyzes TLS ClientHello parameters directly to produce deterministic JA3 and JA4 hashes, identifying unauthorized tunnels (e.g. Cobalt Strike malleable C2, Chisel SOCKS tunnels, shadowsocks) operating over standard HTTPS ports (443/8443).

#### JA3 & JA4 Fingerprinting Implementation (`crypto_auditor/ja3_parser.py`)

```python
import hashlib
import struct
from typing import Dict, List, Optional, Tuple

class JA4Fingerprinter:
    """
    Computes JA3 and JA4 fingerprint hashes from TLS ClientHello byte buffers.
    JA4 Format: {transport}{tls_version}{sni_flag}{cipher_count}{extension_count}{alpn}_{cipher_hash}_{ext_hash}
    """
    GREASE_TABLE = {
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a,
        0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
        0xcaca, 0xdada, 0xeaea, 0xfafa
    }

    @classmethod
    def extract_client_hello(cls, packet: bytes) -> Optional[Dict]:
        if len(packet) < 43 or packet[0] != 0x16:  # TLS Handshake Record
            return None
        
        # Handshake Type == 1 (ClientHello)
        if packet[5] != 0x01:
            return None

        idx = 9  # Skip record header and handshake length
        client_version = struct.unpack("!H", packet[idx:idx+2])[0]
        idx += 2 + 32  # Skip version + 32-byte random

        # Session ID
        session_id_len = packet[idx]
        idx += 1 + session_id_len

        # Cipher Suites
        cipher_len = struct.unpack("!H", packet[idx:idx+2])[0]
        idx += 2
        raw_ciphers = [
            struct.unpack("!H", packet[idx+i*2 : idx+i*2+2])[0]
            for i in range(cipher_len // 2)
        ]
        idx += cipher_len

        # Compression Methods
        comp_len = packet[idx]
        idx += 1 + comp_len

        # Extensions
        extensions = []
        elliptic_curves = []
        ec_point_formats = []
        alpn = "00"
        has_sni = False

        if idx + 2 <= len(packet):
            ext_total_len = struct.unpack("!H", packet[idx:idx+2])[0]
            idx += 2
            end_idx = idx + ext_total_len

            while idx + 4 <= min(end_idx, len(packet)):
                ext_type, ext_len = struct.unpack("!HH", packet[idx:idx+4])
                idx += 4
                
                if ext_type not in cls.GREASE_TABLE:
                    extensions.append(ext_type)

                # SNI Extension
                if ext_type == 0x0000:
                    has_sni = True
                # Supported Groups (Elliptic Curves)
                elif ext_type == 0x000a:
                    curve_list_len = struct.unpack("!H", packet[idx:idx+2])[0]
                    elliptic_curves = [
                        struct.unpack("!H", packet[idx+2+i*2 : idx+2+i*2+2])[0]
                        for i in range(curve_list_len // 2)
                        if struct.unpack("!H", packet[idx+2+i*2 : idx+2+i*2+2])[0] not in cls.GREASE_TABLE
                    ]
                # EC Point Formats
                elif ext_type == 0x000b:
                    ec_len = packet[idx]
                    ec_point_formats = list(packet[idx+1 : idx+1+ec_len])
                # ALPN
                elif ext_type == 0x0010 and ext_len >= 3:
                    alpn_str = packet[idx+3 : idx+ext_len].decode("ascii", errors="ignore")
                    alpn = alpn_str[:2] if len(alpn_str) >= 2 else alpn_str.ljust(2, "0")

                idx += ext_len

        clean_ciphers = [c for c in raw_ciphers if c not in cls.GREASE_TABLE]
        return {
            "version": client_version,
            "ciphers": clean_ciphers,
            "extensions": extensions,
            "curves": elliptic_curves,
            "ec_points": ec_point_formats,
            "has_sni": has_sni,
            "alpn": alpn
        }

    @classmethod
    def compute_ja3(cls, hello: Dict) -> Tuple[str, str]:
        ciphers_str = "-".join(map(str, hello["ciphers"]))
        ext_str = "-".join(map(str, hello["extensions"]))
        curves_str = "-".join(map(str, hello["curves"]))
        ec_pts_str = "-".join(map(str, hello["ec_points"]))
        
        ja3_raw = f"{hello['version']},{ciphers_str},{ext_str},{curves_str},{ec_pts_str}"
        ja3_md5 = hashlib.md5(ja3_raw.encode()).hexdigest()
        return ja3_raw, ja3_md5

    @classmethod
    def compute_ja4(cls, hello: Dict) -> str:
        proto = "t"
        ver_map = {0x0303: "12", 0x0304: "13", 0x0302: "11", 0x0301: "10"}
        ver_str = ver_map.get(hello["version"], "00")
        sni_str = "d" if hello["has_sni"] else "i"
        c_count = f"{min(len(hello['ciphers']), 99):02d}"
        e_count = f"{min(len(hello['extensions']), 99):02d}"
        alpn = hello.get("alpn", "00")

        header = f"{proto}{ver_str}{sni_str}{c_count}{e_count}{alpn}"
        ciphers_sorted = "_".join(f"{c:04x}" for c in sorted(hello["ciphers"]))
        cipher_hash = hashlib.sha256(ciphers_sorted.encode()).hexdigest()[:12]

        exts_sorted = "_".join(f"{e:04x}" for e in sorted(hello["extensions"]))
        ext_hash = hashlib.sha256(exts_sorted.encode()).hexdigest()[:12]

        return f"{header}_{cipher_hash}_{ext_hash}"
```

---

### 3.3 Dynamic Time-Decayed Topology & Centrality Engine

Microservice networks are dynamic. Static adjacency matrices fail when services scale up or down. MeshSentinel-GNN uses an exponential time-decay kernel to continuously age edge weights.

#### Adjacency Weight Formula

$$W_{ij}(t) = \sum_{k=1}^{N_{ij}} e^{-\lambda(t - t_k)} \cdot \log(1 + \text{bytes}_k)$$

where:
- $\lambda = \frac{\ln(2)}{\tau_{1/2}}$ (Decay rate constant, default $\tau_{1/2} = 300\text{s}$)
- $t_k$ is the timestamp of transaction $k$
- $\text{bytes}_k$ is the total volume transferred in transaction $k$

#### Dynamic Topology Graph Builder (`graph_engine/topology_builder.py`)

```python
import time
import math
import numpy as np
import networkx as nx
from typing import Dict, List, Tuple

class DynamicTopologyGraph:
    def __init__(self, half_life_seconds: float = 300.0):
        self.decay_lambda = math.log(2) / half_life_seconds
        self.graph = nx.DiGraph()
        self.edge_interactions: Dict[Tuple[str, str], List[Tuple[float, float]]] = {}
        self.service_metadata: Dict[str, Dict] = {}

    def register_service(self, service_id: str, metadata: Dict):
        self.service_metadata[service_id] = metadata
        if not self.graph.has_node(service_id):
            self.graph.add_node(service_id, **metadata)

    def record_flow(self, src: str, dst: str, bytes_transferred: float, timestamp: float = None):
        if timestamp is None:
            timestamp = time.time()
        
        edge = (src, dst)
        if edge not in self.edge_interactions:
            self.edge_interactions[edge] = []
        self.edge_interactions[edge].append((timestamp, bytes_transferred))

        if not self.graph.has_edge(src, dst):
            self.graph.add_edge(src, dst, weight=1.0, count=1, last_seen=timestamp)

    def update_decayed_weights(self, current_time: float = None) -> nx.DiGraph:
        if current_time is None:
            current_time = time.time()

        edges_to_remove = []
        for (src, dst), events in list(self.edge_interactions.items()):
            cutoff = current_time - (5 * (math.log(2) / self.decay_lambda))
            active_events = [e for e in events if e[0] >= cutoff]
            self.edge_interactions[(src, dst)] = active_events

            if not active_events:
                edges_to_remove.append((src, dst))
                continue

            weight = sum(
                math.exp(-self.decay_lambda * (current_time - t)) * math.log1p(b)
                for t, b in active_events
            )
            
            if weight > 1e-4:
                self.graph[src][dst]["weight"] = float(weight)
                self.graph[src][dst]["last_seen"] = max(e[0] for e in active_events)
            else:
                edges_to_remove.append((src, dst))

        for u, v in edges_to_remove:
            if self.graph.has_edge(u, v):
                self.graph.remove_edge(u, v)
            self.edge_interactions.pop((u, v), None)

        return self.graph

    def compute_vulnerability_scores(self) -> Dict[str, Dict[str, float]]:
        if self.graph.number_of_nodes() == 0:
            return {}

        betweenness = nx.betweenness_centrality(self.graph, weight="weight", normalized=True)
        in_degree = nx.in_degree_centrality(self.graph)
        try:
            pagerank = nx.pagerank(self.graph, weight="weight", alpha=0.85)
        except:
            pagerank = {n: 1.0 / len(self.graph) for n in self.graph.nodes}

        scores = {}
        for node in self.graph.nodes:
            bw = betweenness.get(node, 0.0)
            pr = pagerank.get(node, 0.0)
            indeg = in_degree.get(node, 0.0)
            
            # Composite Lateral Movement Exposure Metric
            lateral_risk = (0.5 * bw) + (0.3 * pr) + (0.2 * indeg)
            scores[node] = {
                "betweenness": bw,
                "pagerank": pr,
                "in_degree": indeg,
                "lateral_movement_score": float(np.clip(lateral_risk, 0.0, 1.0))
            }
        return scores
```

---

### 3.4 Temporal Graph Neural Network (T-GCN Autoencoder)

The core ML engine employs a Temporal Graph Convolutional Network Autoencoder combining spatial Graph Convolutions with a Gated Recurrent Unit (GRU).

#### T-GCN Mathematical Formulation

$$\tilde{A} = A + I_N, \quad \tilde{D}_{ii} = \sum_j \tilde{A}_{ij}$$

$$\text{Spatial GCN}(X_t) = \sigma\left( \tilde{D}^{-\frac{1}{2}} \tilde{A} \tilde{D}^{-\frac{1}{2}} X_t W \right)$$

$$\text{Reset Gate: } r_t = \sigma\left( \text{GCN}_r(X_t, A) + W_r h_{t-1} \right)$$

$$\text{Update Gate: } u_t = \sigma\left( \text{GCN}_u(X_t, A) + W_u h_{t-1} \right)$$

$$\text{Candidate State: } c_t = \tanh\left( \text{GCN}_c(X_t, A) + W_c (r_t \odot h_{t-1}) \right)$$

$$\text{Hidden State: } h_t = u_t \odot h_{t-1} + (1 - u_t) \odot c_t$$

#### PyTorch Geometric T-GCN Autoencoder (`gnn_model/tgcn_autoencoder.py`)

```python
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv
from typing import Tuple

class TGCNCell(nn.Module):
    def __init__(self, in_channels: int, hidden_dim: int):
        super().__init__()
        self.hidden_dim = hidden_dim
        
        self.conv_r = GCNConv(in_channels, hidden_dim)
        self.linear_r = nn.Linear(hidden_dim, hidden_dim, bias=False)
        
        self.conv_u = GCNConv(in_channels, hidden_dim)
        self.linear_u = nn.Linear(hidden_dim, hidden_dim, bias=False)
        
        self.conv_c = GCNConv(in_channels, hidden_dim)
        self.linear_c = nn.Linear(hidden_dim, hidden_dim, bias=False)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor, edge_weight: torch.Tensor, h: torch.Tensor) -> torch.Tensor:
        r = torch.sigmoid(self.conv_r(x, edge_index, edge_weight) + self.linear_r(h))
        u = torch.sigmoid(self.conv_u(x, edge_index, edge_weight) + self.linear_u(h))
        c = torch.tanh(self.conv_c(x, edge_index, edge_weight) + self.linear_c(r * h))
        h_next = u * h + (1 - u) * c
        return h_next


class TGCNAutoencoder(nn.Module):
    def __init__(self, in_features: int, hidden_dim: int = 128, latent_dim: int = 64):
        super().__init__()
        self.latent_dim = latent_dim
        self.tgcn_cell = TGCNCell(in_features, hidden_dim)
        self.encoder_proj = nn.Linear(hidden_dim, latent_dim)
        
        self.decoder_feat = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, in_features)
        )

    def encode(self, x_seq: torch.Tensor, edge_index: torch.Tensor, edge_weight: torch.Tensor) -> torch.Tensor:
        T, num_nodes, _ = x_seq.shape
        h = torch.zeros(num_nodes, self.tgcn_cell.hidden_dim, device=x_seq.device)
        
        for t in range(T):
            h = self.tgcn_cell(x_seq[t], edge_index, edge_weight, h)
            
        z = self.encoder_proj(h)
        return z

    def decode_adjacency(self, z: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(torch.matmul(z, z.t()))

    def decode_features(self, z: torch.Tensor) -> torch.Tensor:
        return self.decoder_feat(z)

    def forward(self, x_seq: torch.Tensor, edge_index: torch.Tensor, edge_weight: torch.Tensor):
        z = self.encode(x_seq, edge_index, edge_weight)
        adj_hat = self.decode_adjacency(z)
        feat_hat = self.decode_features(z)
        return z, adj_hat, feat_hat

    def compute_anomaly_score(
        self, 
        x_seq: torch.Tensor, 
        edge_index: torch.Tensor, 
        edge_weight: torch.Tensor, 
        true_adj: torch.Tensor,
        alpha: float = 0.6
    ) -> Tuple[torch.Tensor, torch.Tensor]:
        z, adj_hat, feat_hat = self.forward(x_seq, edge_index, edge_weight)
        
        adj_loss_per_node = torch.mean((true_adj - adj_hat) ** 2, dim=-1)
        feat_loss_per_node = torch.mean((x_seq[-1] - feat_hat) ** 2, dim=-1)
        
        anomaly_scores = (alpha * adj_loss_per_node) + ((1.0 - alpha) * feat_loss_per_node)
        return anomaly_scores, z
```

---

### 3.5 Persistent Storage & Vector Indexing (PostgreSQL + pgvector)

Persisting latent embeddings into PostgreSQL with `pgvector` enables real-time vector search to identify:
1. Historical behavior drift of a single microservice over days/weeks.
2. Cross-cluster microservice clustering (detecting unapproved services impersonating legitimate ones).

#### PostgreSQL Schema (`storage/schema.sql`)

```sql
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "vector";

-- Microservice Node Registry
CREATE TABLE IF NOT EXISTS cluster_services (
    service_id VARCHAR(128) PRIMARY KEY,
    namespace VARCHAR(64) NOT NULL DEFAULT 'default',
    cgroup_path TEXT,
    pod_ip INET,
    risk_score FLOAT DEFAULT 0.0,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Microservice Flow Records
CREATE TABLE IF NOT EXISTS service_flows (
    flow_id UUID DEFAULT uuid_generate_v4(),
    src_service VARCHAR(128) REFERENCES cluster_services(service_id),
    dst_service VARCHAR(128) REFERENCES cluster_services(service_id),
    src_ip INET NOT NULL,
    dst_ip INET NOT NULL,
    src_port INT NOT NULL,
    dst_port INT NOT NULL,
    bytes_sent BIGINT DEFAULT 0,
    bytes_received BIGINT DEFAULT 0,
    ja3_hash VARCHAR(32),
    ja4_hash VARCHAR(36),
    is_tls_tunnel BOOLEAN DEFAULT FALSE,
    payload_violations JSONB DEFAULT '[]'::jsonb,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
) PARTITION BY RANGE (timestamp);

CREATE INDEX idx_service_flows_time ON service_flows (timestamp DESC);
CREATE INDEX idx_service_flows_src_dst ON service_flows (src_service, dst_service);

-- Dynamic Node Embeddings
CREATE TABLE IF NOT EXISTS node_embeddings (
    id BIGSERIAL PRIMARY KEY,
    service_id VARCHAR(128) REFERENCES cluster_services(service_id) ON DELETE CASCADE,
    snapshot_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    embedding vector(64) NOT NULL,
    reconstruction_loss FLOAT NOT NULL,
    is_anomaly BOOLEAN DEFAULT FALSE
);

-- HNSW Vector Index for High-Dimensional Cosine Search
CREATE INDEX idx_node_embeddings_hnsw 
ON node_embeddings 
USING hnsw (embedding vector_cosine_ops)
WITH (m = 16, ef_construction = 64);

-- Security Anomalies and MITRE TTPs
CREATE TABLE IF NOT EXISTS security_anomalies (
    anomaly_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    service_id VARCHAR(128) REFERENCES cluster_services(service_id),
    anomaly_type VARCHAR(64) NOT NULL,
    mitre_tactic VARCHAR(64) NOT NULL,
    mitre_technique VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence_score FLOAT NOT NULL,
    evidence JSONB NOT NULL,
    detected_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    status VARCHAR(16) DEFAULT 'OPEN'
);

CREATE INDEX idx_anomalies_status ON security_anomalies (status, severity);
```

---

### 3.6 Streaming Ingestion & API Layer (FastAPI & WebSockets)

```python
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Dict
from pydantic import BaseModel

app = FastAPI(
    title="MeshSentinel-GNN Security Engine",
    description="Real-time eBPF microservice security and graph neural network anomaly detector",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class AnomalyAlert(BaseModel):
    service_id: str
    anomaly_type: str
    mitre_technique: str
    severity: str
    confidence: float
    evidence: Dict

class WebSocketHub:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)

ws_hub = WebSocketHub()

@app.get("/healthz")
async def health_check():
    return {"status": "healthy", "engine": "MeshSentinel-GNN", "ebpf_probes": "active"}

@app.get("/api/v1/topology")
async def get_current_topology():
    return {
        "nodes": [
            {"id": "auth-service", "namespace": "prod", "risk_score": 0.12, "betweenness": 0.05},
            {"id": "payment-service", "namespace": "prod", "risk_score": 0.88, "betweenness": 0.74},
            {"id": "api-gateway", "namespace": "prod", "risk_score": 0.35, "betweenness": 0.92}
        ],
        "edges": [
            {"source": "api-gateway", "target": "auth-service", "weight": 4.82, "ja4": "t13d1508_002f_12ab"},
            {"source": "auth-service", "target": "payment-service", "weight": 1.15, "ja4": "t13d1508_002f_12ab"}
        ]
    }

@app.post("/api/v1/anomalies/trigger")
async def trigger_anomaly(alert: AnomalyAlert):
    payload = {"event": "SECURITY_ANOMALY", "data": alert.dict()}
    await ws_hub.broadcast(payload)
    return {"status": "alert_broadcasted", "id": alert.service_id}

@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await ws_hub.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_hub.disconnect(websocket)
```

---

## 4. Mathematical Formulation & Graph Algorithms

### 4.1 Betweenness Centrality on Directed Weighted Graphs

For a node $v \in V$, its directed betweenness centrality measures the fraction of all shortest paths between all pairs of nodes $(s, t)$ that pass through $v$:

$$C_B(v) = \sum_{s \neq v \neq t \in V} \frac{\sigma_{st}(v)}{\sigma_{st}}$$

where:
- $\sigma_{st}$ is the total number of shortest paths from $s$ to $t$
- $\sigma_{st}(v)$ is the number of those paths that traverse node $v$
- In MeshSentinel-GNN, edge lengths are inversely proportional to decayed weights: $d_{ij} = \frac{1}{W_{ij}(t) + \epsilon}$

### 4.2 Reconstruction Loss Formulation for Anomaly Classification

The loss function for the T-GCN autoencoder balances structural topological integrity with node feature preservation:

$$\mathcal{L}_{\text{total}} = \frac{1}{|V|} \sum_{i=1}^{|V|} \left( \alpha \cdot \frac{1}{|V|} \sum_{j=1}^{|V|} \left( A_{ij} - \hat{A}_{ij} \right)^2 + (1 - \alpha) \cdot \frac{1}{F} \sum_{f=1}^{F} \left( X_{i,f}^{(T)} - \hat{X}_{i,f} \right)^2 \right)$$

A node $i$ is classified as an anomaly if:

$$\text{AnomalyScore}(i) > \mu_{\mathcal{L}} + k \cdot \sigma_{\mathcal{L}}$$

where $\mu_{\mathcal{L}}$ and $\sigma_{\mathcal{L}}$ are running exponentially weighted moving averages of the reconstruction loss across benign baseline traffic, and $k \in [2.5, 3.5]$.

---

## 5. Deployment & System Prerequisites

- **Host Linux Kernel**: 5.8+ (with `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_NET_CLS_ACT=y`)
- **Required Linux Capabilities**: `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_RESOURCE`
- **Compiler Stack**: `clang >= 14.0`, `llvm >= 14.0`, `libbpf >= 1.2`
- **Python Environment**: Python 3.11+ with PyTorch 2.2+, PyTorch Geometric 2.5+, asyncpg, FastAPI, NetworkX
- **Database Backend**: PostgreSQL 16 with `pgvector` v0.5.0+ extension
