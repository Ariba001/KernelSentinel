# MeshSentinel-GNN

A real-time microservice security and cryptographic anomaly detection engine that operates at the Linux kernel boundary using eBPF, analyzing inter-service communications through Graph Neural Networks.

## Overview

MeshSentinel-GNN provides autonomous zero-trust observability and threat detection for cloud-native microservice fabrics (Kubernetes, Istio, Linkerd, Nomad). It combines:

- **eBPF Kernel Telemetry**: Direct socket-level interception without sidecar overhead
- **TLS Fingerprinting**: JA3/JA4 analysis for detecting covert C2 tunnels
- **Dynamic Topology Graphs**: Time-decayed edge weights for realistic service relationships
- **Temporal GNN Autoencoder**: Anomaly detection via reconstruction error analysis
- **Vector Search**: PostgreSQL + pgvector for behavior clustering and drift detection

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         LINUX KERNEL SPACE                          │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────────┐ │
│  │ BPF SOCK_OPS    │  │ kprobe/connect  │  │ XDP/TC Packet Tap   │ │
│  └────────┬────────┘  └────────┬────────┘  └──────────┬──────────┘ │
│           └────────────────────┼───────────────────────┘           │
│                                ▼                                    │
│              ┌─────────────────────────────────┐                    │
│              │  Lockless BPF Ring Buffer (16MB)│                    │
│              └─────────────────────────────────┘                    │
└─────────────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      USERSPACE INGESTION                            │
│  ┌──────────────┐  ┌──────────────────┐  ┌───────────────────────┐ │
│  │ libbpf Event │  │ JA3/JA4 Parser   │  │ OWASP Payload Scanner │ │
│  └──────────────┘  └──────────────────┘  └───────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    GRAPH & ML ENGINE                                │
│  ┌────────────────────────┐  ┌────────────────────────────────────┐ │
│  │ Dynamic Topology Graph │  │ T-GCN Spatial-Temporal Autoencoder │ │
│  └────────────────────────┘  └────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│                   STORAGE & API LAYER                               │
│  ┌──────────────────────┐  ┌──────────────────────────────────────┐ │
│  │ PostgreSQL + pgvector│  │ FastAPI + WebSockets                 │ │
│  └──────────────────────┘  └──────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Linux Kernel 5.8+ with BPF support
- Python 3.11+
- PostgreSQL 16 with pgvector extension
- clang >= 14.0, llvm >= 14.0

### Installation

```bash
# Clone the repository
git clone https://github.com/yourorg/meshsentinel.git
cd meshsentinel

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -e ".[dev]"

# Set up database
psql -c "CREATE EXTENSION IF NOT EXISTS vector;"
psql -f storage/schema.sql

# Run the service
meshsentinel start
```

### Configuration

Create a `.env` file:

```env
DATABASE_URL=postgresql://user:pass@localhost:5432/meshsentinel
BPF_RING_BUFFER_SIZE_MB=16
GRAPH_HALF_LIFE_SECONDS=300
TGcn_LATENT_DIM=64
ANOMALY_THRESHOLD_K=3.0
```

## Components

### 1. eBPF Telemetry Engine

Kernel-space probes capture socket events with minimal overhead:

- TCP handshake timing and SRTT
- Process-to-socket correlation via cgroup
- Zero-copy ring buffer transfer to userspace

### 2. TLS Fingerprinting

JA3/JA4 hash computation for detecting:

- Unauthorized C2 tunnels (Cobalt Strike, Chisel)
- Cipher suite anomalies
- ALPN mismatch attacks

### 3. Dynamic Topology Engine

Exponential time-decay for realistic service relationships:

```
W_ij(t) = Σ e^(-λ(t-t_k)) · log(1 + bytes_k)
```

### 4. T-GCN Autoencoder

Spatial-temporal graph neural network for anomaly detection:

- GCN layers for spatial message passing
- GRU cells for temporal state tracking
- Reconstruction loss for anomaly scoring

### 5. Vector Storage

PostgreSQL + pgvector for:

- 64-dimensional node embeddings
- HNSW indexing for similarity search
- Historical behavior drift detection

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/healthz` | GET | Health check |
| `/api/v1/topology` | GET | Current service topology |
| `/api/v1/anomalies` | GET | List detected anomalies |
| `/api/v1/embeddings/search` | POST | Vector similarity search |
| `/ws/telemetry` | WebSocket | Real-time topology feed |
| `/ws/alerts` | WebSocket | Security alerts |

## Development

```bash
# Run tests
pytest

# Type checking
mypy src/

# Linting
ruff check src/

# Format code
black src/ && isort src/
```

## License

Apache-2.0
