# MeshSentinel-GNN

A prototype security monitor for microservices. It models service-to-service traffic as a
time-decayed graph, scores each service with a graph neural network (T-GCN autoencoder), and
is designed to raise alerts when a service behaves unusually, for example during lateral movement.

> **Status: alpha, not working end to end.** The individual modules mostly work, but
> `meshsentinel serve` currently crashes on the first event. Traffic comes from a built-in
> simulator, not from the kernel. See [Results](#results) and [Known issues](#known-issues).

## What it does

| Component | Purpose | State |
|-----------|---------|-------|
| Traffic simulator (`ebpf/driver.py`) | Generates flows between 7 example services, about 5% of them attacks | Works |
| eBPF probe (`ebpf/sock_ops.bpf.c`) | Capture TCP flows in the Linux kernel | Source only: no loader, not compiled or tested |
| Topology graph (`graph_engine/`) | Time-decayed service graph, centrality and risk scores | Works |
| T-GCN autoencoder (`gnn_model/`) | Reconstruct the graph and score each service by its error | Runs on unbatched input; untrained |
| Alerting (`gnn_model/anomaly_detector.py`) | Alert when a score exceeds mean + k × standard deviation | Runs, but raised no alerts in testing |
| TLS fingerprinting (`crypto_auditor/ja3_parser.py`) | JA3 and JA4-style hashes from a TLS ClientHello | Works standalone; not used by the pipeline |
| Payload scanner (`crypto_auditor/owasp_scanner.py`) | Find SQL/command injection, path traversal and leaked secrets | Works standalone, with some false positives; not used by the pipeline |
| Storage (`storage/`) | PostgreSQL + pgvector for alerts and embeddings | Queries work; pipeline integration is broken |
| API (`api/`) | FastAPI REST and WebSocket endpoints | REST works; WebSockets fail |

## How it works

This is the intended flow:

```
Simulated flow events
        │  IP address → service name
        ▼
Time-decayed topology graph
        │  every 5 s: 16 features per service
        ▼
T-GCN autoencoder (last 10 snapshots)
        │  reconstruction error per service
        ▼
Threshold: mean + 3 × standard deviation
        │
        ├──► PostgreSQL + pgvector (optional)
        └──► WebSocket alerts
```

1. **Collect.** Each event holds source and destination IPs, ports and byte counts.
2. **Build the graph.** Services are nodes and traffic is edges. Older traffic counts for less,
   with a default half-life of 300 seconds:

   ```
   W_ij(t) = Σ e^(-λ(t - t_k)) · log(1 + bytes_k),   λ = ln(2) / half-life
   ```

3. **Rank risk.** `risk = 0.5 × betweenness + 0.3 × PageRank + 0.2 × in-degree`.
4. **Score.** The model encodes recent snapshots, then reconstructs the graph and its features:
   `score = 0.6 × adjacency error + 0.4 × feature error`.
5. **Alert.** After 20 warm-up rounds, scores above the running threshold become alerts. Every
   alert carries the same fixed MITRE ATT&CK label (T1021 / T1080).

## Getting started

Requires Python 3.11+. PostgreSQL with the pgvector and `uuid-ossp` extensions is optional.

```bash
git clone https://github.com/Ariba001/KernelSentinel.git
cd KernelSentinel
python -m venv .venv
source .venv/bin/activate

pip install -e ".[dev]" "torch==2.8.0" httpx2
python validate.py
meshsentinel api-only
```

Then open <http://localhost:8000/docs>. The torch version is pinned because the newest release
tested (2.16.0) fails to import with torch-geometric 2.8.1. `httpx2` is needed by the API tests.

| Command | Description |
|---------|-------------|
| `meshsentinel api-only` | API server without the pipeline (works; the graph stays empty) |
| `meshsentinel serve` | API and detection pipeline (currently crashes) |
| `meshsentinel init-db` | Create the database tables |
| `meshsentinel version` | Print the version |

To configure it, run `cp .env.example .env` and edit the values. The server listens on all
interfaces without authentication by default; set `API_HOST=127.0.0.1` for local use.

## API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/healthz`, `/readyz` | GET | Health and readiness |
| `/api/v1/topology` | GET | Current service graph |
| `/api/v1/topology/centrality` | GET | Services ranked by risk |
| `/api/v1/anomalies` | GET | Stored alerts (needs the database) |
| `/api/v1/anomalies/trigger` | POST | Send a test alert |
| `/api/v1/embeddings/search` | POST | Similarity search (needs the database) |
| `/api/v1/ws/alerts`, `/api/v1/ws/topology` | WebSocket | Live feeds (currently fail with HTTP 500) |

## Results

Tested on 28 December 2026 on Linux with Python 3.12, torch 2.8.0 (CPU) and torch-geometric 2.8.1.

| Check | Result |
|-------|--------|
| Module imports (`validate.py`) | 10 of 10 pass |
| Unit tests | **15 of 31 pass**, 16 fail |
| `meshsentinel api-only` | Starts; all REST endpoints tested return 200 |
| `meshsentinel serve` | Crashes with a `TypeError` on the first event |
| WebSocket endpoints | Fail with HTTP 500 |
| Attack detection | **0 alerts** |

| Test file | Passed | Failed |
|-----------|--------|--------|
| `test_api.py` | 5 | 5 |
| `test_crypto_auditor.py` | 4 | 5 |
| `test_gnn_model.py` | 2 | 4 |
| `test_graph_engine.py` | 4 | 2 |

Some failures are mistakes in the tests rather than the code, such as outdated category names.

**Detection experiment.** The two pipeline crashes were bypassed in a temporary script, which ran
the simulator with three random seeds. After warm-up, 809 of 1,110 five-second windows contained
an attack, and none produced an alert. The project therefore has no demonstrated detection ability yet.

## Known issues

1. `pipeline.py` calls `record_flow` with `src_service`/`dst_service`, but the method expects `src`/`dst`.
2. The pipeline and tests pass batched 4-D input to the model, which accepts only 3-D input.
3. The model is never trained, and its features are not normalised. With only 7 services,
   a 3-standard-deviation threshold is also very hard for one service to exceed.
4. The byte-total features are never filled in, so they are always zero.
5. The pipeline omits two required arguments when saving embeddings, and never registers services
   in the database, so saving alerts violates a foreign key.
6. WebSocket handlers take a `Request` parameter, which FastAPI does not supply to WebSockets.
7. `init-db` prints a success message even when it cannot reach the database.
8. The JA4-style hash is not standard JA4, and it reports TLS 1.3 clients as TLS 1.2.
9. The SQL injection rule flags any text containing `#` or `--`.

## Development

```bash
pytest
ruff check src/
mypy src/
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full target design, parts of which are not implemented.

## License

Apache-2.0, as declared in `pyproject.toml`.
