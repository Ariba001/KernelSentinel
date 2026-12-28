# MeshSentinel-GNN

A prototype security monitor for microservices. It models service-to-service traffic as a
time-decayed graph, scores each service with a graph neural network (T-GCN autoencoder), and
is designed to raise alerts when a service behaves unusually, for example during lateral movement.

> **Status: alpha.** The pipeline, API and storage run end to end on simulated traffic, but the
> model is untrained and **does not yet detect attacks**. Traffic comes from a built-in
> simulator, not from the kernel. See [Results](#results) and [Known issues](#known-issues).

## What it does

| Component | Purpose | State |
|-----------|---------|-------|
| Traffic simulator (`ebpf/driver.py`) | Generates flows between 7 example services, about 5% of them attacks | Works |
| eBPF probe (`ebpf/sock_ops.bpf.c`) | Capture TCP flows in the Linux kernel | Source only: no loader, not compiled or tested |
| Topology graph (`graph_engine/`) | Time-decayed service graph, centrality and risk scores | Works |
| T-GCN autoencoder (`gnn_model/`) | Reconstruct the graph and score each service by its error | Runs; untrained |
| Alerting (`gnn_model/anomaly_detector.py`) | Alert when a score exceeds mean + k × standard deviation | Runs, but does not tell attacks from normal traffic |
| TLS fingerprinting (`crypto_auditor/ja3_parser.py`) | JA3 and JA4-style hashes from a TLS ClientHello | Works standalone; not used by the pipeline |
| Payload scanner (`crypto_auditor/owasp_scanner.py`) | Find SQL/command injection, path traversal and leaked secrets | Works standalone, with some false positives; not used by the pipeline |
| Storage (`storage/`) | PostgreSQL + pgvector for alerts and embeddings | Works |
| API (`api/`) | FastAPI REST and WebSocket endpoints | Works |

## How it works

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

pip install -e ".[dev]"
python validate.py
meshsentinel serve
```

Then open <http://localhost:8000/docs>. PyTorch is held below 2.9: 2.8.0 is the
tested version, and 2.16.0 fails to import with torch-geometric 2.8.1.

| Command | Description |
|---------|-------------|
| `meshsentinel api-only` | API server without the pipeline (the graph stays empty) |
| `meshsentinel serve` | API and detection pipeline |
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
| `/api/v1/ws/alerts`, `/api/v1/ws/topology` | WebSocket | Live alerts (both currently carry the same messages) |

## Results

Tested on 28 December 2026 on Linux with Python 3.12, torch 2.8.0 (CPU) and torch-geometric 2.8.1.

| Check | Result |
|-------|--------|
| Module imports (`validate.py`) | 10 of 10 pass |
| Unit and pipeline tests | 35 of 35 pass |
| `meshsentinel serve` | Runs and shuts down cleanly, with or without a database |
| REST and WebSocket endpoints | Work |
| Database | Services, embeddings and alerts are saved |
| Attack detection | **No better than chance** |

The database was tested on an embedded PostgreSQL without `uuid-ossp`, using the built-in
`gen_random_uuid()` in its place.

**Detection experiment.** Six random seeds, 370 scoring windows each after warm-up, with 5% of
simulated events being attacks:

| Scoring interval | Attack windows alerted | Clean windows alerted |
|------------------|------------------------|-----------------------|
| 5 s (default) | 0 of 1,614 | 0 of 606 |
| 0.6 s | 6 of 309 (1.9%) | 19 of 1,911 (1.0%) |

With attacks switched off, 1.4% of windows still raised an alert at the 0.6 s interval. Alerts
should not be relied on until the model is trained.

## Known issues

1. The model is never trained, and its features are not normalised. With only 7 services,
   a 3-standard-deviation threshold is also very hard for one service to exceed.
2. The byte-total features are never filled in, so they are always zero.
3. The eBPF probe has no userspace loader, so real traffic cannot be captured.
4. The pipeline does not use the TLS fingerprinter or payload scanner.
5. `/api/v1/ws/topology` sends alerts, not topology updates.
6. The JA4-style hash is not standard JA4, and it reports TLS 1.3 clients as TLS 1.2.
7. The SQL injection rule flags any text containing `#` or `--`.

## Development

```bash
pytest
ruff check src/
mypy src/
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full target design, parts of which are not implemented.

## License

Apache-2.0, as declared in `pyproject.toml`.
