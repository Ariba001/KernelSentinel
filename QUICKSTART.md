# MeshSentinel-GNN Quick Start Guide

This guide walks you through getting MeshSentinel-GNN running on your machine in under 10 minutes.

---

## Prerequisites

- **Python 3.11+** (check with `python --version`)
- **PostgreSQL 16+** with pgvector extension (optional, system runs in memory-only mode without it)
- **Git** (for version control)
- **Windows, macOS, or Linux** (eBPF telemetry simulation works on all platforms)

---

## Step 1: Install Dependencies

From the MeshSentinel project root:

```bash
# Install the package in editable mode with all dev dependencies
pip install -e .

# This installs:
# - Core: torch, torch-geometric, networkx, fastapi, uvicorn, asyncpg, structlog
# - Dev: pytest, pytest-asyncio, pytest-cov, mypy, ruff, black, isort
```

---

## Step 2: Configure Environment

Copy the example configuration and edit as needed:

```bash
cp .env.example .env
```

The defaults work out-of-the-box for local development. Key settings:

```env
# API Server
API_HOST=0.0.0.0
API_PORT=8000

# PostgreSQL (optional - system runs in memory-only mode if unavailable)
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/meshsentinel

# Model Parameters
TGCN_SEQUENCE_LENGTH=10
ANOMALY_THRESHOLD_K=3.0
```

---

## Step 3: (Optional) Set Up PostgreSQL

If you want persistent storage and vector similarity search:

### Install PostgreSQL with pgvector

**macOS (Homebrew)**:
```bash
brew install postgresql@16
brew install pgvector
```

**Ubuntu/Debian**:
```bash
sudo apt install postgresql-16 postgresql-16-pgvector
```

**Windows**:
Download PostgreSQL 16 from [postgresql.org](https://www.postgresql.org/download/windows/), then install pgvector from [pgvector releases](https://github.com/pgvector/pgvector/releases).

### Initialize the Database

```bash
# Start PostgreSQL (if not running)
# macOS: brew services start postgresql@16
# Linux: sudo systemctl start postgresql
# Windows: check Services app

# Create database
createdb meshsentinel

# Initialize schema
meshsentinel init-db
```

Output:
```
✅ Database schema initialized from src/meshsentinel/storage/schema.sql
```

---

## Step 4: Validate Installation

Run the import validation script:

```bash
python validate.py
```

Expected output:
```
[*] Validating MeshSentinel-GNN imports...

[+] Core configuration
[+] Graph engine
[+] Crypto auditor
[+] GNN model
[+] eBPF simulator
[+] Database repository
[+] API application
[+] WebSocket hub
[+] Pipeline orchestrator
[+] CLI entry point

============================================================
Results: 10 passed, 0 failed
============================================================

[+] All imports successful!
```

---

## Step 5: Start the Engine

Launch the full detection pipeline (eBPF simulation + GNN inference + API server):

```bash
meshsentinel serve
```

You should see:

```
    ╔═══════════════════════════════════════════════════════════════╗
    ║  __  __           _      ____             _   _            _  ║
    ║ |  \/  | ___  ___| |__  / ___|  ___ _ __ | |_(_)_ __   ___| | ║
    ║ | |\/| |/ _ \/ __| '_ \ \___ \ / _ \ '_ \| __| | '_ \ / _ \ | ║
    ║ | |  | |  __/\__ \ | | | ___) |  __/ | | | |_| | | | |  __/ | ║
    ║ |_|  |_|\___||___/_| |_||____/ \___|_| |_|\__|_|_| |_|\___|_| ║
    ║                                                                 ║
    ║         Real-time Microservice Security Anomaly Detection      ║
    ║              eBPF · T-GCN · JA4 · MITRE ATT&CK                 ║
    ╚═══════════════════════════════════════════════════════════════╝

INFO     [2026-10-09 10:24:09] Starting MeshSentinel-GNN version=0.1.0
INFO     [2026-10-09 10:24:09] MeshSentinel-GNN startup complete host=0.0.0.0 port=8000
INFO     [2026-10-09 10:24:09] MeshSentinel pipeline started services=7 inference_interval=5.0
INFO     [2026-10-09 10:24:09] Started eBPF telemetry simulation stream
```

---

## Step 6: Explore the API

The API is now running at **http://localhost:8000**

### Interactive API Documentation

Open in your browser:
- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc

### Health Checks

```bash
# Liveness probe
curl http://localhost:8000/healthz | jq .

# Readiness probe
curl http://localhost:8000/readyz | jq .
```

### Topology Introspection

```bash
# Get current microservice topology graph
curl http://localhost:8000/api/v1/topology | jq .

# Get ranked centrality vulnerability scores
curl http://localhost:8000/api/v1/topology/centrality | jq .
```

### Anomaly Alerts

```bash
# List detected anomalies
curl http://localhost:8000/api/v1/anomalies | jq .

# Manually trigger an alert (for testing)
curl -X POST http://localhost:8000/api/v1/anomalies/trigger \
  -H "Content-Type: application/json" \
  -d '{
    "service_id": "test-service",
    "anomaly_type": "MANUAL_TEST",
    "mitre_technique": "T1071.001",
    "severity": "MEDIUM",
    "confidence": 0.75,
    "evidence": {"test": "validation"}
  }' | jq .
```

### WebSocket Alerts (Real-time)

Use a WebSocket client (e.g., [websocat](https://github.com/vi/websocat)) or browser console:

```javascript
// Connect to real-time alerts
const ws = new WebSocket('ws://localhost:8000/api/v1/ws/alerts');
ws.onmessage = (event) => {
  const alert = JSON.parse(event.data);
  console.log('Security Alert:', alert);
};
```

---

## Step 7: Run Tests

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=meshsentinel --cov-report=html

# Run specific test file
pytest tests/test_api.py -v

# Run with verbose asyncio debugging
pytest tests/ -v --log-cli-level=DEBUG
```

Expected output:
```
tests/test_api.py::test_health_check PASSED
tests/test_api.py::test_topology_endpoint PASSED
tests/test_crypto_auditor.py::test_entropy_calculation PASSED
tests/test_gnn_model.py::test_tgcn_autoencoder_forward_pass PASSED
...

==================== 25 passed in 8.45s ====================
```

---

## Common Issues

### "No module named 'meshsentinel'"

**Solution**: Install the package:
```bash
pip install -e .
```

### "Database connection failed"

**Solution**: MeshSentinel runs in memory-only mode if PostgreSQL is unavailable. Check:
```bash
# Is PostgreSQL running?
pg_isready

# Does the database exist?
psql -l | grep meshsentinel
```

### "Port 8000 already in use"

**Solution**: Change the port in `.env`:
```env
API_PORT=8080
```

Or find and kill the conflicting process:
```bash
# Windows
netstat -ano | findstr :8000
taskkill /PID <PID> /F

# macOS/Linux
lsof -ti:8000 | xargs kill -9
```

### WebSocket connection refused

**Solution**: Ensure CORS is configured correctly for your client origin. Check `api/app.py` CORS settings.

---

## Next Steps

- **Production Deployment**: See [DEPLOYMENT.md](DEPLOYMENT.md) (if created)
- **Architecture Deep Dive**: Read [ARCHITECTURE.md](ARCHITECTURE.md)
- **Project Overview**: See [PROJECT_SUMMARY.md](PROJECT_SUMMARY.md)
- **Development Workflow**: See [CONTRIBUTING.md](CONTRIBUTING.md) (if created)

---

## CLI Commands Reference

```bash
# Run full engine (eBPF + GNN + API)
meshsentinel serve

# API server only (no pipeline, for frontend development)
meshsentinel api-only

# Initialize database schema
meshsentinel init-db

# Print version
meshsentinel version
```

---

## Stopping the Engine

Press **Ctrl+C** in the terminal running `meshsentinel serve`:

```
^C
INFO     [2026-10-09 10:30:00] Shutdown signal received
INFO     [2026-10-09 10:30:00] Shutting down MeshSentinel-GNN
INFO     [2026-10-09 10:30:00] MeshSentinel pipeline stopped

Shutdown complete.
```

---

## What's Running?

When you run `meshsentinel serve`, the following components start:

1. **EBPFSimulator**: Generates synthetic microservice traffic (7 services, 9 topology pairs)
2. **DynamicTopologyGraph**: Tracks service communication with time-decayed edge weights
3. **TGCNAutoencoder**: Temporal graph neural network for anomaly detection
4. **OnlineAnomalyDetector**: EWMA baseline tracking + statistical thresholding
5. **WebSocketHub**: Broadcasts alerts to connected clients
6. **DatabaseRepository**: Persists alerts and embeddings to PostgreSQL (if available)
7. **FastAPI Server**: REST API + WebSocket endpoints on port 8000

Every 5 seconds (configurable via `TOPOLOGY_UPDATE_INTERVAL_SECONDS`), the pipeline:
- Updates decayed edge weights
- Extracts 16-dimensional node features
- Runs T-GCN inference
- Compares reconstruction errors against EWMA baseline
- Emits alerts for statistical outliers (>3σ by default)
- Broadcasts alerts via WebSocket
- Persists to PostgreSQL

---

## Monitoring

Watch logs in real-time (requires `jq`):

```bash
meshsentinel serve 2>&1 | jq 'select(.event != null)'
```

Filter for anomalies only:

```bash
meshsentinel serve 2>&1 | jq 'select(.event == "Anomaly detected")'
```

---

**You're all set! MeshSentinel-GNN is now detecting microservice anomalies in real-time.**

For questions or issues, see [PROJECT_SUMMARY.md](PROJECT_SUMMARY.md) or check the API documentation at http://localhost:8000/docs.
