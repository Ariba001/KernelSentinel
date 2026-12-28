"""Test suite for FastAPI endpoints."""

import pytest
from fastapi.testclient import TestClient

from meshsentinel.api.app import create_app
from meshsentinel.core.config import get_settings


@pytest.fixture
def client(monkeypatch):
    """Create a test client for the FastAPI application."""
    # Never touch a real database from the tests
    monkeypatch.setenv("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
    get_settings.cache_clear()
    # The context manager runs the lifespan, which initialises app.state
    with TestClient(create_app()) as test_client:
        yield test_client
    get_settings.cache_clear()


def test_health_check(client):
    """Test the /healthz endpoint."""
    response = client.get("/healthz")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["engine"] == "MeshSentinel-GNN"
    assert "uptime_seconds" in data
    assert "graph_nodes" in data
    assert "graph_edges" in data


def test_readiness_check(client):
    """Test the /readyz endpoint."""
    response = client.get("/readyz")
    assert response.status_code == 200
    data = response.json()
    assert "ready" in data
    assert "database_connected" in data


def test_topology_endpoint(client):
    """Test the /api/v1/topology endpoint."""
    response = client.get("/api/v1/topology")
    assert response.status_code == 200
    data = response.json()
    assert "timestamp" in data
    assert "node_count" in data
    assert "edge_count" in data
    assert "nodes" in data
    assert "edges" in data
    assert isinstance(data["nodes"], list)
    assert isinstance(data["edges"], list)


def test_topology_centrality_endpoint(client):
    """Test the /api/v1/topology/centrality endpoint."""
    response = client.get("/api/v1/topology/centrality")
    assert response.status_code == 200
    data = response.json()
    assert "timestamp" in data
    assert "services" in data
    assert isinstance(data["services"], list)


def test_anomalies_list_endpoint(client):
    """Test the /api/v1/anomalies endpoint."""
    response = client.get("/api/v1/anomalies")
    assert response.status_code == 200
    data = response.json()
    # Without database, should return empty list with message
    assert "anomalies" in data


def test_trigger_anomaly_endpoint(client):
    """Test the /api/v1/anomalies/trigger endpoint."""
    payload = {
        "service_id": "test-service",
        "anomaly_type": "MANUAL_TEST",
        "mitre_technique": "T1071.001",
        "severity": "MEDIUM",
        "confidence": 0.75,
        "evidence": {"test": "data"},
    }
    response = client.post("/api/v1/anomalies/trigger", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "alert_broadcasted"
    assert data["service_id"] == "test-service"


def test_embeddings_search_endpoint(client):
    """Test the /api/v1/embeddings/search endpoint."""
    payload = {
        "embedding": [0.1] * 64,  # 64-dimensional vector
        "limit": 5,
    }
    response = client.post("/api/v1/embeddings/search", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "count" in data
    assert "results" in data


def test_embeddings_search_validation(client):
    """Test that embeddings search validates input dimensions."""
    # Wrong dimension (should be 64)
    payload = {
        "embedding": [0.1] * 32,
        "limit": 5,
    }
    response = client.post("/api/v1/embeddings/search", json=payload)
    assert response.status_code == 422  # Validation error


def test_openapi_docs(client):
    """Test that OpenAPI documentation is available."""
    response = client.get("/docs")
    assert response.status_code == 200

    response = client.get("/redoc")
    assert response.status_code == 200


def test_cors_headers(client):
    """Test that CORS headers are present."""
    response = client.options(
        "/api/v1/topology",
        headers={"Origin": "http://example.com", "Access-Control-Request-Method": "GET"},
    )
    assert response.status_code == 200
    assert "access-control-allow-origin" in response.headers


def test_ready_without_database(client):
    """Memory-only mode counts as ready."""
    assert client.get("/readyz").json() == {"ready": True, "database_connected": False}


@pytest.mark.parametrize("path", ["/api/v1/ws/alerts", "/api/v1/ws/topology"])
def test_websocket_receives_alert(client, path):
    """WebSocket clients receive broadcast alerts."""
    alert = {
        "service_id": "svc",
        "anomaly_type": "MANUAL_TEST",
        "mitre_technique": "T1021",
        "severity": "LOW",
        "confidence": 0.5,
    }
    with client.websocket_connect(path) as ws:
        response = client.post("/api/v1/anomalies/trigger", json=alert)
        assert response.json()["ws_delivered_to"] == 1
        message = ws.receive_json()
    assert message["event"] == "SECURITY_ANOMALY"
    assert message["data"]["service_id"] == "svc"
