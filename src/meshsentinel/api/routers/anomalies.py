"""Anomaly detection and alerting endpoints."""

import time
from typing import Any

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

router = APIRouter()


class AnomalyAlertPayload(BaseModel):
    """Manual anomaly trigger payload."""

    service_id: str
    anomaly_type: str
    mitre_technique: str
    severity: str = Field(pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)


class EmbeddingSearchRequest(BaseModel):
    """Vector similarity search request."""

    embedding: list[float] = Field(min_length=64, max_length=64)
    limit: int = Field(default=10, ge=1, le=100)
    exclude_service_id: str | None = None


@router.get("/anomalies")
async def list_anomalies(
    request: Request,
    service_id: str | None = None,
    severity: str | None = None,
    status: str = "OPEN",
    limit: int = Query(default=50, ge=1, le=500),
):
    """List detected anomalies, filtered by service, severity, or status."""
    db = getattr(request.app.state, "db", None)
    if not db or not db.pool:
        return {"count": 0, "anomalies": [], "message": "Database not connected"}

    conditions = ["status = $1"]
    params: list[Any] = [status]
    idx = 2

    if service_id:
        conditions.append(f"service_id = ${idx}")
        params.append(service_id)
        idx += 1

    if severity:
        conditions.append(f"severity = ${idx}")
        params.append(severity)
        idx += 1

    where = " AND ".join(conditions)
    query = f"""
    SELECT anomaly_id, service_id, anomaly_type, mitre_tactic, mitre_technique,
           severity, confidence_score, evidence, detected_at, resolved_at, status
    FROM security_anomalies
    WHERE {where}
    ORDER BY detected_at DESC
    LIMIT ${idx};
    """
    params.append(limit)

    async with db.pool.acquire() as conn:
        rows = await conn.fetch(query, *params)

    return {
        "count": len(rows),
        "anomalies": [dict(row) for row in rows],
    }


@router.post("/anomalies/trigger")
async def trigger_anomaly(alert: AnomalyAlertPayload, request: Request):
    """Manually trigger an anomaly alert (for testing or external integration)."""
    ws_hub = request.app.state.ws_hub

    payload = {
        "event": "SECURITY_ANOMALY",
        "data": alert.model_dump(),
        "timestamp": time.time(),
    }
    delivered = await ws_hub.broadcast(payload)

    # Persist to database if available
    db = getattr(request.app.state, "db", None)
    anomaly_id = None
    if db and db.pool:
        anomaly_id = await db.insert_anomaly(
            service_id=alert.service_id,
            anomaly_type=alert.anomaly_type,
            mitre_tactic="Manual Trigger",
            mitre_technique=alert.mitre_technique,
            severity=alert.severity,
            confidence_score=alert.confidence,
            evidence=alert.evidence,
        )

    return {
        "status": "alert_broadcasted",
        "anomaly_id": anomaly_id,
        "service_id": alert.service_id,
        "ws_delivered_to": delivered,
    }


@router.post("/embeddings/search")
async def search_embeddings(search: EmbeddingSearchRequest, request: Request):
    """Perform cosine similarity search over node embeddings via pgvector HNSW index."""
    db = getattr(request.app.state, "db", None)
    if not db or not db.pool:
        return {"count": 0, "results": [], "message": "Database not connected"}

    results = await db.search_similar_embeddings(
        query_embedding=search.embedding,
        limit=search.limit,
        exclude_service_id=search.exclude_service_id,
    )
    return {"count": len(results), "results": results}


@router.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """WebSocket endpoint for real-time security alerts (SOC Notification Feed)."""
    ws_hub = websocket.app.state.ws_hub
    accepted = await ws_hub.connect(websocket)
    if not accepted:
        return

    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_hub.disconnect(websocket)
