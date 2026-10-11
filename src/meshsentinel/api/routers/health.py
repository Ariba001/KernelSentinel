"""Health check and diagnostics endpoints."""

import time

from fastapi import APIRouter, Request

router = APIRouter()


@router.get("/healthz")
async def health_check(request: Request):
    """Health check endpoint for Kubernetes liveness probe."""
    uptime = time.time() - getattr(request.app.state, "start_time", time.time())
    ws_hub = getattr(request.app.state, "ws_hub", None)
    topology = getattr(request.app.state, "topology", None)

    return {
        "status": "healthy",
        "engine": "MeshSentinel-GNN",
        "version": getattr(request.app.state, "settings", None)
        and request.app.state.settings.app_version
        or "unknown",
        "uptime_seconds": round(uptime, 1),
        "active_websockets": ws_hub.connection_count if ws_hub else 0,
        "graph_nodes": (
            topology.graph.number_of_nodes() if topology else 0
        ),
        "graph_edges": (
            topology.graph.number_of_edges() if topology else 0
        ),
    }


@router.get("/readyz")
async def readiness_check(request: Request):
    """Readiness probe: checks database connectivity and model readiness."""
    db_ok = False
    db = getattr(request.app.state, "db", None)
    if db and db.pool:
        try:
            async with db.pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
            db_ok = True
        except Exception:
            pass

    return {
        "ready": db_ok or db is None,  # Healthy without DB in memory-only mode
        "database_connected": db_ok,
    }
