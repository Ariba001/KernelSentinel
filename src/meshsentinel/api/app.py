"""FastAPI application factory and main API router setup."""

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from meshsentinel.api.routers import anomalies, health, topology
from meshsentinel.api.websocket import WebSocketHub
from meshsentinel.core.config import get_settings
from meshsentinel.core.logging import configure_logging, get_logger
from meshsentinel.graph_engine import DynamicTopologyGraph
from meshsentinel.storage.repository import DatabaseRepository

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle manager."""
    settings = get_settings()
    configure_logging(log_level=settings.log_level)

    logger.info("Starting MeshSentinel-GNN", version=settings.app_version)

    # Initialize core components
    app.state.topology = DynamicTopologyGraph(
        half_life_seconds=settings.graph_half_life_seconds,
    )
    app.state.ws_hub = WebSocketHub()
    app.state.settings = settings
    app.state.start_time = time.time()

    # Connect to PostgreSQL (non-fatal if unavailable)
    db = DatabaseRepository(str(settings.database_url))
    try:
        await db.connect()
        # connect() leaves the pool unset when PostgreSQL is unreachable
        app.state.db = db if db.pool else None
    except Exception as e:
        logger.warning("Database not available (running in memory-only mode)", error=str(e))
        app.state.db = None

    logger.info("MeshSentinel-GNN startup complete", host=settings.api_host, port=settings.api_port)

    yield  # Application is running

    # Shutdown
    logger.info("Shutting down MeshSentinel-GNN")
    if app.state.db:
        await app.state.db.close()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="MeshSentinel-GNN Security Engine",
        description=(
            "Real-time eBPF microservice security and graph neural network "
            "anomaly detection. Provides topology graph visualization, "
            "TLS fingerprint analysis, and MITRE ATT&CK-mapped alerts."
        ),
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  # Restrict in production
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Mount routers
    app.include_router(health.router, tags=["Health"])
    app.include_router(topology.router, prefix="/api/v1", tags=["Topology"])
    app.include_router(anomalies.router, prefix="/api/v1", tags=["Anomalies"])

    return app
