"""Asynchronous PostgreSQL Database Client and pgvector repository."""

from typing import Any

import asyncpg

from meshsentinel.core.logging import get_logger

logger = get_logger(__name__)


class DatabaseRepository:
    """Handles PostgreSQL storage, timeseries queries, and vector similarity search with pgvector."""

    def __init__(self, dsn: str, min_size: int = 5, max_size: int = 20):
        self.dsn = dsn
        self.min_size = min_size
        self.max_size = max_size
        self.pool: asyncpg.Pool | None = None

    async def connect(self) -> None:
        """Establish connection pool to PostgreSQL."""
        try:
            self.pool = await asyncpg.create_pool(
                self.dsn,
                min_size=self.min_size,
                max_size=self.max_size,
            )
            logger.info("Connected to PostgreSQL database pool")
        except Exception as e:
            logger.warning(
                "Could not connect to PostgreSQL (running in memory-fallback mode)",
                error=str(e),
            )
            self.pool = None

    async def close(self) -> None:
        """Close connection pool."""
        if self.pool:
            await self.pool.close()
            logger.info("Closed PostgreSQL connection pool")

    async def init_schema(self, schema_sql_path: str) -> None:
        """Initialize database schema from SQL file."""
        if not self.pool:
            return

        with open(schema_sql_path, encoding="utf-8") as f:
            sql = f.read()

        async with self.pool.acquire() as conn:
            await conn.execute(sql)
            logger.info("Database schema initialized successfully")

    async def upsert_service(
        self,
        service_id: str,
        namespace: str = "default",
        pod_ip: str | None = None,
        risk_score: float = 0.0,
    ) -> None:
        """Insert or update microservice metadata."""
        if not self.pool:
            return

        query = """
        INSERT INTO cluster_services (service_id, namespace, pod_ip, risk_score, updated_at)
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT (service_id) DO UPDATE
        SET namespace = EXCLUDED.namespace,
            pod_ip = COALESCE(EXCLUDED.pod_ip, cluster_services.pod_ip),
            risk_score = EXCLUDED.risk_score,
            updated_at = NOW();
        """
        async with self.pool.acquire() as conn:
            await conn.execute(query, service_id, namespace, pod_ip, risk_score)

    @staticmethod
    async def _ensure_service(conn: Any, service_id: str) -> None:
        """Create a minimal service row if missing, to satisfy foreign keys."""
        await conn.execute(
            "INSERT INTO cluster_services (service_id) VALUES ($1) ON CONFLICT DO NOTHING;",
            service_id,
        )

    async def record_embedding(
        self,
        service_id: str,
        embedding: list[float],
        reconstruction_loss: float,
        is_anomaly: bool,
    ) -> None:
        """Store a 64-dimensional latent embedding vector into pgvector."""
        if not self.pool:
            return

        # Vector format for asyncpg/pgvector: string '[0.1, 0.2, ...]'
        vec_str = f"[{','.join(map(str, embedding))}]"
        query = """
        INSERT INTO node_embeddings (service_id, embedding, reconstruction_loss, is_anomaly)
        VALUES ($1, $2::vector, $3, $4);
        """
        async with self.pool.acquire() as conn:
            await self._ensure_service(conn, service_id)
            await conn.execute(
                query, service_id, vec_str, reconstruction_loss, is_anomaly
            )

    async def search_similar_embeddings(
        self,
        query_embedding: list[float],
        limit: int = 10,
        exclude_service_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Perform HNSW cosine distance similarity search on node embeddings."""
        if not self.pool:
            return []

        vec_str = f"[{','.join(map(str, query_embedding))}]"
        query = """
        SELECT service_id, snapshot_time, reconstruction_loss, is_anomaly,
               1 - (embedding <=> $1::vector) AS cosine_similarity
        FROM node_embeddings
        WHERE ($2::varchar IS NULL OR service_id != $2)
        ORDER BY embedding <=> $1::vector ASC
        LIMIT $3;
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                query, vec_str, exclude_service_id, limit
            )
            return [dict(row) for row in rows]

    async def insert_anomaly(
        self,
        service_id: str,
        anomaly_type: str,
        mitre_tactic: str,
        mitre_technique: str,
        severity: str,
        confidence_score: float,
        evidence: dict[str, Any],
    ) -> str | None:
        """Record an anomaly event in the database."""
        if not self.pool:
            return None

        import json

        query = """
        INSERT INTO security_anomalies
        (service_id, anomaly_type, mitre_tactic, mitre_technique, severity, confidence_score, evidence)
        VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
        RETURNING anomaly_id::text;
        """
        async with self.pool.acquire() as conn:
            await self._ensure_service(conn, service_id)
            anomaly_id = await conn.fetchval(
                query,
                service_id,
                anomaly_type,
                mitre_tactic,
                mitre_technique,
                severity,
                confidence_score,
                json.dumps(evidence),
            )
            return anomaly_id
