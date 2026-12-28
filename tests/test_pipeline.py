"""End-to-end tests for the detection pipeline."""

import asyncio

from meshsentinel.api.websocket import WebSocketHub
from meshsentinel.core.config import Settings
from meshsentinel.graph_engine import DynamicTopologyGraph
from meshsentinel.pipeline import MeshSentinelPipeline


class FakeDatabase:
    """Records calls using the real repository's method signatures."""

    pool = object()

    def __init__(self):
        self.services = []
        self.embeddings = []

    async def upsert_service(self, service_id, namespace="default", pod_ip=None, risk_score=0.0):
        self.services.append(service_id)

    async def record_embedding(self, service_id, embedding, reconstruction_loss, is_anomaly):
        self.embeddings.append((service_id, len(embedding), reconstruction_loss, is_anomaly))


async def test_pipeline_ingests_scores_and_persists(monkeypatch):
    """Simulated events flow through the graph and model into storage."""
    real_sleep = asyncio.sleep
    monkeypatch.setattr("meshsentinel.ebpf.driver.asyncio.sleep", lambda _: real_sleep(0))
    settings = Settings(
        _env_file=None, topology_update_interval_seconds=1e-9, tgcn_sequence_length=3
    )
    topology = DynamicTopologyGraph()
    db = FakeDatabase()
    pipeline = MeshSentinelPipeline(topology, WebSocketHub(), settings, db)

    task = asyncio.create_task(pipeline.run())
    async with asyncio.timeout(20):
        while pipeline._detector.sample_count < 5 and not task.done():
            await real_sleep(0.01)
    pipeline.stop()
    await task

    assert topology.graph.number_of_edges() > 0
    assert pipeline._detector.sample_count >= 5
    assert len(db.services) == 7
    service_id, dim, loss, is_anomaly = db.embeddings[0]
    assert service_id in db.services
    assert dim == 64
    assert isinstance(loss, float) and isinstance(is_anomaly, bool)
