"""Main pipeline: eBPF telemetry → topology graph → GNN inference → alert broadcast.

This module wires together every subsystem:
  1. EBPFSimulator (or real eBPF driver on Linux) streams kernel flow events.
  2. Each event is resolved to named services, updating the DynamicTopologyGraph.
  3. On a configurable inference cadence, the current graph snapshot is fed to
     the TGCNAutoencoder for anomaly scoring.
  4. Alerts above the statistical threshold are persisted to PostgreSQL and
     broadcast to all connected WebSocket clients via WebSocketHub.
  5. Node embeddings are periodically written back to the pgvector store.
"""

import asyncio
import time
from dataclasses import dataclass
from typing import Any

import numpy as np
import torch

from meshsentinel.core.config import Settings
from meshsentinel.core.logging import get_logger
from meshsentinel.crypto_auditor import JA4Fingerprinter, OWASPPayloadAuditor
from meshsentinel.ebpf.driver import EBPFSimulator, KernelFlowEvent
from meshsentinel.gnn_model import AnomalyDetectionResult, OnlineAnomalyDetector
from meshsentinel.gnn_model.tgcn_autoencoder import TGCNAutoencoder
from meshsentinel.graph_engine import DynamicTopologyGraph, FlowEvent
from meshsentinel.storage.repository import DatabaseRepository

logger = get_logger(__name__)


# ─── IP → service-id resolution ──────────────────────────────────────────────

@dataclass
class ServiceRecord:
    """Lightweight mapping of IP address to logical service id."""

    service_id: str
    namespace: str
    ip: str
    cgroup_id: int


class _IPResolver:
    """Maintains a bidirectional map between IP addresses and service identifiers."""

    def __init__(self) -> None:
        self._ip_to_service: dict[str, ServiceRecord] = {}

    def register(self, record: ServiceRecord) -> None:
        self._ip_to_service[record.ip] = record

    def resolve(self, ip: str) -> str:
        """Return the service-id for *ip*, or the IP itself when unknown."""
        record = self._ip_to_service.get(ip)
        return record.service_id if record else ip

    def all_records(self) -> list[ServiceRecord]:
        return list(self._ip_to_service.values())


# ─── Feature extraction ───────────────────────────────────────────────────────

def _extract_node_features(
    node_id: str,
    topology: DynamicTopologyGraph,
    vuln_scores: dict,
) -> list[float]:
    """Build the 16-dimensional feature vector for a single node.

    Feature layout (matches tgcn_in_features=16 in Settings):
      [0]  bytes_out_log        log(1 + total_bytes_out)
      [1]  bytes_in_log         log(1 + total_bytes_in)
      [2]  out_degree           raw out-degree count
      [3]  in_degree            raw in-degree count
      [4]  betweenness
      [5]  pagerank
      [6]  in_degree_centrality
      [7]  out_degree_centrality
      [8]  lateral_risk
      [9]  tunnel_edge_ratio    fraction of outgoing edges that are TLS tunnels
      [10] violation_edge_ratio fraction of outgoing edges with OWASP violations
      [11] mean_edge_weight     mean decayed weight of outgoing edges
      [12] max_edge_weight      max decayed weight of outgoing edges
      [13] mean_bytes_per_edge  mean bytes per outgoing interaction
      [14] unique_dst_count     distinct destinations
      [15] reserved             always 0.0 (future use)
    """
    graph = topology.graph
    metrics = vuln_scores.get(node_id)

    out_edges = list(graph.out_edges(node_id, data=True))
    in_edges = list(graph.in_edges(node_id, data=True))

    # Weighted edge aggregates
    weights = [d.get("weight", 0.0) for _, _, d in out_edges]
    mean_weight = float(np.mean(weights)) if weights else 0.0
    max_weight = float(np.max(weights)) if weights else 0.0

    # Tunnel / violation ratios
    tunnel_count = sum(1 for _, _, d in out_edges if d.get("has_tls_tunnel"))
    violation_count = sum(1 for _, _, d in out_edges if d.get("has_violation"))
    n_out = max(len(out_edges), 1)
    tunnel_ratio = tunnel_count / n_out
    violation_ratio = violation_count / n_out

    # Bytes per interaction
    total_bytes = sum(d.get("event_count", 0) for _, _, d in out_edges)
    mean_bytes = float(total_bytes) / n_out if out_edges else 0.0

    # Unique destinations
    unique_dst = len({dst for _, dst, _ in out_edges})

    if metrics:
        btw = metrics.betweenness_centrality
        pr = metrics.pagerank
        idc = metrics.in_degree_centrality
        odc = metrics.out_degree_centrality
        risk = metrics.lateral_movement_risk
        bo = np.log1p(metrics.total_bytes_out)
        bi = np.log1p(metrics.total_bytes_in)
    else:
        btw = pr = idc = odc = risk = bo = bi = 0.0

    return [
        float(bo),
        float(bi),
        float(len(out_edges)),
        float(len(in_edges)),
        float(btw),
        float(pr),
        float(idc),
        float(odc),
        float(risk),
        tunnel_ratio,
        violation_ratio,
        mean_weight,
        max_weight,
        mean_bytes,
        float(unique_dst),
        0.0,  # reserved
    ]


def build_graph_tensors(
    topology: DynamicTopologyGraph,
    node_list: list[str],
) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """Convert the current topology snapshot into PyTorch tensors.

    Returns:
        x:          (N, 16) node feature matrix
        edge_index: (2, E) COO edge connectivity
        edge_weight:(E,) decayed edge weights
        adj_true:   (N, N) ground-truth adjacency (binary)
    """
    N = len(node_list)
    node_idx = {nid: i for i, nid in enumerate(node_list)}

    topology.update_decayed_weights(time.time())
    vuln_scores = topology.compute_vulnerability_scores()

    # Node features
    features = [_extract_node_features(n, topology, vuln_scores) for n in node_list]
    x = torch.tensor(features, dtype=torch.float32)

    # Edges
    src_list, dst_list, wt_list = [], [], []
    for src, dst, data in topology.graph.edges(data=True):
        if src in node_idx and dst in node_idx:
            src_list.append(node_idx[src])
            dst_list.append(node_idx[dst])
            wt_list.append(float(data.get("weight", 1.0)))

    if src_list:
        edge_index = torch.tensor([src_list, dst_list], dtype=torch.long)
        edge_weight = torch.tensor(wt_list, dtype=torch.float32)
    else:
        edge_index = torch.zeros((2, 0), dtype=torch.long)
        edge_weight = torch.zeros(0, dtype=torch.float32)

    # Ground-truth adjacency (for autoencoder reconstruction loss)
    adj_true = torch.zeros((N, N), dtype=torch.float32)
    for s, d in zip(src_list, dst_list):
        adj_true[s, d] = 1.0

    return x, edge_index, edge_weight, adj_true


# ─── Main Pipeline ────────────────────────────────────────────────────────────

class MeshSentinelPipeline:
    """Orchestrates the full detection pipeline end-to-end.

    Designed to run as a long-lived asyncio task alongside the FastAPI server.
    """

    def __init__(
        self,
        topology: DynamicTopologyGraph,
        ws_hub: Any,
        settings: Settings,
        db: DatabaseRepository | None = None,
    ) -> None:
        self.topology = topology
        self.ws_hub = ws_hub
        self.settings = settings
        self.db = db

        self._resolver = _IPResolver()
        self._fingerprinter = JA4Fingerprinter()
        self._auditor = OWASPPayloadAuditor()
        self._simulator = EBPFSimulator()

        # Build GNN model (untrained — anomaly detection relies on EWMA warmup)
        self._model = TGCNAutoencoder(
            in_features=settings.tgcn_in_features,
            hidden_dim=settings.tgcn_hidden_dim,
            latent_dim=settings.tgcn_latent_dim,
        )
        self._detector = OnlineAnomalyDetector(
            model=self._model,
            k_factor=settings.anomaly_threshold_k,
            ewma_alpha=settings.anomaly_ewma_alpha,
        )

        # Rolling sequence buffer: deque of graph snapshots for T-GCN temporal window
        self._sequence_buffer: list[torch.Tensor] = []

        self._running = False

    # -----------------------------------------------------------------
    # Internal helpers
    # -----------------------------------------------------------------

    def _register_simulator_services(self) -> None:
        """Seed resolver with the simulator's known service IPs."""
        for svc in self._simulator.services:
            record = ServiceRecord(
                service_id=svc["id"],
                namespace="default",
                ip=svc["ip"],
                cgroup_id=svc["cgroup"],
            )
            self._resolver.register(record)
            self.topology.register_service(
                service_id=svc["id"],
                namespace="default",
                ip=svc["ip"],
                cgroup_path=f"/sys/fs/cgroup/{svc['cgroup']}",
            )

    async def _persist_services(self) -> None:
        """Store the known services so alerts and embeddings can reference them."""
        if not self.db or not self.db.pool:
            return
        for record in self._resolver.all_records():
            try:
                await self.db.upsert_service(
                    service_id=record.service_id,
                    namespace=record.namespace,
                    pod_ip=record.ip,
                )
            except Exception as exc:
                logger.error(
                    "Failed to persist service", service_id=record.service_id, error=str(exc)
                )

    def _ingest_event(self, event: KernelFlowEvent) -> FlowEvent:
        """Translate a raw kernel event into a graph FlowEvent."""
        src_id = self._resolver.resolve(event.src_ip)
        dst_id = self._resolver.resolve(event.dst_ip)

        bytes_transferred = event.bytes_sent + event.bytes_received
        timestamp = event.timestamp_ns / 1e9

        return FlowEvent(
            src_service=src_id,
            dst_service=dst_id,
            bytes_transferred=bytes_transferred,
            timestamp=timestamp,
            ja4_hash=None,
            is_tls_tunnel=(event.dst_port == 443),
            has_violation=False,
        )

    async def _run_gnn_inference(self) -> None:
        """Run a single GNN inference pass and broadcast any alerts."""
        node_list = list(self.topology.graph.nodes())
        if len(node_list) < 2:
            return  # Not enough nodes for meaningful inference

        x, edge_index, edge_weight, adj_true = build_graph_tensors(
            self.topology, node_list
        )

        # Accumulate temporal sequence
        self._sequence_buffer.append(x)
        seq_len = self.settings.tgcn_sequence_length
        if len(self._sequence_buffer) > seq_len:
            self._sequence_buffer = self._sequence_buffer[-seq_len:]

        if len(self._sequence_buffer) < seq_len:
            return  # Warm up temporal window

        x_seq = torch.stack(self._sequence_buffer, dim=0).unsqueeze(0)
        # x_seq shape: (1, T, N, F) — batch=1

        result, alerts = self._detector.evaluate_graph(
            x_seq=x_seq,
            edge_index=edge_index,
            edge_weight=edge_weight if edge_weight.numel() > 0 else None,
            true_adj=adj_true,
            node_names=node_list,
            alpha=self.settings.tgcn_alpha,
        )

        if alerts:
            await self._dispatch_alerts(alerts, result, node_list)

        # Persist embeddings to pgvector
        if self.db and self.db.pool:
            await self._persist_embeddings(result, node_list)

    async def _dispatch_alerts(
        self,
        alerts: list,
        result: AnomalyDetectionResult,
        node_list: list[str],
    ) -> None:
        """Persist alerts to the database and broadcast them via WebSocket."""
        for alert in alerts:
            logger.warning(
                "Anomaly detected",
                service_id=alert.service_id,
                severity=alert.severity,
                score=round(alert.anomaly_score, 4),
                mitre=alert.mitre_technique,
            )

            anomaly_id = None
            if self.db and self.db.pool:
                try:
                    anomaly_id = await self.db.insert_anomaly(
                        service_id=alert.service_id,
                        anomaly_type="GNN_RECONSTRUCTION_ERROR",
                        mitre_tactic=alert.mitre_tactic,
                        mitre_technique=alert.mitre_technique,
                        severity=alert.severity,
                        confidence_score=alert.confidence,
                        evidence=alert.evidence,
                    )
                except Exception as exc:
                    logger.error("Failed to persist anomaly", error=str(exc))

            payload: dict[str, Any] = {
                "event": "SECURITY_ANOMALY",
                "data": {
                    "anomaly_id": anomaly_id,
                    "service_id": alert.service_id,
                    "anomaly_score": round(alert.anomaly_score, 6),
                    "threshold": round(alert.threshold, 6),
                    "severity": alert.severity,
                    "confidence": alert.confidence,
                    "mitre_tactic": alert.mitre_tactic,
                    "mitre_technique": alert.mitre_technique,
                    "evidence": alert.evidence,
                },
                "timestamp": time.time(),
            }
            await self.ws_hub.broadcast(payload)

    async def _persist_embeddings(
        self,
        result: AnomalyDetectionResult,
        node_list: list[str],
    ) -> None:
        """Write the current latent embeddings to the pgvector table."""
        embeddings = result.latent_embeddings  # (N, latent_dim)
        for i, node_id in enumerate(node_list):
            emb_vec = embeddings[i].cpu().tolist()
            try:
                await self.db.record_embedding(
                    service_id=node_id,
                    embedding=emb_vec,
                    reconstruction_loss=float(result.anomaly_scores[i]),
                    is_anomaly=bool(result.is_anomaly[i]),
                )
            except Exception as exc:
                logger.warning("Failed to persist embedding", service_id=node_id, error=str(exc))

    # -----------------------------------------------------------------
    # Public control
    # -----------------------------------------------------------------

    async def run(self) -> None:
        """Start the pipeline. Blocks until stopped."""
        self._running = True
        self._register_simulator_services()
        await self._persist_services()
        logger.info(
            "MeshSentinel pipeline started",
            services=len(self._simulator.services),
            inference_interval=self.settings.topology_update_interval_seconds,
        )

        inference_interval = self.settings.topology_update_interval_seconds
        last_inference_at = time.time()

        async for event in self._simulator.stream_events(
            interval_seconds=0.2,
            attack_probability=0.05,
        ):
            if not self._running:
                break

            flow = self._ingest_event(event)
            self.topology.record_flow(
                src_service=flow.src_service,
                dst_service=flow.dst_service,
                bytes_transferred=flow.bytes_transferred,
                timestamp=flow.timestamp,
                is_tls_tunnel=flow.is_tls_tunnel,
                has_violation=flow.has_violation,
            )

            now = time.time()
            if now - last_inference_at >= inference_interval:
                last_inference_at = now
                try:
                    await self._run_gnn_inference()
                except Exception as exc:
                    logger.error("GNN inference error", error=str(exc))

    def stop(self) -> None:
        """Signal the pipeline to stop at the next loop iteration."""
        self._running = False
        self._simulator.stop()
        logger.info("MeshSentinel pipeline stopped")
