"""Dynamic Time-Decayed Topology Graph with Betweenness Centrality."""

import math
import time
from dataclasses import dataclass, field
from typing import Any

import networkx as nx
import numpy as np


@dataclass
class FlowEvent:
    """Microservice interaction flow event."""

    src_service: str
    dst_service: str
    bytes_transferred: float
    timestamp: float = field(default_factory=time.time)
    ja4_hash: str | None = None
    is_tls_tunnel: bool = False
    has_violation: bool = False


@dataclass
class NodeMetrics:
    """Centrality and risk metrics for a single node."""

    service_id: str
    betweenness_centrality: float
    pagerank: float
    in_degree_centrality: float
    out_degree_centrality: float
    lateral_movement_risk: float
    total_bytes_in: float = 0.0
    total_bytes_out: float = 0.0


class DynamicTopologyGraph:
    """Maintains a dynamic, time-decayed directed graph of microservice interactions.

    Edge weights decay exponentially over time:
        W_ij(t) = sum_{k} e^(-lambda * (t - t_k)) * log(1 + bytes_k)

    where lambda = ln(2) / half_life_seconds.
    """

    def __init__(
        self,
        half_life_seconds: float = 300.0,
        decay_cutoff_multiplier: float = 5.0,
    ):
        """Initialize Dynamic Topology Graph.

        Args:
            half_life_seconds: Time (seconds) after which an interaction's weight halves
            decay_cutoff_multiplier: Multiple of half-life after which inactive edges are purged
        """
        self.half_life_seconds = half_life_seconds
        self.decay_lambda = math.log(2) / half_life_seconds
        self.decay_cutoff_seconds = decay_cutoff_multiplier * half_life_seconds

        self.graph = nx.DiGraph()
        # Edge history: (src, dst) -> [(timestamp, bytes, is_tunnel, has_violation)]
        self.edge_interactions: dict[
            tuple[str, str], list[tuple[float, float, bool, bool]]
        ] = {}
        self.service_metadata: dict[str, dict[str, Any]] = {}
        self.last_update_time: float = time.time()

    def register_service(
        self,
        service_id: str,
        namespace: str = "default",
        ip: str | None = None,
        cgroup_path: str | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> None:
        """Register or update a microservice node in the topology."""
        metadata = {
            "namespace": namespace,
            "ip": ip,
            "cgroup_path": cgroup_path,
            "registered_at": time.time(),
            **(extra_metadata or {}),
        }
        self.service_metadata[service_id] = metadata

        if not self.graph.has_node(service_id):
            self.graph.add_node(service_id, **metadata)
        else:
            self.graph.nodes[service_id].update(metadata)

    def record_flow(
        self,
        src_service: str,
        dst_service: str,
        bytes_transferred: float,
        timestamp: float | None = None,
        is_tls_tunnel: bool = False,
        has_violation: bool = False,
    ) -> None:
        """Record an interaction event between two services."""
        if timestamp is None:
            timestamp = time.time()

        # Auto-register nodes if not yet registered
        if not self.graph.has_node(src_service):
            self.register_service(src_service)
        if not self.graph.has_node(dst_service):
            self.register_service(dst_service)

        edge = (src_service, dst_service)
        if edge not in self.edge_interactions:
            self.edge_interactions[edge] = []

        self.edge_interactions[edge].append(
            (timestamp, bytes_transferred, is_tls_tunnel, has_violation)
        )

        if not self.graph.has_edge(src_service, dst_service):
            self.graph.add_edge(
                src_service,
                dst_service,
                weight=1.0,
                count=1,
                last_seen=timestamp,
                has_tls_tunnel=is_tls_tunnel,
                has_violation=has_violation,
            )

    def update_decayed_weights(
        self, current_time: float | None = None
    ) -> nx.DiGraph:
        """Recalculate all edge weights using exponential time-decay kernel.

        Purges dead edges whose weights drop below 1e-4 or have no events in cutoff window.
        """
        if current_time is None:
            current_time = time.time()

        self.last_update_time = current_time
        cutoff_time = current_time - self.decay_cutoff_seconds
        edges_to_remove: list[tuple[str, str]] = []

        for (src, dst), events in list(self.edge_interactions.items()):
            # Filter active events within cutoff window
            active_events = [e for e in events if e[0] >= cutoff_time]
            self.edge_interactions[(src, dst)] = active_events

            if not active_events:
                edges_to_remove.append((src, dst))
                continue

            # Exponential time-decay summation:
            # W_ij = sum e^(-lambda * dt) * log1p(bytes)
            weight = sum(
                math.exp(-self.decay_lambda * (current_time - t))
                * math.log1p(b)
                for t, b, _, _ in active_events
            )

            if weight > 1e-4:
                has_tunnel = any(e[2] for e in active_events)
                has_viol = any(e[3] for e in active_events)

                self.graph[src][dst]["weight"] = float(weight)
                self.graph[src][dst]["last_seen"] = max(
                    e[0] for e in active_events
                )
                self.graph[src][dst]["has_tls_tunnel"] = has_tunnel
                self.graph[src][dst]["has_violation"] = has_viol
                self.graph[src][dst]["event_count"] = len(active_events)
            else:
                edges_to_remove.append((src, dst))

        for u, v in edges_to_remove:
            if self.graph.has_edge(u, v):
                self.graph.remove_edge(u, v)
            self.edge_interactions.pop((u, v), None)

        return self.graph

    def compute_vulnerability_scores(self) -> dict[str, NodeMetrics]:
        """Compute graph centrality metrics and lateral movement vulnerability scores."""
        if self.graph.number_of_nodes() == 0:
            return {}

        # Prepare distance metric for shortest paths (inverted weight)
        for u, v, d in self.graph.edges(data=True):
            w = d.get("weight", 1.0)
            d["distance"] = 1.0 / (w + 1e-5)

        # 1. Betweenness Centrality (identifies lateral movement pivot hubs)
        try:
            betweenness = nx.betweenness_centrality(
                self.graph, weight="distance", normalized=True
            )
        except Exception:
            betweenness = {n: 0.0 for n in self.graph.nodes}

        # 2. In-Degree / Out-Degree Centrality
        in_degree = nx.in_degree_centrality(self.graph)
        out_degree = nx.out_degree_centrality(self.graph)

        # 3. PageRank (identifies heavily referenced high-exposure targets)
        try:
            pagerank = nx.pagerank(self.graph, weight="weight", alpha=0.85)
        except Exception:
            num_nodes = len(self.graph)
            pagerank = {n: 1.0 / max(num_nodes, 1) for n in self.graph.nodes}

        scores: dict[str, NodeMetrics] = {}
        for node in self.graph.nodes:
            bw = betweenness.get(node, 0.0)
            pr = pagerank.get(node, 0.0)
            indeg = in_degree.get(node, 0.0)
            outdeg = out_degree.get(node, 0.0)

            # Composite Lateral Movement Exposure Score:
            # High betweenness + high PageRank + high in-degree = Critical Hub
            lateral_risk = (0.5 * bw) + (0.3 * pr) + (0.2 * indeg)
            clipped_risk = float(np.clip(lateral_risk, 0.0, 1.0))

            scores[node] = NodeMetrics(
                service_id=node,
                betweenness_centrality=bw,
                pagerank=pr,
                in_degree_centrality=indeg,
                out_degree_centrality=outdeg,
                lateral_movement_risk=clipped_risk,
            )

        return scores

    def get_adjacency_matrix(
        self, node_list: list[str] | None = None
    ) -> tuple[np.ndarray, list[str]]:
        """Extract weighted adjacency matrix for GNN consumption.

        Returns:
            Tuple of (Adjacency Matrix as numpy array, ordered list of node IDs)
        """
        if node_list is None:
            node_list = sorted(list(self.graph.nodes))

        num_nodes = len(node_list)
        if num_nodes == 0:
            return np.zeros((0, 0), dtype=np.float32), []

        node_to_idx = {node: i for i, node in enumerate(node_list)}
        adj = np.zeros((num_nodes, num_nodes), dtype=np.float32)

        for u, v, data in self.graph.edges(data=True):
            if u in node_to_idx and v in node_to_idx:
                i, j = node_to_idx[u], node_to_idx[v]
                adj[i, j] = float(data.get("weight", 1.0))

        return adj, node_list
