"""Topology and Graph introspection endpoints."""

import time
from typing import Any

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect

from meshsentinel.graph_engine import DynamicTopologyGraph

router = APIRouter()


@router.get("/topology")
async def get_current_topology(request: Request, namespace: str | None = None):
    """Get the current microservice topology as a node-edge list.

    Returns decayed edge weights, centrality metrics, and JA4 fingerprints.
    """
    topology: DynamicTopologyGraph = request.app.state.topology

    # Refresh decayed weights
    current_time = time.time()
    topology.update_decayed_weights(current_time)
    vuln_scores = topology.compute_vulnerability_scores()

    nodes = []
    for node_id, data in topology.graph.nodes(data=True):
        ns = data.get("namespace", "default")
        if namespace and ns != namespace:
            continue

        metrics = vuln_scores.get(node_id)
        nodes.append(
            {
                "id": node_id,
                "namespace": ns,
                "ip": data.get("ip"),
                "risk_score": metrics.lateral_movement_risk if metrics else 0.0,
                "betweenness": metrics.betweenness_centrality if metrics else 0.0,
                "pagerank": metrics.pagerank if metrics else 0.0,
                "in_degree": metrics.in_degree_centrality if metrics else 0.0,
            }
        )

    edges = []
    for src, dst, data in topology.graph.edges(data=True):
        # Namespace filter for both endpoints
        src_ns = topology.graph.nodes[src].get("namespace", "default")
        dst_ns = topology.graph.nodes[dst].get("namespace", "default")
        if namespace and (src_ns != namespace and dst_ns != namespace):
            continue

        edges.append(
            {
                "source": src,
                "target": dst,
                "weight": round(data.get("weight", 0.0), 4),
                "has_tls_tunnel": data.get("has_tls_tunnel", False),
                "has_violation": data.get("has_violation", False),
                "event_count": data.get("event_count", 0),
                "last_seen": data.get("last_seen"),
            }
        )

    return {
        "timestamp": current_time,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
    }


@router.get("/topology/centrality")
async def get_centrality_scores(request: Request):
    """Compute and return graph centrality vulnerability analysis for all services."""
    topology: DynamicTopologyGraph = request.app.state.topology
    topology.update_decayed_weights()
    scores = topology.compute_vulnerability_scores()

    # Rank by lateral movement risk
    ranked = sorted(
        scores.values(),
        key=lambda m: m.lateral_movement_risk,
        reverse=True,
    )

    return {
        "timestamp": time.time(),
        "services": [
            {
                "service_id": m.service_id,
                "lateral_movement_risk": round(m.lateral_movement_risk, 6),
                "betweenness_centrality": round(m.betweenness_centrality, 6),
                "pagerank": round(m.pagerank, 6),
                "in_degree_centrality": round(m.in_degree_centrality, 6),
                "out_degree_centrality": round(m.out_degree_centrality, 6),
            }
            for m in ranked
        ],
    }


@router.websocket("/ws/topology")
async def websocket_topology(websocket: WebSocket, request: Request):
    """WebSocket endpoint for real-time topology graph updates (D3.js feed)."""
    ws_hub = request.app.state.ws_hub
    accepted = await ws_hub.connect(websocket)
    if not accepted:
        return

    try:
        while True:
            # Keep connection alive; clients receive broadcasts from the hub
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_hub.disconnect(websocket)
