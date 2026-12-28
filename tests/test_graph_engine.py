"""Test suite for DynamicTopologyGraph."""

import time

import pytest

from meshsentinel.graph_engine import DynamicTopologyGraph


@pytest.fixture
def topology():
    """Create a fresh topology graph with 5-minute half-life."""
    return DynamicTopologyGraph(half_life_seconds=300.0)


def test_service_registration(topology):
    """Test service registration and node creation."""
    topology.register_service(
        service_id="api-gateway",
        namespace="production",
        ip="10.0.1.10",
        cgroup_path="/sys/fs/cgroup/1001",
    )

    assert topology.graph.number_of_nodes() == 1
    assert "api-gateway" in topology.graph.nodes
    node_data = topology.graph.nodes["api-gateway"]
    assert node_data["namespace"] == "production"
    assert node_data["ip"] == "10.0.1.10"


def test_flow_recording_creates_edge(topology):
    """Test that recording a flow creates an edge between services."""
    topology.register_service("svc-a", "default", "10.0.1.1", "/cgroup/1")
    topology.register_service("svc-b", "default", "10.0.1.2", "/cgroup/2")

    topology.record_flow(
        src_service="svc-a",
        dst_service="svc-b",
        bytes_transferred=1024,
        timestamp=time.time(),
    )

    assert topology.graph.number_of_edges() == 1
    assert topology.graph.has_edge("svc-a", "svc-b")


def test_exponential_decay(topology):
    """Test that edge weights decay exponentially over time."""
    topology.register_service("src", "default", "10.0.1.1", "/cgroup/1")
    topology.register_service("dst", "default", "10.0.1.2", "/cgroup/2")

    t0 = time.time()
    topology.record_flow("src", "dst", 1000, t0)

    # Update weights immediately
    topology.update_decayed_weights(t0)
    initial_weight = topology.graph["src"]["dst"]["weight"]

    # Advance time by half-life (300 seconds)
    t1 = t0 + 300.0
    topology.update_decayed_weights(t1)
    decayed_weight = topology.graph["src"]["dst"]["weight"]

    # After one half-life, weight should be approximately half
    assert decayed_weight < initial_weight
    assert 0.4 * initial_weight < decayed_weight < 0.6 * initial_weight


def test_dead_edge_pruning(topology):
    """Test that edges with negligible weight are removed."""
    topology.register_service("src", "default", "10.0.1.1", "/cgroup/1")
    topology.register_service("dst", "default", "10.0.1.2", "/cgroup/2")

    t0 = time.time()
    topology.record_flow("src", "dst", 100, t0)

    # Advance far beyond decay cutoff (5 * half_life = 1500s)
    t_distant = t0 + 2000.0
    topology.update_decayed_weights(t_distant)

    # Edge should be pruned
    assert topology.graph.number_of_edges() == 0


def test_centrality_computation(topology):
    """Test vulnerability score computation with a star topology."""
    # Central hub with multiple spokes
    topology.register_service("hub", "default", "10.0.1.1", "/cgroup/1")
    for i in range(3):
        svc_id = f"spoke-{i}"
        topology.register_service(svc_id, "default", f"10.0.1.{i+2}", f"/cgroup/{i+2}")
        topology.record_flow(svc_id, "hub", 1000, time.time())
    # Betweenness needs paths that pass through the hub, not just end there
    topology.record_flow("hub", "database", 1000, time.time())

    topology.update_decayed_weights(time.time())
    scores = topology.compute_vulnerability_scores()

    # Hub should have highest betweenness (all paths go through it)
    hub_score = scores["hub"]
    assert hub_score.betweenness_centrality > 0
    assert hub_score.in_degree_centrality > scores["spoke-0"].in_degree_centrality


def test_adjacency_matrix_generation(topology):
    """Test adjacency matrix extraction for GNN consumption."""
    topology.register_service("a", "default", "10.0.1.1", "/cgroup/1")
    topology.register_service("b", "default", "10.0.1.2", "/cgroup/2")
    topology.register_service("c", "default", "10.0.1.3", "/cgroup/3")

    topology.record_flow("a", "b", 100, time.time())
    topology.record_flow("b", "c", 200, time.time())
    topology.update_decayed_weights(time.time())

    adj_matrix, node_order = topology.get_adjacency_matrix(["a", "b", "c"])

    assert adj_matrix.shape == (3, 3)
    assert node_order == ["a", "b", "c"]
    # a→b and b→c should have non-zero weights
    a_idx = node_order.index("a")
    b_idx = node_order.index("b")
    c_idx = node_order.index("c")
    assert adj_matrix[a_idx, b_idx] > 0
    assert adj_matrix[b_idx, c_idx] > 0
    assert adj_matrix[a_idx, c_idx] == 0  # No direct a→c edge
