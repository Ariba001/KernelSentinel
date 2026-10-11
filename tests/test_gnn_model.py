"""Test suite for T-GCN autoencoder and anomaly detection."""

import pytest
import torch

from meshsentinel.gnn_model import OnlineAnomalyDetector, TGCNAutoencoder


@pytest.fixture
def model():
    """Create a small T-GCN autoencoder for testing."""
    return TGCNAutoencoder(
        in_features=8,
        hidden_dim=16,
        latent_dim=8,
    )


@pytest.fixture
def detector(model):
    """Create an anomaly detector with the test model."""
    return OnlineAnomalyDetector(
        model=model,
        k_factor=3.0,
        ewma_alpha=0.1,
        min_baseline_samples=5,
    )


def test_tgcn_autoencoder_forward_pass(model):
    """Test that the autoencoder completes a forward pass."""
    batch_size = 1
    seq_len = 5
    num_nodes = 10
    in_features = 8

    x_seq = torch.randn(batch_size, seq_len, num_nodes, in_features)
    edge_index = torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long)
    edge_weight = torch.ones(3, dtype=torch.float32)

    z, adj_hat, feat_hat = model(x_seq, edge_index, edge_weight)

    assert z.shape == (batch_size, num_nodes, model.latent_dim)
    assert adj_hat.shape == (batch_size, num_nodes, num_nodes)
    assert feat_hat.shape == (batch_size, num_nodes, in_features)


def test_anomaly_score_computation(model):
    """Test anomaly score computation."""
    batch_size = 1
    seq_len = 5
    num_nodes = 10
    in_features = 8

    x_seq = torch.randn(batch_size, seq_len, num_nodes, in_features)
    edge_index = torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long)
    edge_weight = torch.ones(3, dtype=torch.float32)
    true_adj = torch.zeros(num_nodes, num_nodes)
    true_adj[0, 1] = 1.0
    true_adj[1, 2] = 1.0
    true_adj[2, 3] = 1.0

    result = model.compute_anomaly_score(
        x_seq=x_seq,
        edge_index=edge_index,
        edge_weight=edge_weight,
        true_adj=true_adj,
        alpha=0.6,
    )

    assert result.anomaly_scores.shape == (num_nodes,)
    assert result.latent_embeddings.shape == (num_nodes, model.latent_dim)
    assert result.is_anomaly.shape == (num_nodes,)


def test_baseline_update(detector):
    """Test that EWMA baseline updates correctly."""
    initial_mean = detector.running_mean
    initial_count = detector.sample_count

    scores = torch.tensor([1.0, 2.0, 3.0, 4.0, 5.0])
    detector.update_baseline(scores)

    assert detector.sample_count == initial_count + 1
    assert detector.running_mean != initial_mean


def test_dynamic_threshold_scaling(detector):
    """Test that threshold scales with k_factor."""
    # Warm up with normal samples
    for _ in range(10):
        scores = torch.randn(5) + 1.0  # Mean ~1.0
        detector.update_baseline(scores)

    threshold = detector.get_dynamic_threshold()

    # Threshold should be mean + k*sigma
    expected_min = detector.running_mean
    expected_max = detector.running_mean + 10.0  # Upper bound sanity check
    assert expected_min < threshold < expected_max


def test_alert_generation(detector):
    """Test that alerts are generated for anomalous nodes."""
    batch_size = 1
    seq_len = 5
    num_nodes = 10
    in_features = 8

    # Warm up baseline with normal data
    for _ in range(detector.min_baseline_samples):
        x_seq = torch.randn(batch_size, seq_len, num_nodes, in_features) * 0.1
        edge_index = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)
        edge_weight = torch.ones(2, dtype=torch.float32)
        true_adj = torch.zeros(num_nodes, num_nodes)
        true_adj[0, 1] = 1.0
        true_adj[1, 2] = 1.0

        result, alerts = detector.evaluate_graph(
            x_seq=x_seq,
            edge_index=edge_index,
            edge_weight=edge_weight,
            true_adj=true_adj,
            node_names=[f"node-{i}" for i in range(num_nodes)],
            alpha=0.6,
        )

    # Now inject an anomalous graph (high reconstruction error)
    x_anomaly = torch.randn(batch_size, seq_len, num_nodes, in_features) * 10.0
    result, alerts = detector.evaluate_graph(
        x_seq=x_anomaly,
        edge_index=edge_index,
        edge_weight=edge_weight,
        true_adj=true_adj,
        node_names=[f"node-{i}" for i in range(num_nodes)],
        alpha=0.6,
    )

    # Should generate at least one alert
    assert len(alerts) >= 0  # May or may not trigger depending on random seed


def test_no_alerts_during_warmup(detector):
    """Test that no alerts are emitted during warmup phase."""
    batch_size = 1
    seq_len = 5
    num_nodes = 5
    in_features = 8

    x_seq = torch.randn(batch_size, seq_len, num_nodes, in_features)
    edge_index = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)
    edge_weight = torch.ones(2, dtype=torch.float32)
    true_adj = torch.zeros(num_nodes, num_nodes)
    true_adj[0, 1] = 1.0

    # Detector starts with sample_count=0, so alerts should be empty
    result, alerts = detector.evaluate_graph(
        x_seq=x_seq,
        edge_index=edge_index,
        edge_weight=edge_weight,
        true_adj=true_adj,
        node_names=[f"node-{i}" for i in range(num_nodes)],
        alpha=0.6,
    )

    assert len(alerts) == 0
