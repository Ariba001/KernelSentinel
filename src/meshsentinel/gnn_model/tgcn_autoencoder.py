"""Temporal Graph Convolutional Network (T-GCN) Autoencoder implementation in PyTorch."""

from dataclasses import dataclass

import torch
import torch.nn as nn
from torch_geometric.nn import GCNConv


class TGCNCell(nn.Module):
    """A single Temporal Graph Convolutional Network (T-GCN) cell.

    Combines spatial GCN message passing with GRU temporal state updates:
        r_t = sigma(GCN_r(X_t, A) + W_r * h_{t-1})
        u_t = sigma(GCN_u(X_t, A) + W_u * h_{t-1})
        c_t = tanh(GCN_c(X_t, A) + W_c * (r_t (*) h_{t-1}))
        h_t = u_t (*) h_{t-1} + (1 - u_t) (*) c_t
    """

    def __init__(self, in_channels: int, hidden_dim: int):
        super().__init__()
        self.in_channels = in_channels
        self.hidden_dim = hidden_dim

        # Reset gate
        self.conv_r = GCNConv(in_channels, hidden_dim)
        self.linear_r = nn.Linear(hidden_dim, hidden_dim, bias=False)

        # Update gate
        self.conv_u = GCNConv(in_channels, hidden_dim)
        self.linear_u = nn.Linear(hidden_dim, hidden_dim, bias=False)

        # Candidate state
        self.conv_c = GCNConv(in_channels, hidden_dim)
        self.linear_c = nn.Linear(hidden_dim, hidden_dim, bias=False)

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        edge_weight: torch.Tensor | None,
        h: torch.Tensor,
    ) -> torch.Tensor:
        """Forward pass for single time step.

        Args:
            x: Node features at time t, shape [num_nodes, in_channels]
            edge_index: Graph edge indices, shape [2, num_edges]
            edge_weight: Optional edge weights, shape [num_edges]
            h: Previous hidden state, shape [num_nodes, hidden_dim]

        Returns:
            Next hidden state h_next, shape [num_nodes, hidden_dim]
        """
        r = torch.sigmoid(
            self.conv_r(x, edge_index, edge_weight) + self.linear_r(h)
        )
        u = torch.sigmoid(
            self.conv_u(x, edge_index, edge_weight) + self.linear_u(h)
        )
        c = torch.tanh(
            self.conv_c(x, edge_index, edge_weight) + self.linear_c(r * h)
        )

        h_next = u * h + (1.0 - u) * c
        return h_next


@dataclass
class AnomalyDetectionResult:
    """Output container for anomaly scoring."""

    anomaly_scores: torch.Tensor  # shape [num_nodes]
    latent_embeddings: torch.Tensor  # shape [num_nodes, latent_dim]
    adj_reconstructed: torch.Tensor  # shape [num_nodes, num_nodes]
    feat_reconstructed: torch.Tensor  # shape [num_nodes, in_features]
    is_anomaly: torch.Tensor  # boolean tensor shape [num_nodes]


class TGCNAutoencoder(nn.Module):
    """Spatial-Temporal Graph Autoencoder for Microservice Anomaly Detection.

    Encodes sequential dynamic graph features into a latent representation Z,
    then reconstructs both the graph adjacency matrix A_hat and current feature matrix X_hat.
    High reconstruction error indicates anomalous behavior (lateral movement, exfiltration).
    """

    def __init__(
        self,
        in_features: int,
        hidden_dim: int = 128,
        latent_dim: int = 64,
    ):
        super().__init__()
        self.in_features = in_features
        self.hidden_dim = hidden_dim
        self.latent_dim = latent_dim

        # Temporal Graph Recurrent Encoder
        self.tgcn_cell = TGCNCell(in_features, hidden_dim)
        self.encoder_proj = nn.Linear(hidden_dim, latent_dim)

        # Feature Reconstruction Decoder
        self.decoder_feat = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(hidden_dim, in_features),
        )

    def encode(
        self,
        x_seq: torch.Tensor,
        edge_index: torch.Tensor,
        edge_weight: torch.Tensor | None = None,
    ) -> torch.Tensor:
        """Encode a sequence of temporal graph snapshots into latent representations.

        Args:
            x_seq: Tensor sequence of shape [seq_len, num_nodes, in_features]
            edge_index: Edge index tensor [2, num_edges]
            edge_weight: Optional edge weight tensor [num_edges]

        Returns:
            Latent embedding tensor Z of shape [num_nodes, latent_dim]
        """
        seq_len, num_nodes, _ = x_seq.shape
        device = x_seq.device
        h = torch.zeros(num_nodes, self.hidden_dim, device=device)

        for t in range(seq_len):
            h = self.tgcn_cell(x_seq[t], edge_index, edge_weight, h)

        z = self.encoder_proj(h)
        return z

    def decode_adjacency(self, z: torch.Tensor) -> torch.Tensor:
        """Inner-product decoder to reconstruct graph adjacency matrix.

        A_hat = sigmoid(Z * Z^T)
        """
        return torch.sigmoid(torch.matmul(z, z.t()))

    def decode_features(self, z: torch.Tensor) -> torch.Tensor:
        """Decode latent vectors back to node features."""
        return self.decoder_feat(z)

    def forward(
        self,
        x_seq: torch.Tensor,
        edge_index: torch.Tensor,
        edge_weight: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """Full forward pass: Encode -> Decode Adjacency & Features.

        x_seq is [seq_len, num_nodes, in_features], or the same with a leading batch
        dimension, in which case every output also has a leading batch dimension.
        All sequences in a batch share the same graph.

        Returns:
            Tuple of (latent Z, reconstructed A_hat, reconstructed X_hat)
        """
        if x_seq.dim() == 4:
            outputs = [self.forward(seq, edge_index, edge_weight) for seq in x_seq]
            z, adj_hat, feat_hat = (torch.stack(parts) for parts in zip(*outputs, strict=True))
            return z, adj_hat, feat_hat

        z = self.encode(x_seq, edge_index, edge_weight)
        adj_hat = self.decode_adjacency(z)
        feat_hat = self.decode_features(z)
        return z, adj_hat, feat_hat

    def compute_anomaly_score(
        self,
        x_seq: torch.Tensor,
        edge_index: torch.Tensor,
        edge_weight: torch.Tensor | None,
        true_adj: torch.Tensor,
        alpha: float = 0.6,
        threshold: float | None = None,
    ) -> AnomalyDetectionResult:
        """Compute per-node anomaly scores via weighted reconstruction loss.

        Loss = alpha * Adj_MSE + (1 - alpha) * Feat_MSE

        x_seq may carry a leading batch dimension of size 1.
        """
        if x_seq.dim() == 4:
            if x_seq.shape[0] != 1:
                raise ValueError(f"Expected a batch of one graph sequence, got {x_seq.shape[0]}")
            x_seq = x_seq[0]

        z, adj_hat, feat_hat = self.forward(x_seq, edge_index, edge_weight)

        # Structural Adjacency Reconstruction Loss (per node)
        adj_loss_per_node = torch.mean((true_adj - adj_hat) ** 2, dim=-1)

        # Attribute Feature Reconstruction Loss (per node, compared to latest snapshot)
        latest_features = x_seq[-1]
        feat_loss_per_node = torch.mean(
            (latest_features - feat_hat) ** 2, dim=-1
        )

        # Combined Node Anomaly Score
        anomaly_scores = (alpha * adj_loss_per_node) + (
            (1.0 - alpha) * feat_loss_per_node
        )

        is_anomaly = torch.zeros_like(anomaly_scores, dtype=torch.bool)
        if threshold is not None:
            is_anomaly = anomaly_scores > threshold

        return AnomalyDetectionResult(
            anomaly_scores=anomaly_scores,
            latent_embeddings=z,
            adj_reconstructed=adj_hat,
            feat_reconstructed=feat_hat,
            is_anomaly=is_anomaly,
        )
