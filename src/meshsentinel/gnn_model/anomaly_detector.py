"""Anomaly detector with running statistics and baseline thresholding."""

from dataclasses import dataclass
from typing import Any

import numpy as np
import torch

from meshsentinel.gnn_model.tgcn_autoencoder import (
    AnomalyDetectionResult,
    TGCNAutoencoder,
)


@dataclass
class AnomalyAlert:
    """Security alert emitted when an anomaly exceeds statistical threshold."""

    service_id: str
    anomaly_score: float
    threshold: float
    mitre_tactic: str
    mitre_technique: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    confidence: float
    evidence: dict[str, Any]


class OnlineAnomalyDetector:
    """Maintains running EWMA (Exponentially Weighted Moving Average) statistics

    of normal reconstruction errors to dynamically detect statistical outliers.
    """

    def __init__(
        self,
        model: TGCNAutoencoder,
        k_factor: float = 3.0,
        ewma_alpha: float = 0.05,
        min_baseline_samples: int = 20,
    ):
        """Initialize Online Anomaly Detector.

        Args:
            model: Trained TGCNAutoencoder model
            k_factor: Number of standard deviations above mean to trigger anomaly
            ewma_alpha: Weight factor for EWMA update (0.0 < alpha <= 1.0)
            min_baseline_samples: Minimum observations before triggering alerts
        """
        self.model = model
        self.k_factor = k_factor
        self.ewma_alpha = ewma_alpha
        self.min_baseline_samples = min_baseline_samples

        self.sample_count = 0
        self.running_mean: float = 0.0
        self.running_var: float = 1e-4

    def update_baseline(self, scores: torch.Tensor) -> None:
        """Update running mean and variance using Welford's / EWMA hybrid method."""
        batch_mean = float(torch.mean(scores).item())
        batch_var = float(torch.var(scores, unbiased=False).item())

        if self.sample_count == 0:
            self.running_mean = batch_mean
            self.running_var = max(batch_var, 1e-4)
        else:
            # EWMA updates for streaming adaptation
            diff = batch_mean - self.running_mean
            self.running_mean += self.ewma_alpha * diff
            self.running_var = (
                (1.0 - self.ewma_alpha) * self.running_var
                + self.ewma_alpha * batch_var
                + self.ewma_alpha * (1.0 - self.ewma_alpha) * (diff**2)
            )

        self.sample_count += 1

    def get_dynamic_threshold(self) -> float:
        """Compute threshold = mu + k * sigma."""
        sigma = np.sqrt(max(self.running_var, 1e-6))
        return self.running_mean + (self.k_factor * sigma)

    def evaluate_graph(
        self,
        x_seq: torch.Tensor,
        edge_index: torch.Tensor,
        edge_weight: torch.Tensor | None,
        true_adj: torch.Tensor,
        node_names: list[str],
        alpha: float = 0.6,
    ) -> tuple[AnomalyDetectionResult, list[AnomalyAlert]]:
        """Evaluate current graph state and generate alerts for anomalous nodes."""
        self.model.eval()

        with torch.no_grad():
            res = self.model.compute_anomaly_score(
                x_seq=x_seq,
                edge_index=edge_index,
                edge_weight=edge_weight,
                true_adj=true_adj,
                alpha=alpha,
            )

        scores_cpu = res.anomaly_scores.cpu()
        threshold = self.get_dynamic_threshold()

        # Update baseline if we're warming up or have a stable batch
        self.update_baseline(scores_cpu)

        alerts: list[AnomalyAlert] = []

        # Only emit alerts after warmup phase
        if self.sample_count >= self.min_baseline_samples:
            res.is_anomaly = res.anomaly_scores > threshold
            for idx, score_val in enumerate(scores_cpu):
                score = float(score_val.item())
                if score > threshold:
                    service_name = (
                        node_names[idx]
                        if idx < len(node_names)
                        else f"node_{idx}"
                    )

                    # Determine severity based on standard deviation distance
                    sigma = np.sqrt(max(self.running_var, 1e-6))
                    std_distance = (score - self.running_mean) / max(
                        sigma, 1e-6
                    )

                    if std_distance > 5.0:
                        severity = "CRITICAL"
                        confidence = 0.95
                    elif std_distance > 4.0:
                        severity = "HIGH"
                        confidence = 0.85
                    else:
                        severity = "MEDIUM"
                        confidence = 0.75

                    alerts.append(
                        AnomalyAlert(
                            service_id=service_name,
                            anomaly_score=score,
                            threshold=threshold,
                            mitre_tactic="Lateral Movement / Discovery",
                            mitre_technique="T1021 / T1080",
                            severity=severity,
                            confidence=confidence,
                            evidence={
                                "reconstruction_loss": score,
                                "baseline_mean": self.running_mean,
                                "baseline_std": sigma,
                                "std_deviations_away": std_distance,
                            },
                        )
                    )

        return res, alerts
