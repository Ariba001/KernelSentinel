"""
MeshSentinel-GNN: Real-time microservice security and cryptographic anomaly engine.

A zero-trust observability platform combining eBPF kernel telemetry,
TLS fingerprinting, dynamic topology graphs, and temporal GNN autoencoders.
"""

__version__ = "0.1.0"
__author__ = "MeshSentinel Team"

from meshsentinel.core.config import Settings
from meshsentinel.core.logging import configure_logging

__all__ = ["Settings", "configure_logging", "__version__"]
