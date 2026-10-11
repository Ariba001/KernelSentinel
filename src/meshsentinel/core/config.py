"""Application configuration using Pydantic settings."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, PostgresDsn, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """MeshSentinel configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "MeshSentinel-GNN"
    app_version: str = "0.1.0"
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # Database
    database_url: PostgresDsn = Field(
        default="postgresql://postgres:postgres@localhost:5432/meshsentinel"
    )
    database_pool_size: int = Field(default=10, ge=1, le=100)
    database_max_overflow: int = Field(default=20, ge=0, le=50)

    # eBPF Configuration
    bpf_ring_buffer_size_mb: int = Field(default=16, ge=1, le=256)
    bpf_poll_timeout_ms: int = Field(default=100, ge=10, le=5000)

    # Graph Engine
    graph_half_life_seconds: float = Field(default=300.0, gt=0)
    graph_decay_cutoff_multiplier: float = Field(default=5.0, gt=0)
    topology_update_interval_seconds: float = Field(default=5.0, gt=0)

    # T-GCN Model
    tgcn_in_features: int = Field(default=16, ge=1)
    tgcn_hidden_dim: int = Field(default=128, ge=1)
    tgcn_latent_dim: int = Field(default=64, ge=1)
    tgcn_sequence_length: int = Field(default=10, ge=1)
    tgcn_learning_rate: float = Field(default=0.001, gt=0)
    tgcn_alpha: float = Field(default=0.6, ge=0, le=1)

    # Anomaly Detection
    anomaly_threshold_k: float = Field(default=3.0, ge=1.0, le=10.0)
    anomaly_ewma_alpha: float = Field(default=0.1, gt=0, le=1)

    # API Server
    api_host: str = "0.0.0.0"
    api_port: int = Field(default=8000, ge=1, le=65535)
    api_workers: int = Field(default=1, ge=1, le=8)
    websocket_max_connections: int = Field(default=100, ge=1)

    # TLS Fingerprinting
    ja3_known_hashes_path: str | None = None
    ja4_known_hashes_path: str | None = None

    @field_validator("database_url", mode="before")
    @classmethod
    def validate_database_url(cls, v: str) -> str:
        """Ensure database URL is properly formatted."""
        if isinstance(v, str) and not v.startswith("postgresql"):
            raise ValueError("database_url must be a valid PostgreSQL connection string")
        return v


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
