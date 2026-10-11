"""eBPF Telemetry Event Driver and Synthetic Simulator for testing."""

import asyncio
import random
import socket
import struct
import time
from collections.abc import AsyncGenerator, Callable
from dataclasses import dataclass
from typing import Any

from meshsentinel.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class KernelFlowEvent:
    """Represents a kernel flow event delivered via eBPF ring buffer."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    pid: int
    tg_id: int
    cgroup_id: int
    bytes_sent: int
    bytes_received: int
    srtt_us: int
    tcp_state: int
    timestamp_ns: int


class EBPFSimulator:
    """Simulates eBPF socket events for development and continuous integration testing.

    Generates realistic microservice communication patterns and attack scenarios.
    """

    def __init__(self):
        self.running = False
        self.services = [
            {"id": "api-gateway", "ip": "10.244.1.10", "cgroup": 1001},
            {"id": "auth-service", "ip": "10.244.1.11", "cgroup": 1002},
            {"id": "user-service", "ip": "10.244.1.12", "cgroup": 1003},
            {"id": "payment-service", "ip": "10.244.1.13", "cgroup": 1004},
            {"id": "order-service", "ip": "10.244.1.14", "cgroup": 1005},
            {"id": "inventory-service", "ip": "10.244.1.15", "cgroup": 1006},
            {"id": "database-proxy", "ip": "10.244.1.16", "cgroup": 1007},
        ]
        # Normal microservice communication pairs (src_idx, dst_idx)
        self.normal_topology = [
            (0, 1),  # api-gateway -> auth-service
            (0, 2),  # api-gateway -> user-service
            (0, 4),  # api-gateway -> order-service
            (4, 3),  # order-service -> payment-service
            (4, 5),  # order-service -> inventory-service
            (1, 6),  # auth-service -> database-proxy
            (2, 6),  # user-service -> database-proxy
            (3, 6),  # payment-service -> database-proxy
            (5, 6),  # inventory-service -> database-proxy
        ]

    async def stream_events(
        self,
        interval_seconds: float = 0.5,
        attack_probability: float = 0.05,
    ) -> AsyncGenerator[KernelFlowEvent, None]:
        """Stream simulated kernel flow events."""
        self.running = True
        logger.info("Started eBPF telemetry simulation stream")

        while self.running:
            await asyncio.sleep(interval_seconds)

            # Determine whether to generate normal flow or anomalous attack flow
            is_attack = random.random() < attack_probability

            if is_attack:
                # Lateral Movement / Rogue communication (e.g. user-service directly probing payment-service)
                src_svc = random.choice(
                    [self.services[2], self.services[5]]
                )  # user or inventory
                dst_svc = self.services[3]  # payment-service (unauthorized!)
                bytes_sent = random.randint(50000, 500000)  # Heavy data probe
            else:
                src_idx, dst_idx = random.choice(self.normal_topology)
                src_svc = self.services[src_idx]
                dst_svc = self.services[dst_idx]
                bytes_sent = random.randint(500, 5000)

            event = KernelFlowEvent(
                src_ip=src_svc["ip"],
                dst_ip=dst_svc["ip"],
                src_port=random.randint(30000, 65000),
                dst_port=8080 if not is_attack else 443,
                pid=random.randint(1000, 9999),
                tg_id=random.randint(1000, 9999),
                cgroup_id=src_svc["cgroup"],
                bytes_sent=bytes_sent,
                bytes_received=random.randint(200, 2000),
                srtt_us=random.randint(50, 500),
                tcp_state=1,  # ESTABLISHED
                timestamp_ns=time.time_ns(),
            )
            yield event

    def stop(self) -> None:
        """Stop event simulation."""
        self.running = False
        logger.info("Stopped eBPF telemetry simulation stream")
