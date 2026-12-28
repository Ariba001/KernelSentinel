"""OWASP API security auditor and payload entropy scanner."""

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PayloadViolation:
    """Represents a detected security violation in API payload."""

    violation_type: str
    owasp_category: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    confidence: float
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class PayloadAuditResult:
    """Result of auditing an API payload."""

    entropy: float
    is_high_entropy: bool
    violations: list[PayloadViolation] = field(default_factory=list)
    has_injection: bool = False
    has_sensitive_data: bool = False


class OWASPPayloadAuditor:
    """Audits API request/response payloads for OWASP Top 10 API violations,

    entropy anomalies, and data exfiltration patterns.
    """

    # Shannon entropy threshold for suspicious encrypted/encoded payloads
    HIGH_ENTROPY_THRESHOLD = 5.5

    # Common injection regex patterns
    SQLI_PATTERNS = [
        re.compile(
            r"(\b(UNION(\s+ALL)?|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b\s+.*\b(FROM|INTO|TABLE)\b)",
            re.IGNORECASE,
        ),
        re.compile(
            r"('|\")\s*(OR|AND)\s+('?\d+'?|\w+)\s*=\s*('?\d+'?|\w+)",
            re.IGNORECASE,
        ),
        re.compile(r"(--|#|\/\*).*$", re.MULTILINE),
        re.compile(r";\s*(DROP|DELETE|UPDATE|INSERT)\b", re.IGNORECASE),
        re.compile(r"\bWAITFOR\s+DELAY\b|\bBENCHMARK\s*\(", re.IGNORECASE),
    ]

    COMMAND_INJECTION_PATTERNS = [
        re.compile(r"[;&|`]\s*(cat|ls|whoami|id|pwd|uname|nc|bash|sh|curl|wget|rm)\b"),
        re.compile(r"\$\([^\)]+\)"),
        re.compile(r"`[^`]+`"),
        re.compile(r";\s*(\/bin\/|\/usr\/bin\/)"),
    ]

    PATH_TRAVERSAL_PATTERNS = [
        re.compile(r"\.\.\/|\.\.\\"),
        re.compile(r"%2e%2e%2f|%2e%2e\/|\.\.%2f", re.IGNORECASE),
        re.compile(r"\/etc\/(passwd|shadow|hosts)"),
        re.compile(r"c:\\windows\\system32", re.IGNORECASE),
    ]

    # Sensitive data exposure patterns (credit cards, keys, tokens)
    SENSITIVE_DATA_PATTERNS = {
        "credit_card": re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b"
        ),
        "api_key": re.compile(
            r"\b(?:api[_-]?key|access[_-]?token|auth[_-]?token)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{20,})[\"']?",
            re.IGNORECASE,
        ),
        "jwt": re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
        "private_key": re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----"),
        "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    }

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy of byte sequence.

        Returns:
            Entropy value between 0.0 (uniform) and 8.0 (completely random)
        """
        if not data:
            return 0.0

        length = len(data)
        counts = Counter(data)
        entropy = 0.0

        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    @classmethod
    def audit_payload(
        cls,
        payload: bytes | str,
        content_type: str = "application/json",
        path: str = "",
    ) -> PayloadAuditResult:
        """Audit payload for security issues.

        Args:
            payload: Raw bytes or decoded string of payload
            content_type: HTTP Content-Type header
            path: HTTP request path

        Returns:
            PayloadAuditResult with findings and violations
        """
        if isinstance(payload, str):
            payload_bytes = payload.encode("utf-8", errors="ignore")
            payload_str = payload
        else:
            payload_bytes = payload
            payload_str = payload.decode("utf-8", errors="ignore")

        entropy = cls.calculate_entropy(payload_bytes)
        is_high_entropy = (
            entropy > cls.HIGH_ENTROPY_THRESHOLD and len(payload_bytes) > 64
        )

        violations: list[PayloadViolation] = []
        has_injection = False
        has_sensitive_data = False

        # 1. Check for High Entropy (Possible covert channel / exfiltration)
        if is_high_entropy and not (
            "image/" in content_type or "octet-stream" in content_type
        ):
            violations.append(
                PayloadViolation(
                    violation_type="HIGH_ENTROPY_PAYLOAD",
                    owasp_category="API8:2023 - Security Misconfiguration",
                    severity="MEDIUM",
                    description=f"Payload exhibits unusually high entropy ({entropy:.2f}), possible encrypted/obfuscated data",
                    confidence=0.75,
                    evidence={"entropy": entropy, "length": len(payload_bytes)},
                )
            )

        # 2. Check for SQL Injection (OWASP API8)
        for pattern in cls.SQLI_PATTERNS:
            match = pattern.search(payload_str)
            if match:
                has_injection = True
                violations.append(
                    PayloadViolation(
                        violation_type="SQL_INJECTION",
                        owasp_category="API8:2023 - Security Misconfiguration",
                        severity="HIGH",
                        description="Potential SQL injection pattern detected in payload",
                        confidence=0.85,
                        evidence={"matched_pattern": match.group(0)[:100]},
                    )
                )
                break

        # 3. Check for Command Injection (OWASP API8)
        for pattern in cls.COMMAND_INJECTION_PATTERNS:
            match = pattern.search(payload_str)
            if match:
                has_injection = True
                violations.append(
                    PayloadViolation(
                        violation_type="COMMAND_INJECTION",
                        owasp_category="API8:2023 - Security Misconfiguration",
                        severity="CRITICAL",
                        description="Shell command injection characters/patterns detected",
                        confidence=0.90,
                        evidence={"matched_pattern": match.group(0)[:100]},
                    )
                )
                break

        # 4. Check for Path Traversal (OWASP API1 / API3)
        for pattern in cls.PATH_TRAVERSAL_PATTERNS:
            match = pattern.search(payload_str) or (
                path and pattern.search(path)
            )
            if match:
                has_injection = True
                violations.append(
                    PayloadViolation(
                        violation_type="PATH_TRAVERSAL",
                        owasp_category="API1:2023 - Broken Object Level Authorization",
                        severity="HIGH",
                        description="Path traversal sequences detected in request",
                        confidence=0.85,
                        evidence={"matched_pattern": match.group(0)[:100]},
                    )
                )
                break

        # 5. Check for Sensitive Data Exposure (OWASP API3)
        for data_type, pattern in cls.SENSITIVE_DATA_PATTERNS.items():
            match = pattern.search(payload_str)
            if match:
                has_sensitive_data = True
                # Redact matched sensitive info
                matched_val = match.group(0)
                redacted = (
                    matched_val[:4] + "..." + matched_val[-4:]
                    if len(matched_val) > 8
                    else "***"
                )
                violations.append(
                    PayloadViolation(
                        violation_type=f"SENSITIVE_DATA_{data_type.upper()}",
                        owasp_category="API3:2023 - Broken Object Property Level Authorization",
                        severity="HIGH" if data_type != "jwt" else "MEDIUM",
                        description=f"Exposed sensitive data pattern: {data_type}",
                        confidence=0.80,
                        evidence={"type": data_type, "redacted_match": redacted},
                    )
                )

        return PayloadAuditResult(
            entropy=entropy,
            is_high_entropy=is_high_entropy,
            violations=violations,
            has_injection=has_injection,
            has_sensitive_data=has_sensitive_data,
        )
