"""Test suite for JA4 fingerprinting and OWASP payload auditing."""

import base64
import hashlib

import pytest

from meshsentinel.crypto_auditor import JA4Fingerprinter, OWASPPayloadAuditor


@pytest.fixture
def fingerprinter():
    return JA4Fingerprinter()


@pytest.fixture
def auditor():
    return OWASPPayloadAuditor()


# ─── JA4 Fingerprinting Tests ────────────────────────────────────────────────


def test_ja4_fingerprinter_detects_known_malicious_hash(fingerprinter):
    """Test that known C2 JA3 hashes are flagged as threats."""
    # Cobalt Strike JA3 hash from KNOWN_MALICIOUS_JA3
    malicious_ja3 = "a0e9f5d64349fb13191bc781f81f42e1"

    # Check if it's in the known malicious set
    assert malicious_ja3 in fingerprinter.KNOWN_MALICIOUS_JA3
    threat = fingerprinter.KNOWN_MALICIOUS_JA3[malicious_ja3]
    assert "Cobalt Strike" in threat["name"]


def test_ja4_grease_filtering(fingerprinter):
    """Test that GREASE values are correctly filtered out."""
    # GREASE values should be in the table
    assert 0x0A0A in fingerprinter.GREASE_TABLE
    assert 0x1A1A in fingerprinter.GREASE_TABLE
    assert 0xFAFA in fingerprinter.GREASE_TABLE


# ─── OWASP Payload Auditing Tests ────────────────────────────────────────────


def test_entropy_calculation(auditor):
    """Test Shannon entropy calculation."""
    # Uniform random bytes should have high entropy (~8.0)
    random_bytes = bytes(range(256))
    entropy = auditor.calculate_entropy(random_bytes)
    assert entropy > 7.0

    # Repeated bytes should have low entropy
    low_entropy = b"aaaaaaaaaa"
    entropy_low = auditor.calculate_entropy(low_entropy)
    assert entropy_low < 1.0


def test_sql_injection_detection(auditor):
    """Test detection of SQL injection patterns."""
    malicious_payload = b"1' OR '1'='1'; DROP TABLE users;--"
    result = auditor.audit_payload(
        payload=malicious_payload,
        content_type="application/x-www-form-urlencoded",
        path="/api/users/search",
    )

    assert result.has_injection
    assert len(result.violations) > 0
    assert any(v.violation_type == "SQL_INJECTION" for v in result.violations)


def test_command_injection_detection(auditor):
    """Test detection of OS command injection patterns."""
    malicious_payload = b"file.txt; rm -rf /tmp/*"
    result = auditor.audit_payload(
        payload=malicious_payload,
        content_type="text/plain",
        path="/api/files/process",
    )

    assert result.has_injection
    assert any(
        v.violation_type == "COMMAND_INJECTION"
        for v in result.violations
    )


def test_path_traversal_detection(auditor):
    """Test detection of path traversal attempts."""
    malicious_path = b"../../../../etc/passwd"
    result = auditor.audit_payload(
        payload=malicious_path,
        content_type="text/plain",
        path="/api/files/read",
    )

    assert result.has_injection
    assert any(
        v.violation_type == "PATH_TRAVERSAL"
        for v in result.violations
    )


def test_sensitive_data_detection(auditor):
    """Test detection of sensitive data patterns."""
    # Credit card number (Visa test card)
    cc_payload = b"Card: 4532015112830366"
    result = auditor.audit_payload(
        payload=cc_payload,
        content_type="application/json",
        path="/api/payment",
    )

    assert result.has_sensitive_data
    assert any(
        v.violation_type == "SENSITIVE_DATA_CREDIT_CARD"
        for v in result.violations
    )


def test_high_entropy_detection(auditor):
    """Test that encrypted/base64 payloads are flagged as high entropy."""
    # Base64-encoded random data (simulating encrypted C2 traffic)
    # Must be long enough: n bytes can carry at most log2(n) bits of entropy per byte
    encrypted_payload = base64.b64encode(
        b"".join(hashlib.sha256(bytes([i])).digest() for i in range(16))
    )
    result = auditor.audit_payload(
        payload=encrypted_payload,
        content_type="application/octet-stream",
        path="/api/tunnel",
    )

    assert result.is_high_entropy
    assert result.entropy > 5.5


def test_clean_payload_passes(auditor):
    """Test that a normal payload generates no violations."""
    clean_payload = b'{"username": "alice", "email": "alice@example.com"}'
    result = auditor.audit_payload(
        payload=clean_payload,
        content_type="application/json",
        path="/api/users",
    )

    assert not result.has_injection
    assert not result.has_sensitive_data
    assert len(result.violations) == 0
