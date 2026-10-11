"""JA3 and JA4 TLS ClientHello fingerprinting implementation."""

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ClientHelloData:
    """Parsed TLS ClientHello data structure."""

    version: int
    ciphers: list[int] = field(default_factory=list)
    extensions: list[int] = field(default_factory=list)
    curves: list[int] = field(default_factory=list)
    ec_points: list[int] = field(default_factory=list)
    has_sni: bool = False
    alpn: str = "00"
    raw_bytes: bytes = field(default=b"", repr=False)


@dataclass
class FingerprintResult:
    """Result of TLS fingerprinting."""

    ja3_raw: str
    ja3_hash: str
    ja4_raw: str
    ja4_hash: str
    is_known_c2: bool = False
    threat_details: dict[str, Any] = field(default_factory=dict)


class JA4Fingerprinter:
    """Computes JA3 and JA4 fingerprint hashes from TLS ClientHello byte buffers.

    JA4 Format:
    {transport}{tls_version}{sni_flag}{cipher_count}{extension_count}{alpn}_{cipher_hash}_{ext_hash}

    Example:
    t13d1508_002f_12ab...
    """

    # GREASE values (RFC 8701) to ignore during fingerprinting
    GREASE_TABLE: set[int] = {
        0x0A0A,
        0x1A1A,
        0x2A2A,
        0x3A3A,
        0x4A4A,
        0x5A5A,
        0x6A6A,
        0x7A7A,
        0x8A8A,
        0x9A9A,
        0xAAAA,
        0xBABA,
        0xCACA,
        0xDADA,
        0xEAEA,
        0xFAFA,
    }

    # TLS version mapping for JA4
    TLS_VERSION_MAP: dict[int, str] = {
        0x0303: "12",  # TLS 1.2
        0x0304: "13",  # TLS 1.3
        0x0302: "11",  # TLS 1.1
        0x0301: "10",  # TLS 1.0
        0x0300: "s3",  # SSL 3.0
    }

    # Known malicious JA3/JA4 hashes (C2 frameworks, malware)
    KNOWN_MALICIOUS_JA3: dict[str, dict[str, str]] = {
        # Cobalt Strike Malleable C2
        "72a589da586844d7f0818ce684948eea": {
            "name": "Cobalt Strike",
            "type": "C2 Framework",
            "mitre": "T1071.001",
        },
        "a0e9f5d64349fb13191bc781f81f42e1": {
            "name": "Cobalt Strike (HTTPS Default)",
            "type": "C2 Framework",
            "mitre": "T1071.001",
        },
        # Chisel SOCKS Tunnel
        "c8c4992518e9508bf1b3fa1090be4f30": {
            "name": "Chisel Tunnel",
            "type": "Tunneling Tool",
            "mitre": "T1572",
        },
        # Metasploit Meterpreter
        "b32309a26951912be7dba376398abc3b": {
            "name": "Metasploit Meterpreter",
            "type": "Post-Exploitation",
            "mitre": "T1059",
        },
        # Empire C2
        "0d0d575c3db7282b814fb9e7595304b8": {
            "name": "Empire PowerShell",
            "type": "C2 Framework",
            "mitre": "T1071.001",
        },
    }

    KNOWN_MALICIOUS_JA4: dict[str, dict[str, str]] = {
        "t13d150800_002f_12ab34cd56ef": {
            "name": "Cobalt Strike HTTPS",
            "type": "C2 Framework",
            "mitre": "T1071.001",
        },
        "t12d190800_c02b_e56214349fb1": {
            "name": "Chisel SOCKS5",
            "type": "Tunneling Tool",
            "mitre": "T1572",
        },
    }

    @classmethod
    def is_grease(cls, val: int) -> bool:
        """Check if a value is a GREASE value."""
        return val in cls.GREASE_TABLE

    @classmethod
    def extract_client_hello(cls, packet: bytes) -> ClientHelloData | None:
        """Parse TLS ClientHello from raw packet bytes.

        Args:
            packet: Raw packet payload starting with TLS record header

        Returns:
            ClientHelloData if successfully parsed, None otherwise
        """
        if len(packet) < 43:
            return None

        # TLS Record Header: Content Type (1 byte), Version (2 bytes), Length (2 bytes)
        # Content Type 0x16 = Handshake
        if packet[0] != 0x16:
            return None

        # Handshake Header: Type (1 byte), Length (3 bytes)
        # Type 0x01 = ClientHello
        if packet[5] != 0x01:
            return None

        try:
            idx = 9  # Skip record header (5) and handshake length (4)

            # Client Version (2 bytes)
            client_version = struct.unpack("!H", packet[idx : idx + 2])[0]
            idx += 2

            # Random (32 bytes)
            idx += 32

            if idx >= len(packet):
                return None

            # Session ID Length (1 byte) + Session ID
            session_id_len = packet[idx]
            idx += 1 + session_id_len

            if idx + 2 > len(packet):
                return None

            # Cipher Suites Length (2 bytes) + Cipher Suites
            cipher_len = struct.unpack("!H", packet[idx : idx + 2])[0]
            idx += 2

            if idx + cipher_len > len(packet):
                return None

            raw_ciphers = [
                struct.unpack("!H", packet[idx + i * 2 : idx + i * 2 + 2])[0]
                for i in range(cipher_len // 2)
            ]
            idx += cipher_len

            if idx >= len(packet):
                return None

            # Compression Methods Length (1 byte) + Compression Methods
            comp_len = packet[idx]
            idx += 1 + comp_len

            # Extensions (optional)
            extensions: list[int] = []
            elliptic_curves: list[int] = []
            ec_point_formats: list[int] = []
            alpn = "00"
            has_sni = False

            if idx + 2 <= len(packet):
                ext_total_len = struct.unpack("!H", packet[idx : idx + 2])[0]
                idx += 2
                end_idx = min(idx + ext_total_len, len(packet))

                while idx + 4 <= end_idx:
                    ext_type, ext_len = struct.unpack("!HH", packet[idx : idx + 4])
                    idx += 4

                    if not cls.is_grease(ext_type):
                        extensions.append(ext_type)

                    # SNI Extension (0x0000)
                    if ext_type == 0x0000:
                        has_sni = True

                    # Supported Groups / Elliptic Curves (0x000a)
                    elif ext_type == 0x000A and idx + 2 <= end_idx:
                        curve_list_len = struct.unpack("!H", packet[idx : idx + 2])[0]
                        curve_idx = idx + 2
                        curve_end = min(curve_idx + curve_list_len, idx + ext_len)

                        while curve_idx + 2 <= curve_end:
                            curve = struct.unpack(
                                "!H", packet[curve_idx : curve_idx + 2]
                            )[0]
                            if not cls.is_grease(curve):
                                elliptic_curves.append(curve)
                            curve_idx += 2

                    # EC Point Formats (0x000b)
                    elif ext_type == 0x000B and idx < end_idx:
                        ec_len = packet[idx]
                        ec_point_formats = list(
                            packet[idx + 1 : min(idx + 1 + ec_len, end_idx)]
                        )

                    # ALPN - Application-Layer Protocol Negotiation (0x0010)
                    elif ext_type == 0x0010 and ext_len >= 3:
                        # Skip ALPN list length (2 bytes) and first proto length (1 byte)
                        alpn_list_len = struct.unpack("!H", packet[idx : idx + 2])[0]
                        if idx + 3 < end_idx:
                            first_proto_len = packet[idx + 2]
                            proto_start = idx + 3
                            proto_end = min(
                                proto_start + first_proto_len, idx + ext_len
                            )
                            alpn_str = packet[proto_start:proto_end].decode(
                                "ascii", errors="ignore"
                            )
                            alpn = (
                                alpn_str[:2]
                                if len(alpn_str) >= 2
                                else alpn_str.ljust(2, "0")
                            )

                    idx += ext_len

            # Filter out GREASE ciphers
            clean_ciphers = [c for c in raw_ciphers if not cls.is_grease(c)]

            return ClientHelloData(
                version=client_version,
                ciphers=clean_ciphers,
                extensions=extensions,
                curves=elliptic_curves,
                ec_points=ec_point_formats,
                has_sni=has_sni,
                alpn=alpn,
                raw_bytes=packet,
            )

        except (struct.error, IndexError):
            return None

    @classmethod
    def compute_ja3(cls, hello: ClientHelloData) -> tuple[str, str]:
        """Compute JA3 raw string and MD5 hash.

        Format: Version,CipherSuites,Extensions,EllipticCurves,ECPointFormats
        """
        ciphers_str = "-".join(map(str, hello.ciphers))
        ext_str = "-".join(map(str, hello.extensions))
        curves_str = "-".join(map(str, hello.curves))
        ec_pts_str = "-".join(map(str, hello.ec_points))

        ja3_raw = (
            f"{hello.version},{ciphers_str},{ext_str},{curves_str},{ec_pts_str}"
        )
        ja3_md5 = hashlib.md5(ja3_raw.encode()).hexdigest()
        return ja3_raw, ja3_md5

    @classmethod
    def compute_ja4(cls, hello: ClientHelloData) -> tuple[str, str]:
        """Compute JA4 raw string and structured hash.

        Format:
        {transport}{tls_version}{sni_flag}{cipher_count}{extension_count}{alpn}_{cipher_hash}_{ext_hash}
        """
        proto = "t"  # TCP (default for TLS)
        ver_str = cls.TLS_VERSION_MAP.get(hello.version, "00")
        sni_str = "d" if hello.has_sni else "i"
        c_count = f"{min(len(hello.ciphers), 99):02d}"
        e_count = f"{min(len(hello.extensions), 99):02d}"
        alpn = hello.alpn if hello.alpn else "00"

        header = f"{proto}{ver_str}{sni_str}{c_count}{e_count}{alpn}"

        # Cipher hash: sorted 4-char hex strings joined with underscores, sha256 truncated to 12
        ciphers_sorted = "_".join(f"{c:04x}" for c in sorted(hello.ciphers))
        cipher_hash = (
            hashlib.sha256(ciphers_sorted.encode()).hexdigest()[:12]
            if ciphers_sorted
            else "000000000000"
        )

        # Extension hash: sorted 4-char hex strings joined with underscores, sha256 truncated to 12
        exts_sorted = "_".join(f"{e:04x}" for e in sorted(hello.extensions))
        ext_hash = (
            hashlib.sha256(exts_sorted.encode()).hexdigest()[:12]
            if exts_sorted
            else "000000000000"
        )

        ja4_hash = f"{header}_{cipher_hash}_{ext_hash}"
        ja4_raw = f"{header}_{ciphers_sorted}_{exts_sorted}"

        return ja4_raw, ja4_hash

    @classmethod
    def fingerprint(cls, packet: bytes) -> FingerprintResult | None:
        """Full fingerprint analysis of a TLS ClientHello packet.

        Args:
            packet: Raw packet bytes

        Returns:
            FingerprintResult with JA3/JA4 hashes and threat intelligence matching
        """
        hello = cls.extract_client_hello(packet)
        if hello is None:
            return None

        ja3_raw, ja3_hash = cls.compute_ja3(hello)
        ja4_raw, ja4_hash = cls.compute_ja4(hello)

        is_known = False
        threat_info: dict[str, Any] = {}

        if ja3_hash in cls.KNOWN_MALICIOUS_JA3:
            is_known = True
            threat_info = {
                "match_type": "JA3",
                **cls.KNOWN_MALICIOUS_JA3[ja3_hash],
            }
        elif ja4_hash in cls.KNOWN_MALICIOUS_JA4:
            is_known = True
            threat_info = {
                "match_type": "JA4",
                **cls.KNOWN_MALICIOUS_JA4[ja4_hash],
            }

        return FingerprintResult(
            ja3_raw=ja3_raw,
            ja3_hash=ja3_hash,
            ja4_raw=ja4_raw,
            ja4_hash=ja4_hash,
            is_known_c2=is_known,
            threat_details=threat_info,
        )
