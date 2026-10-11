"""Quick validation script to verify all components import correctly."""

import sys


def validate_imports():
    """Check that all MeshSentinel modules can be imported."""
    print("[*] Validating MeshSentinel-GNN imports...\n")

    tests = [
        ("Core configuration", "from meshsentinel.core import Settings, configure_logging"),
        ("Graph engine", "from meshsentinel.graph_engine import DynamicTopologyGraph"),
        ("Crypto auditor", "from meshsentinel.crypto_auditor import JA4Fingerprinter, OWASPPayloadAuditor"),
        ("GNN model", "from meshsentinel.gnn_model import TGCNAutoencoder, OnlineAnomalyDetector"),
        ("eBPF simulator", "from meshsentinel.ebpf.driver import EBPFSimulator"),
        ("Database repository", "from meshsentinel.storage.repository import DatabaseRepository"),
        ("API application", "from meshsentinel.api.app import create_app"),
        ("WebSocket hub", "from meshsentinel.api.websocket import WebSocketHub"),
        ("Pipeline orchestrator", "from meshsentinel.pipeline import MeshSentinelPipeline"),
        ("CLI entry point", "from meshsentinel.cli import main"),
    ]

    passed = 0
    failed = 0

    for name, import_stmt in tests:
        try:
            exec(import_stmt)
            print(f"[+] {name}")
            passed += 1
        except Exception as e:
            print(f"[-] {name}: {e}")
            failed += 1

    print(f"\n{'='*60}")
    print(f"Results: {passed} passed, {failed} failed")
    print(f"{'='*60}\n")

    if failed > 0:
        print("[!] Some imports failed. Check dependencies with: pip install -e .")
        return False
    else:
        print("[+] All imports successful!")
        print("\nNext steps:")
        print("  1. Install dependencies: pip install -e .")
        print("  2. Copy .env.example to .env and configure")
        print("  3. Initialize database: meshsentinel init-db")
        print("  4. Run the engine: meshsentinel serve")
        print("  5. Run tests: pytest tests/ -v")
        return True


if __name__ == "__main__":
    success = validate_imports()
    sys.exit(0 if success else 1)
