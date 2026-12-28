"""Command-line interface entry point for MeshSentinel-GNN.

Provides CLI commands for running the detection engine, API server, and utilities.
"""

import asyncio
import contextlib
import sys
from pathlib import Path

import uvicorn

from meshsentinel.api.app import create_app
from meshsentinel.core.config import get_settings
from meshsentinel.core.logging import configure_logging, get_logger
from meshsentinel.pipeline import MeshSentinelPipeline

logger = get_logger(__name__)


def _print_banner() -> None:
    """Print ASCII banner."""
    banner = r"""
    ╔═══════════════════════════════════════════════════════════════╗
    ║  __  __           _      ____             _   _            _  ║
    ║ |  \/  | ___  ___| |__  / ___|  ___ _ __ | |_(_)_ __   ___| | ║
    ║ | |\/| |/ _ \/ __| '_ \ \___ \ / _ \ '_ \| __| | '_ \ / _ \ | ║
    ║ | |  | |  __/\__ \ | | | ___) |  __/ | | | |_| | | | |  __/ | ║
    ║ |_|  |_|\___||___/_| |_||____/ \___|_| |_|\__|_|_| |_|\___|_| ║
    ║                                                                 ║
    ║         Real-time Microservice Security Anomaly Detection      ║
    ║              eBPF · T-GCN · JA4 · MITRE ATT&CK                 ║
    ╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


async def _run_combined_server() -> None:
    """Run both the pipeline and API server in a single process."""
    settings = get_settings()
    configure_logging(log_level=settings.log_level)

    _print_banner()
    logger.info(
        "Starting MeshSentinel-GNN combined server",
        version=settings.app_version,
        api_port=settings.api_port,
    )

    # Create FastAPI app
    app = create_app()

    # Extract state components after lifespan starts
    config = uvicorn.Config(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level=settings.log_level.lower(),
        access_log=False,
    )
    server = uvicorn.Server(config)

    async def run_pipeline() -> None:
        # Wait for FastAPI to initialize (lifespan context)
        await asyncio.sleep(2.0)

        # Access app.state after lifespan has initialized it
        topology = getattr(app.state, "topology", None)
        ws_hub = getattr(app.state, "ws_hub", None)
        db = getattr(app.state, "db", None)

        if not topology or not ws_hub:
            logger.error("Failed to initialize app.state components")
            return

        pipeline = MeshSentinelPipeline(
            topology=topology,
            ws_hub=ws_hub,
            settings=settings,
            db=db,
        )
        await pipeline.run()

    # Run both concurrently; when either one ends, stop the other
    pipeline_task = asyncio.create_task(run_pipeline())

    def stop_server(_: asyncio.Task) -> None:
        server.should_exit = True

    pipeline_task.add_done_callback(stop_server)
    try:
        await server.serve()
    finally:
        pipeline_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await pipeline_task


def cmd_serve() -> None:
    """Run the full detection engine: eBPF telemetry + GNN inference + API server."""
    try:
        asyncio.run(_run_combined_server())
    except KeyboardInterrupt:
        print("\nShutdown complete.")
        sys.exit(0)


def cmd_api_only() -> None:
    """Run only the API server (no pipeline, for testing)."""
    settings = get_settings()
    configure_logging(log_level=settings.log_level)

    _print_banner()
    logger.info("Starting API server (pipeline disabled)", port=settings.api_port)

    app = create_app()
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level=settings.log_level.lower(),
    )


def cmd_init_db() -> None:
    """Initialize the PostgreSQL database schema."""
    import asyncio

    from meshsentinel.storage.repository import DatabaseRepository

    settings = get_settings()
    configure_logging(log_level=settings.log_level)

    schema_path = Path(__file__).parent / "storage" / "schema.sql"
    if not schema_path.exists():
        print(f"❌ Schema file not found: {schema_path}")
        sys.exit(1)

    async def _init() -> None:
        db = DatabaseRepository(str(settings.database_url))
        try:
            await db.connect()
            if not db.pool:
                print("❌ Could not connect to PostgreSQL. Check DATABASE_URL.")
                sys.exit(1)
            await db.init_schema(schema_path)
            print(f"✅ Database schema initialized from {schema_path}")
        except Exception as exc:
            print(f"❌ Database initialization failed: {exc}")
            sys.exit(1)
        finally:
            await db.close()

    asyncio.run(_init())


def cmd_version() -> None:
    """Print version information."""
    settings = get_settings()
    print(f"MeshSentinel-GNN v{settings.app_version}")
    print(f"Python: {sys.version.split()[0]}")


def main() -> None:
    """Main CLI dispatcher."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="meshsentinel",
        description="MeshSentinel-GNN: Real-time microservice security anomaly detection",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # serve (default)
    subparsers.add_parser(
        "serve",
        help="Run the full detection engine (eBPF telemetry + GNN + API)",
    )

    # api-only
    subparsers.add_parser(
        "api-only",
        help="Run only the API server (no pipeline)",
    )

    # init-db
    subparsers.add_parser(
        "init-db",
        help="Initialize the PostgreSQL database schema",
    )

    # version
    subparsers.add_parser("version", help="Print version information")

    args = parser.parse_args()

    if args.command == "serve" or args.command is None:
        cmd_serve()
    elif args.command == "api-only":
        cmd_api_only()
    elif args.command == "init-db":
        cmd_init_db()
    elif args.command == "version":
        cmd_version()
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
