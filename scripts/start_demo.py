#!/usr/bin/env python3
"""Cross-platform zero-Docker 1-command launcher for the Aegis Guided Buyer Demo.

Supports automatic local Unix-socket PostgreSQL FORCE RLS provisioning when local
PostgreSQL server binaries (`initdb`, `pg_ctl`, `createdb`) are installed, with a
transparent deterministic in-memory fallback when PostgreSQL is absent or disabled.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from contextlib import ExitStack
from typing import Any

import uvicorn
from enterprise_twin.pg_ephemeral import ephemeral_postgres_cluster
from fastapi import FastAPI
from fastapi.testclient import TestClient

from runtime_host.bootstrap import create_service_app_from_env
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.store import PostgresRLSRetrievalStore


def _default_port() -> int:
    return int(os.environ.get("PORT") or os.environ.get("AEGIS_PORT") or "8080")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.start_demo",
        description="Launch the Aegis Guided Buyer & Operating-Partner Demo (/ui).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument(
        "--port", type=int, default=_default_port(), help="Bind port (PORT, AEGIS_PORT, or 8080)."
    )
    parser.add_argument(
        "--no-ephemeral-pg",
        action="store_true",
        help="Force deterministic In-Memory Fallback mode without starting local PostgreSQL.",
    )
    parser.add_argument(
        "--smoke-check",
        action="store_true",
        help="Boot app in-process via TestClient, verify /ui and readiness, print JSON, and exit 0.",
    )
    return parser.parse_args(argv)


def _configure_storage(stack: ExitStack, *, no_ephemeral_pg: bool) -> tuple[str, str | None]:
    if no_ephemeral_pg:
        os.environ.pop("AEGIS_POSTGRES_DSN", None)
        return (
            "In-Memory Fallback",
            "Explicit --no-ephemeral-pg set; running deterministic in-memory twin store.",
        )

    if (os.environ.get("AEGIS_POSTGRES_DSN") or "").strip():
        return ("PostgreSQL FORCE RLS (Configured DSN)", None)

    try:
        dsn = stack.enter_context(ephemeral_postgres_cluster("aegis_buyer_demo"))
        PostgresRLSRetrievalStore(dsn=dsn, embedder=DeterministicFinancialEmbedder()).apply_migrations()
        os.environ["AEGIS_POSTGRES_DSN"] = dsn
        return ("PostgreSQL FORCE RLS (Ephemeral Local Cluster)", None)
    except (RuntimeError, FileNotFoundError, OSError, subprocess.CalledProcessError) as exc:
        os.environ.pop("AEGIS_POSTGRES_DSN", None)
        disclosure = (
            f"Local PostgreSQL initdb unavailable ({exc}); "
            "active mode is deterministic In-Memory Fallback."
        )
        return ("In-Memory Fallback", disclosure)


def _display_host(bind_host: str) -> str:
    return "127.0.0.1" if bind_host.startswith("0.") or bind_host == "::" else bind_host


def _load_demo_app() -> tuple[FastAPI, str]:
    target = (os.environ.get("AEGIS_SERVICE_NAME") or "demo-workbench").strip()
    os.environ["AEGIS_SERVICE_NAME"] = target
    try:
        return create_service_app_from_env(target), target
    except ValueError:
        if target != "demo-workbench":
            raise
        fallback = "admin-control-plane"
        os.environ["AEGIS_SERVICE_NAME"] = fallback
        return create_service_app_from_env(fallback), fallback


def _run_smoke_check(
    *, host: str, port: int, storage_backend: str, disclosure: str | None
) -> int:
    app, resolved_service = _load_demo_app()
    route_paths = {getattr(route, "path", "") for route in app.routes}

    with TestClient(app) as client:
        ui_resp = client.get("/ui")
        if ui_resp.status_code != 200:
            raise RuntimeError(f"Demo smoke check failed: GET /ui returned {ui_resp.status_code}")

        overview_status: int | None = None
        if "/v1/demo/overview" in route_paths:
            ov_resp = client.get("/v1/demo/overview")
            overview_status = ov_resp.status_code
            if ov_resp.status_code != 200:
                raise RuntimeError(
                    f"Demo smoke check failed: GET /v1/demo/overview returned {ov_resp.status_code}"
                )

        health_resp = client.get("/healthz")
        if health_resp.status_code != 200:
            raise RuntimeError(
                f"Demo smoke check failed: GET /healthz returned {health_resp.status_code}"
            )

    shown_host = _display_host(host)
    summary: dict[str, Any] = {
        "checks": {
            "demo_overview_http_status": overview_status,
            "healthz_http_status": health_resp.status_code,
            "ui_http_status": ui_resp.status_code,
        },
        "reset_endpoint": "POST /v1/demo/reset",
        "service": resolved_service,
        "status": "ready",
        "storage_backend": storage_backend,
        "ui_url": f"http://{shown_host}:{port}/ui",
    }
    if disclosure is not None:
        summary["disclosure"] = disclosure
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _print_banner(
    *, host: str, port: int, storage_backend: str, disclosure: str | None
) -> None:
    shown_host = _display_host(host)
    lines = [
        "=" * 74,
        "Aegis Enterprise AI - Guided Buyer & Operating-Partner Demo",
        "-" * 74,
        f"  Walkthrough UI   : http://{shown_host}:{port}/ui",
        f"  Health Probe     : http://{shown_host}:{port}/healthz",
        f"  Storage Backend  : {storage_backend}",
        "  Reset Demo State : Click 'Reset Demo State' in /ui or POST /v1/demo/reset",
    ]
    if disclosure is not None:
        lines.append(f"  Mode Disclosure  : {disclosure}")
    lines.append("=" * 74)
    print("\n".join(lines), flush=True)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    os.environ["AEGIS_DEMO_TWIN_ENABLED"] = "true"
    os.environ.setdefault("AEGIS_ENVIRONMENT", "demo")
    os.environ["AEGIS_SERVICE_NAME"] = "demo-workbench"
    os.environ["AEGIS_PORT"] = str(args.port)

    with ExitStack() as stack:
        storage_backend, disclosure = _configure_storage(
            stack, no_ephemeral_pg=bool(args.no_ephemeral_pg)
        )
        if args.smoke_check:
            return _run_smoke_check(
                host=str(args.host),
                port=int(args.port),
                storage_backend=storage_backend,
                disclosure=disclosure,
            )

        _, _resolved = _load_demo_app()
        _print_banner(
            host=str(args.host),
            port=int(args.port),
            storage_backend=storage_backend,
            disclosure=disclosure,
        )
        uvicorn.run(
            "runtime_host.bootstrap:create_service_app_from_env",
            factory=True,
            host=str(args.host),
            port=int(args.port),
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
