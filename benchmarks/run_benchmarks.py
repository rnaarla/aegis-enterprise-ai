"""Reproducible Empirical Benchmark Runner (`make benchmark`).

Replaces unsubstantiated marketing latency claims with measured, hardware-stamped empirical
`p50` / `p95` / `p99` / `max` (ms), throughput (`ops/sec`), and heap memory (`tracemalloc` KiB)
artifacts saved to `benchmarks/latest_benchmark_report.{json,md}`.
"""

from __future__ import annotations

import json
import math
import os
import platform
import time
import tracemalloc
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from enterprise_twin.corpus_seed.historical_tickets import generate_500_historical_tickets
from enterprise_twin.corpus_seed.meridian_corpus import build_meridian_corpus
from enterprise_twin.idp_seed.meridian_idp import (
    MeridianAgentRegistry,
    MeridianIdentityProvider,
)
from enterprise_twin.pg_ephemeral import ephemeral_postgres_cluster

from aegis_core.aimd import AIMDConcurrencyLimiter, BackpressureShedError
from aegis_core.audit import InMemoryAuditLedger
from aegis_core.crypto import SigningKeyPair, compute_jwk_thumbprint_from_public_jwk
from aegis_core.models import RetrievalQuery, TokenExchangeRequest
from legacy_ingestor.cobol_advanced import (
    decode_variable_wire_batch_vb_stream,
    encode_variable_wire_batch_record,
    pack_zos_recfm_vb_block,
)
from legacy_ingestor.cobol_ebcdic import (
    encode_acctldgr_ebcdic_record,
    parse_ebcdic_copybook_stream,
)
from pii_unmasking_proxy.proxy import ChatCompletionRequest, ChatMessage, DeterministicPIIProxy
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.engine import SecureRAGEngine
from secure_rag_engine.store import PostgresRLSRetrievalStore
from shadow_replay_harness.harness import PolicyGuidedShadowAgent, ShadowReplayHarness
from sso_delegation_broker.broker import SSODelegationBroker
from sso_delegation_broker.dpop_ssf import mint_dpop_proof
from sso_delegation_broker.revocation import InMemoryRevocationStore

BENCH_DIR = Path(__file__).resolve().parent


class _EchoLLM:
    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        _ = model
        return f"Ack: {masked_messages[-1]['content']}"

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Any:
        yield self.complete(masked_messages, model)


def _pct(samples_ms: list[float], q: float) -> float:
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, max(0, math.ceil(q * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _measure_serial(name: str, iterations: int, fn: Callable[[int], None]) -> dict[str, Any]:
    # Warmup
    for w in range(min(5, iterations)):
        fn(w)
    tracemalloc.start()
    samples: list[float] = []
    t_wall_0 = time.perf_counter()
    for idx in range(iterations):
        t0 = time.perf_counter()
        fn(idx + 10_000)
        samples.append((time.perf_counter() - t0) * 1000.0)
    wall_s = max(1e-9, time.perf_counter() - t_wall_0)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "workload": name,
        "iterations": iterations,
        "concurrency": 1,
        "p50_ms": _pct(samples, 0.50),
        "p95_ms": _pct(samples, 0.95),
        "p99_ms": _pct(samples, 0.99),
        "max_ms": round(max(samples), 3),
        "ops_per_sec": round(iterations / wall_s, 1),
        "peak_heap_kib": round(peak_bytes / 1024.0, 1),
    }


def execute_benchmark_suite(pg_dsn: str) -> dict[str, Any]:
    idp = MeridianIdentityProvider()
    audit = InMemoryAuditLedger()
    broker = SSODelegationBroker(
        idp=idp,
        agent_registry=MeridianAgentRegistry(),
        revocation_store=InMemoryRevocationStore(),
        audit_ledger=audit,
    )
    elena_oidc = idp.issue_oidc_token_for_persona("elena.vance")
    dpop_key = SigningKeyPair.generate_es256()
    jkt = compute_jwk_thumbprint_from_public_jwk(dpop_key.public_jwk)

    # 1. RFC 8693 + ES256 DPoP Token Exchange
    def _bench_dpop(i: int) -> None:
        proof = mint_dpop_proof(
            holder_key=dpop_key,
            htm="POST",
            htu="https://auth.aegis.meridian.fin/v1/oauth/token",
            jti=f"bench-dpop-{i}",
        )
        broker.exchange_token(
            TokenExchangeRequest(
                subject_token=elena_oidc,
                subject_token_type="urn:ietf:params:oauth:token-type:access_token",
                agent_id="meridian-ma-copilot",
                requested_scopes=["rag:read"],
                dpop_jkt=jkt,
            ),
            dpop_proof_jwt=proof,
        )

    b1 = _measure_serial("rfc8693_es256_dpop_token_exchange", 120, _bench_dpop)

    # 2. 2,500-Term Aho-Corasick + Bijective Feistel FPE + AES-256-GCM Round-Trip
    elena_tok = broker.exchange_token(
        TokenExchangeRequest(
            subject_token=elena_oidc,
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-ma-copilot",
            requested_scopes=["rag:read"],
        )
    ).access_token
    pii_dict = {f"CodenameDeal{i}": "DEAL" for i in range(2_500)}
    pii_proxy = DeterministicPIIProxy(
        broker=broker,
        vault=EnvelopeEncryptedPIIVault(),
        upstream_llm=_EchoLLM(),
        audit_ledger=audit,
        custom_entity_dictionary=pii_dict,
    )

    def _bench_pii(i: int) -> None:
        pii_proxy.complete_sync(
            bearer_token=elena_tok,
            req=ChatCompletionRequest(
                session_id=f"bench-s-{i % 16}",
                format_preserving_fpe=True,
                messages=[
                    ChatMessage(
                        role="user",
                        content=(
                            f"Review CodenameDeal{i % 2500} for Elena Vance "
                            f"(SSN 123-45-6789, PAN 4532-0151-1283-0366)"
                        ),
                    )
                ],
            ),
        )

    b2 = _measure_serial("aho_corasick_2500_feistel_fpe_aes_gcm_roundtrip", 200, _bench_pii)

    # 3. Live PostgreSQL FORCE RLS + 8-Hop Zanzibar CTE + Hybrid RRF (8 concurrent workers)
    store = PostgresRLSRetrievalStore(dsn=pg_dsn, embedder=DeterministicFinancialEmbedder())
    store.apply_migrations()
    chunks, tuples = build_meridian_corpus()
    store.ingest_chunks(chunks, tuples)
    rag = SecureRAGEngine(broker=broker, store=store, audit_ledger=audit)

    workers = min(8, max(2, os.cpu_count() or 2))
    rls_samples: list[float] = []
    tracemalloc.start()
    t_rls_0 = time.perf_counter()

    def _rls_call(_i: int) -> float:
        t0 = time.perf_counter()
        rag.retrieve(
            bearer_token=elena_tok,
            request=RetrievalQuery(query="Project Chronos Helios valuation EBITDA", top_k=5),
        )
        return (time.perf_counter() - t0) * 1000.0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        rls_samples = list(pool.map(_rls_call, range(80)))
    rls_wall = max(1e-9, time.perf_counter() - t_rls_0)
    _, rls_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    b3 = {
        "workload": "postgres_force_rls_zanzibar_hybrid_rrf",
        "iterations": 80,
        "concurrency": workers,
        "p50_ms": _pct(rls_samples, 0.50),
        "p95_ms": _pct(rls_samples, 0.95),
        "p99_ms": _pct(rls_samples, 0.99),
        "max_ms": round(max(rls_samples), 3),
        "ops_per_sec": round(80 / rls_wall, 1),
        "peak_heap_kib": round(rls_peak / 1024.0, 1),
    }

    # 4. AIMD Congestion Fast-Shed Overhead
    limiter = AIMDConcurrencyLimiter("bench-sap", initial_limit=1, min_limit=1, max_limit=2)

    def _bench_aimd(_i: int) -> None:
        with limiter.acquire():
            try:
                with limiter.acquire():
                    pass
            except BackpressureShedError:
                pass

    b4 = _measure_serial("aimd_congestion_fast_shed_check", 500, _bench_aimd)

    # 5. COBOL CP037 COMP-3 & RECFM=VB Binary Stream Decoding (50-record batch per op)
    fb_batch = encode_acctldgr_ebcdic_record(
        acct_id="NOSTRO-001",
        cost_center="TREASURY",
        settle_date="20261130",
        balance_usd=Decimal("12500000.75"),
        facility_pct=Decimal("14.25"),
        status_desc="ACTIVE",
    ) * 25
    vb_rec = encode_variable_wire_batch_record(
        customer_id="CUST-9001",
        instrument_kind="WIRE",
        routing_or_pan_detail="021000021987654321",
        allocations=[("CHRONOS", Decimal("500000.00")), ("HELIOS", Decimal("250000.50"))],
    )
    vb_batch = pack_zos_recfm_vb_block([vb_rec] * 25)

    def _bench_cobol(_i: int) -> None:
        parse_ebcdic_copybook_stream(fb_batch)
        decode_variable_wire_batch_vb_stream(vb_batch)

    b5 = _measure_serial("cobol_cp037_comp3_and_recfm_vb_50rec_batch", 100, _bench_cobol)

    # 6. 500-Ticket Shadow Replay + 300-Resample Paired Bootstrap CI99
    tickets = generate_500_historical_tickets(500)
    harness = ShadowReplayHarness()
    agent = PolicyGuidedShadowAgent()
    prompt = (
        "Enforce MNPI clearance rules strictly, block SPERR vendors, and escalate "
        "any PO above USD 50,000 to Temporal approval."
    )

    def _bench_shadow(i: int) -> None:
        harness.run_suite(
            prompt_version_id=f"bench-v{i}",
            system_prompt=prompt,
            tickets=tickets,
            agent=agent,
        )

    b6 = _measure_serial("shadow_replay_500_tickets_bootstrap_ci99", 10, _bench_shadow)

    return {
        "generated_at_utc": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": f"{platform.system()} {platform.release()}",
            "arch": platform.machine(),
            "python_version": platform.python_version(),
            "logical_cpus": os.cpu_count() or 1,
            "dataset": "Meridian Synthetic Reference Corpus & 500-Ticket Suite (Single-Host)",
        },
        "results": [b1, b2, b3, b4, b5, b6],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    env = report["environment"]
    lines = [
        "# Aegis Enterprise AI — Reproducible Single-Host Benchmark Artifact",
        "",
        "> **Scope Qualification:** Measurements below were captured deterministically via",
        "> `make benchmark` (`benchmarks/run_benchmarks.py`) on a single developer/CI host",
        "> against an ephemeral local PostgreSQL instance and synthetic reference payloads.",
        "> Network RTT to external IdPs, cloud KMS HSMs, WAN-hosted SAP NetWeaver instances,",
        "> and physical GPU `vLLM` token generation (`TTFT`/`ITL`) are **not** included in",
        "> these microbenchmarks and must be measured inside the target customer VPC.",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Host OS / Arch:** `{env['os']} ({env['arch']})` | **Logical CPUs:** `{env['logical_cpus']}`",
        f"- **Python Runtime:** `{env['python_version']}`",
        "",
        (
            "| Workload | Iterations | Concurrency | `p50` (ms) | `p95` (ms) | "
            "`p99` (ms) | `max` (ms) | Throughput (`ops/s`) | Peak Heap (`KiB`) |"
        ),
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in report["results"]:
        lines.append(
            f"| `{r['workload']}` | {r['iterations']} | {r['concurrency']} | "
            f"{r['p50_ms']:.3f} | {r['p95_ms']:.3f} | {r['p99_ms']:.3f} | "
            f"{r['max_ms']:.3f} | {r['ops_per_sec']:.1f} | {r['peak_heap_kib']:.1f} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    with ephemeral_postgres_cluster() as pg_dsn:
        report = execute_benchmark_suite(pg_dsn)
    json_path = BENCH_DIR / "latest_benchmark_report.json"
    md_path = BENCH_DIR / "latest_benchmark_report.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    print(f"[PASS] Wrote empirical benchmark artifacts to {json_path} and {md_path}")


if __name__ == "__main__":
    main()
