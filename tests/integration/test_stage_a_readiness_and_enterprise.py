"""Integration tests for Stage A Commercial & Technical Readiness (`C1`-`C5`, Open-Core, VPC)."""

from __future__ import annotations

import json
import struct
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from enterprise_twin.corpus_seed.historical_tickets import generate_500_historical_tickets
from enterprise_twin.idp_seed.meridian_idp import (
    MeridianAgentRegistry,
    MeridianIdentityProvider,
)
from fastapi.testclient import TestClient
from scripts.verify_design_partner_vpc import run_design_partner_verification

from admin_control_plane.portal_api import ControlPlaneService
from aegis_core.audit import InMemoryAuditLedger
from aegis_core.crypto import SigningKeyPair
from aegis_core.edition import (
    EditionTier,
    EnterpriseLicenseRequiredError,
    EnterpriseLicenseVerifier,
    mint_enterprise_entitlement_jwt,
)
from aegis_core.http_middleware import install_aegis_http_layer
from aegis_core.models import DocumentClassification, TokenExchangeRequest
from aegis_core.settings import AegisServiceSettings
from aegis_core.telemetry import AegisTelemetry
from aegis_enterprise.automated_runbooks import AutomatedRunbookExecutor
from finops_telemetry.engine import FinOpsTelemetryEngine
from legacy_ingestor.pipeline import LegacyIngestionPipeline
from pii_unmasking_proxy.proxy import ChatCompletionRequest, ChatMessage, DeterministicPIIProxy
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault
from runtime_host.bootstrap import create_service_app_from_env
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.store import PostgresRLSRetrievalStore
from shadow_replay_harness.harness import ShadowReplayHarness
from sso_delegation_broker.broker import SSODelegationBroker
from sso_delegation_broker.oidc_provider import (
    RemoteOIDCJWKSIdentityProvider,
    RemoteOIDCVerificationError,
)
from sso_delegation_broker.revocation import InMemoryRevocationStore
from temporal_approval_gate.wal_repository import WalApprovalRepository

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]


class _SplitFPEStreamLLM:
    """Echoes masked FPE PAN back across hostile 5-char SSE token boundaries."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        _ = model
        return f"Charged card {masked_messages[-1]['content']} successfully."

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        full = self.complete(masked_messages, model)
        for idx in range(0, len(full), 5):
            yield full[idx : idx + 5]


def _make_minimal_gray_png(width: int = 40, height: int = 16) -> bytes:
    """Construct a valid uncompressed grayscale PNG byte stream using stdlib `zlib`."""
    raw_rows = b"".join(b"\x00" + (b"\xff" * width) for _ in range(height))

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    idat = zlib.compress(raw_rows)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _build_embedded_image_only_pdf(width: int = 40, height: int = 16) -> bytes:
    """Build a valid PDF-1.4 containing ZERO text operators and an embedded `/Subtype /Image` XObject."""
    raw_gray = b"\xff" * (width * height)
    img_stream = zlib.compress(raw_gray)
    content_ops = b"q 100 0 0 40 50 700 cm /Im0 Do Q"

    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>"
        ),
        (
            f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} "
            f"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode "
            f"/Length {len(img_stream)} >>\nstream\n".encode("ascii")
            + img_stream
            + b"\nendstream"
        ),
        f"<< /Length {len(content_ops)} >>\nstream\n".encode("ascii") + content_ops + b"\nendstream",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{i} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def test_c1_c2_c5_design_partner_cluster_boot_drain_and_license_hygiene(pg_rls_dsn: str) -> None:
    """Verify 8/8 Helm services boot in `production` mode, `GET /v1/ops/drain` works, & C5 files exist."""
    summary = run_design_partner_verification(pg_rls_dsn)
    assert summary["helm_services_booted"] == 8
    assert summary["gpu_deployment_verified"] is True
    assert summary["cross_pod_dpop_replay_blocked"] is True

    # Verify fail-fast when production mode lacks Postgres or Redis DSNs
    with pytest.raises(RuntimeError, match="AEGIS_POSTGRES_DSN"):
        create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=AegisServiceSettings(demo_twin_enabled=False, postgres_dsn=None),
        )
    with pytest.raises(RuntimeError, match="AEGIS_REDIS_URL"):
        create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=AegisServiceSettings(
                demo_twin_enabled=False, postgres_dsn=pg_rls_dsn, redis_url=None
            ),
        )
    with pytest.raises(RuntimeError, match="AEGIS_UPSTREAM_OIDC_ISSUER"):
        create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=AegisServiceSettings(
                demo_twin_enabled=False,
                postgres_dsn=pg_rls_dsn,
                redis_url="redis://localhost:6379/0",
            ),
        )
    with pytest.raises(ValueError, match="Unknown AEGIS_SERVICE_NAME"):
        create_service_app_from_env("nonexistent-service")

    # Exercise default demo-mode fallbacks (`secure-rag` & `pii-proxy` without external PG/vLLM)
    demo_broker_app = create_service_app_from_env(
        "sso-broker", settings_override=AegisServiceSettings(demo_twin_enabled=True)
    )
    assert TestClient(demo_broker_app).get("/healthz").status_code == 200

    demo_rag_cli = TestClient(
        create_service_app_from_env(
            "secure-rag", settings_override=AegisServiceSettings(demo_twin_enabled=True)
        )
    )
    assert demo_rag_cli.get("/healthz").status_code == 200
    demo_pii_cli = TestClient(
        create_service_app_from_env(
            "pii-proxy", settings_override=AegisServiceSettings(demo_twin_enabled=True)
        )
    )
    assert demo_pii_cli.get("/healthz").status_code == 200

    # Verify C5: Full 202-line Apache 2.0 LICENSE (with Section 3 Patent Grant) + lockfiles
    license_txt = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "3. Grant of Patent License." in license_txt
    assert len(license_txt.splitlines()) >= 190
    assert (REPO_ROOT / "NOTICE").exists()
    assert (REPO_ROOT / "enterprise" / "LICENSE.ENTERPRISE").exists()
    assert (REPO_ROOT / "requirements.lock").exists()
    assert (REPO_ROOT / "apps" / "admin_portal" / "package-lock.json").exists()


def test_c4_bounded_otel_ring_otlp_export_and_persistent_wal_states(tmp_path: Path) -> None:
    """Verify bounded `O(1)` OTel span ring eviction, OTLP HTTP export, and WAL persistence."""
    exported_batches: list[dict[str, Any]] = []

    def _otlp_handler(req: httpx.Request) -> httpx.Response:
        exported_batches.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"partialSuccess": {}})

    tel = AegisTelemetry(
        "ring-test",
        max_spans=16,
        otlp_http_endpoint="http://otel-collector.internal:4318/v1/traces",
        http_transport=httpx.MockTransport(_otlp_handler),
    )
    for idx in range(25):
        with tel.span(f"op.{idx}", {"idx": idx}):
            pass

    assert len(tel.finished_spans()) == 16
    assert tel.collector.evicted_span_count == 9
    assert len(exported_batches) == 25
    assert "resourceSpans" in tel.export_otlp_snapshot()

    # Verify persistent WebAuthn passkeys in WalApprovalRepository survive restart
    wal_path = tmp_path / "approval.sqlite3"
    repo1 = WalApprovalRepository(wal_path)
    repo1.upsert_passkey("elena.vance", b"-----BEGIN PUBLIC KEY-----\ntest\n")
    repo2 = WalApprovalRepository(wal_path)
    assert repo2.get_passkey("elena.vance") == b"-----BEGIN PUBLIC KEY-----\ntest\n"

    # Verify ControlPlaneService prompt promotions survive pod restart via SQLite WAL
    idp = MeridianIdentityProvider()
    audit = InMemoryAuditLedger()
    broker = SSODelegationBroker(
        idp=idp,
        agent_registry=MeridianAgentRegistry(),
        revocation_store=InMemoryRevocationStore(),
        audit_ledger=audit,
    )
    admin_tok = broker.exchange_token(
        TokenExchangeRequest(
            subject_token=idp.issue_oidc_token_for_persona("david.kim"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-admin-console",
            requested_scopes=["admin:control_plane", "admin:prompts:write", "admin:traces:read"],
        )
    ).access_token
    cp_db = tmp_path / "cp.sqlite3"
    cp1 = ControlPlaneService(
        broker=broker,
        replay_harness=ShadowReplayHarness(),
        golden_tickets=generate_500_historical_tickets(30),
        finops_engine=FinOpsTelemetryEngine(),
        telemetry=tel,
        audit_ledger=audit,
        db_path=cp_db,
    )
    draft = cp1.create_prompt_draft(
        bearer_token=admin_tok,
        system_prompt=(
            "Enforce MNPI clearance strictly, block SPERR=X vendors, "
            "and route any PO above USD 50,000 to Temporal approval."
        ),
    )
    cp1.promote_prompt_version(bearer_token=admin_tok, version_id=draft.version_id)

    cp2 = ControlPlaneService(
        broker=broker,
        replay_harness=ShadowReplayHarness(),
        golden_tickets=generate_500_historical_tickets(30),
        finops_engine=FinOpsTelemetryEngine(),
        telemetry=tel,
        audit_ledger=audit,
        db_path=cp_db,
    )
    assert cp2.canary_status().baseline_version_id == draft.version_id


def test_bijective_post_flight_fpe_pan_unmasking_sync_and_sse_and_embedded_pdf(
    pg_rls_dsn: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify FPE PANs are masked pre-LLM and bijectively restored post-LLM in sync & SSE modes."""
    idp = MeridianIdentityProvider()
    audit = InMemoryAuditLedger()
    broker = SSODelegationBroker(
        idp=idp,
        agent_registry=MeridianAgentRegistry(),
        revocation_store=InMemoryRevocationStore(),
        audit_ledger=audit,
    )
    tok = broker.exchange_token(
        TokenExchangeRequest(
            subject_token=idp.issue_oidc_token_for_persona("elena.vance"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-ma-copilot",
            requested_scopes=["rag:read"],
        )
    ).access_token

    proxy = DeterministicPIIProxy(
        broker=broker,
        vault=EnvelopeEncryptedPIIVault(),
        upstream_llm=_SplitFPEStreamLLM(),
        audit_ledger=audit,
    )
    raw_card = "4532-0151-1283-0366"
    from pii_unmasking_proxy.fpe_and_automaton import FeistelNumericFPE

    fpe_direct = FeistelNumericFPE(b"0123456789abcdef0123456789abcdef")
    masked_direct = fpe_direct.mask_credit_card_luhn_preserving(raw_card, session_id="s1")
    assert fpe_direct.unmask_credit_card_luhn_preserving(masked_direct, session_id="s1") == "4532015112830366"
    with pytest.raises(ValueError, match="16-digit"):
        fpe_direct.unmask_credit_card_luhn_preserving("1234", session_id="s1")

    sync_out = proxy.complete_sync(
        bearer_token=tok,
        req=ChatCompletionRequest(
            session_id="sess-fpe-bijective",
            format_preserving_fpe=True,
            messages=[ChatMessage(role="user", content=f"Pay vendor with {raw_card}")],
        ),
    )
    assert raw_card in sync_out["choices"][0]["message"]["content"]

    sse_frames = list(
        proxy.stream_sse(
            bearer_token=tok,
            req=ChatCompletionRequest(
                session_id="sess-fpe-sse",
                format_preserving_fpe=True,
                stream=True,
                messages=[ChatMessage(role="user", content=f"Pay vendor with {raw_card}")],
            ),
        )
    )
    assembled = ""
    for line in sse_frames:
        for subline in line.splitlines():
            if subline.startswith("data: ") and subline != "data: [DONE]":
                assembled += json.loads(subline.removeprefix("data: "))["choices"][0]["delta"]["content"]
    assert raw_card in assembled

    # Verify embedded image-only scanned PDF triggers automatic `tesseract_embedded_ocr`
    import legacy_ingestor.pdf_layout_ocr as ocr_mod

    monkeypatch.setattr(ocr_mod, "run_tesseract_ocr", lambda _p, **_kw: "SCANNED ESCROW LEDGER 991")
    store = PostgresRLSRetrievalStore(dsn=pg_rls_dsn, embedder=DeterministicFinancialEmbedder())
    store.apply_migrations()
    ingestor = LegacyIngestionPipeline(retrieval_store=store, audit_ledger=audit)
    scanned_pdf = _build_embedded_image_only_pdf()
    extracted = ingestor.ingest_pdf_document(
        tenant_id="meridian-fin",
        document_id="doc-scanned-only",
        title="Scanned Wire Slip",
        source_uri="s3://scans/slip.pdf",
        pdf_bytes=scanned_pdf,
        classification=DocumentClassification.INTERNAL,
        department_owner="FINANCE_OPS",
        viewer_groups=["all-employees"],
    )
    assert len(extracted) == 1
    assert "SCANNED ESCROW LEDGER 991" in extracted[0].content
    assert "method=tesseract_embedded_ocr" in extracted[0].page_or_record_ref
    assert len(_make_minimal_gray_png()) > 32


def test_remote_oidc_jwks_rotation_and_open_core_entitlement_and_runbooks() -> None:
    """Verify RemoteOIDCJWKSIdentityProvider key rollover + Open-Core license gating & runbooks."""
    idp1 = MeridianIdentityProvider(issuer="https://okta.partner.internal", audience="aegis-broker")
    idp2 = MeridianIdentityProvider(issuer="https://okta.partner.internal", audience="aegis-broker")
    current_jwks = idp1.public_jwks()

    remote_provider = RemoteOIDCJWKSIdentityProvider(
        issuer="https://okta.partner.internal",
        audience="aegis-broker",
        jwks_url="https://okta.partner.internal/oauth2/v1/keys",
        http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=current_jwks)),
    )
    p1 = remote_provider.verify_subject_token(
        idp1.issue_oidc_token_for_persona("elena.vance"),
        "urn:ietf:params:oauth:token-type:access_token",
    )
    assert p1.subject_id == "elena.vance"

    # Upstream IdP rotates RS256 key (`kid` miss triggers automatic single-flight JWKS refresh!)
    current_jwks["keys"] = idp2.public_jwks()["keys"]
    p2 = remote_provider.verify_subject_token(
        idp2.issue_oidc_token_for_persona("david.kim"),
        "urn:ietf:params:oauth:token-type:access_token",
    )
    assert p2.subject_id == "david.kim"

    with pytest.raises(RemoteOIDCVerificationError):
        remote_provider.verify_subject_token("x", "urn:ietf:params:oauth:token-type:saml2")
    with pytest.raises(RemoteOIDCVerificationError, match="Malformed"):
        remote_provider.verify_subject_token("not.a.jwt", "urn:ietf:params:oauth:token-type:access_token")

    # Unknown kid after refresh & network error paths
    idp3 = MeridianIdentityProvider(issuer="https://okta.partner.internal", audience="aegis-broker")
    with pytest.raises(RemoteOIDCVerificationError, match="Unknown upstream OIDC signing key"):
        remote_provider.verify_subject_token(
            idp3.issue_oidc_token_for_persona("elena.vance"),
            "urn:ietf:params:oauth:token-type:access_token",
        )
    expired_oidc = idp2.issue_oidc_token_for_persona("elena.vance", now_epoch=1_600_000_000, ttl_seconds=10)
    with pytest.raises(RemoteOIDCVerificationError, match="verification failed"):
        remote_provider.verify_subject_token(
            expired_oidc, "urn:ietf:params:oauth:token-type:access_token"
        )
    failing_oidc = RemoteOIDCJWKSIdentityProvider(
        issuer="https://okta.partner.internal",
        audience="aegis-broker",
        jwks_url="https://okta.partner.internal/down",
        http_transport=httpx.MockTransport(lambda _r: httpx.Response(503)),
    )
    with pytest.raises(RemoteOIDCVerificationError, match="Failed fetching"):
        failing_oidc.verify_subject_token(
            idp2.issue_oidc_token_for_persona("elena.vance"),
            "urn:ietf:params:oauth:token-type:access_token",
        )

    # Open-Core Edition Gating: Community vs Enterprise
    community_guard = EnterpriseLicenseVerifier(vendor_public_jwk=None)
    assert community_guard.tier == EditionTier.COMMUNITY
    with pytest.raises(EnterpriseLicenseRequiredError) as exc_402:
        community_guard.require_feature(None, feature="graph_rag", tenant_id="meridian-fin")
    assert exc_402.value.status_code == 402

    vendor_key = SigningKeyPair.generate_es256()
    ent_guard = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_key.public_jwk)
    assert ent_guard.tier == EditionTier.ENTERPRISE

    wrong_tenant_lic = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="other-corp",
        features=["automated_runbooks"],
    )
    with pytest.raises(EnterpriseLicenseRequiredError) as exc_403:
        ent_guard.require_feature(
            wrong_tenant_lic, feature="automated_runbooks", tenant_id="meridian-fin"
        )
    assert exc_403.value.status_code == 403

    expired_lic = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["automated_runbooks"],
        now_epoch=1_700_000_000,
        ttl_days=1,
    )
    with pytest.raises(EnterpriseLicenseRequiredError, match="expired"):
        ent_guard.require_feature(
            expired_lic,
            feature="automated_runbooks",
            tenant_id="meridian-fin",
            now_epoch=1_800_000_000,
        )

    valid_lic = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["automated_runbooks"],
    )
    audit = InMemoryAuditLedger()
    local_idp = MeridianIdentityProvider()
    broker = SSODelegationBroker(
        idp=local_idp,
        agent_registry=MeridianAgentRegistry(),
        revocation_store=InMemoryRevocationStore(),
        audit_ledger=audit,
    )
    admin_tok = broker.exchange_token(
        TokenExchangeRequest(
            subject_token=local_idp.issue_oidc_token_for_persona("david.kim"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-admin-console",
            requested_scopes=["admin:control_plane"],
        )
    ).access_token

    executor = AutomatedRunbookExecutor(
        license_verifier=ent_guard, broker=broker, audit_ledger=audit
    )
    rb1 = executor.execute_zero_downtime_key_rollover(
        license_jwt=valid_lic, bearer_token=admin_tok
    )
    assert rb1.succeeded is True

    rb2 = executor.execute_compromised_agent_quarantine(
        license_jwt=valid_lic,
        bearer_token=admin_tok,
        target_agent_id="meridian-ma-copilot",
        incident_id="INC-2026-901",
    )
    assert rb2.succeeded is True

    # Test HTTP 402 exception handler on FastAPI + RB-03 VPC GameDay probe
    from fastapi import FastAPI

    probe_app = FastAPI()
    install_aegis_http_layer(probe_app, service_name="probe-svc")

    @probe_app.post("/v1/protected")
    def _prot() -> dict[str, str]:
        raise EnterpriseLicenseRequiredError("graph_rag", "License required")

    with TestClient(probe_app) as tc:
        assert tc.post("/v1/protected", json={}).status_code == 402

    edge_tc = TestClient(create_service_app_from_env("edge-triage-router"))

    def _sync_bridge(req: httpx.Request) -> httpx.Response:
        r = edge_tc.request(req.method, req.url.path, content=req.content)
        return httpx.Response(r.status_code, text=r.text)

    sync_client = httpx.Client(transport=httpx.MockTransport(_sync_bridge), base_url="http://edge")
    rb3 = executor.execute_vpc_gameday_probes(
        license_jwt=valid_lic,
        bearer_token=admin_tok,
        protected_routes_by_service={"edge-triage-router": (sync_client, "POST", "/v1/triage")},
    )
    assert rb3.all_invariants_passed is True
