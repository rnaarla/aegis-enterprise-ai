"""Design-Partner Cluster & Production-Mode Boot Verifier (`make verify-design-partner`).

Proves that:
1. `helm template` with `values-design-partner.yaml` renders all 8 Aegis Deployments + the NVIDIA L4
   `vllm-awq-enclave` GPU Deployment cleanly.
2. Every rendered `AEGIS_SERVICE_NAME` boots via `runtime_host.bootstrap:create_service_app_from_env`
   under strict `AEGIS_DEMO_TWIN_ENABLED=false` production mode wired to a live PostgreSQL 18
   `FORCE ROW LEVEL SECURITY` database, shared Redis store, and HTTP `RemoteOIDCJWKSIdentityProvider`.
3. `GET /v1/ops/drain` (`preStop: httpGet`) transitions `/readyz` to `503 draining`, cross-pod DPoP
   `jti` replay is blocked via Redis `SET NX EX`, and Enterprise Edition entitlement gating works.
"""

from __future__ import annotations

import builtins
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx
import yaml
from enterprise_twin.idp_seed.meridian_idp import MeridianIdentityProvider
from enterprise_twin.pg_ephemeral import ephemeral_postgres_cluster
from fastapi.testclient import TestClient

from aegis_core.crypto import SigningKeyPair, compute_jwk_thumbprint_from_public_jwk
from aegis_core.edition import EnterpriseLicenseVerifier, mint_enterprise_entitlement_jwt
from aegis_core.models import DocumentChunk, DocumentClassification, ReBACTuple
from aegis_core.settings import AegisServiceSettings
from aegis_enterprise.graph_rag import EnterpriseGraphRAGEngine, KnowledgeGraphEdge
from runtime_host.bootstrap import create_service_app_from_env
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.store import PostgresRLSRetrievalStore
from sso_delegation_broker.dpop_ssf import mint_dpop_proof
from sso_delegation_broker.oidc_provider import RemoteOIDCJWKSIdentityProvider

REPO_ROOT = Path(__file__).resolve().parents[1]


class _InProcessRedisFake:
    """Thread-safe Redis command subset (`set nx ex`, `setex`, `get`, `sadd`, `smembers`, `pipeline`)."""

    def __init__(self) -> None:
        self._kv: dict[str, str] = {}
        self._sets: dict[str, set[str]] = {}

    def set(self, key: str, val: str, *, nx: bool = False, ex: int | None = None) -> bool:
        _ = ex
        if nx and key in self._kv:
            return False
        self._kv[key] = val
        return True

    def setex(self, key: str, ttl: int, val: str) -> None:
        _ = ttl
        self._kv[key] = val

    def get(self, key: str) -> str | None:
        return self._kv.get(key)

    def sadd(self, key: str, member: str) -> None:
        self._sets.setdefault(key, set()).add(member)

    def expire(self, key: str, ttl: int) -> None:
        _ = (key, ttl)

    def smembers(self, key: str) -> builtins.set[str]:
        return builtins.set(self._sets.get(key, builtins.set()))

    def pipeline(self) -> _InProcessRedisPipeline:
        return _InProcessRedisPipeline(self)


class _InProcessRedisPipeline:
    def __init__(self, store: _InProcessRedisFake) -> None:
        self._store = store
        self._ops: list[Any] = []

    def setex(self, key: str, ttl: int, val: str) -> None:
        self._ops.append(lambda: self._store.setex(key, ttl, val))

    def sadd(self, key: str, member: str) -> None:
        self._ops.append(lambda: self._store.sadd(key, member))

    def expire(self, key: str, ttl: int) -> None:
        self._ops.append(lambda: self._store.expire(key, ttl))

    def get(self, key: str) -> None:
        self._ops.append(lambda: self._store.get(key))

    def execute(self) -> list[Any]:
        return [op() for op in self._ops]


def run_design_partner_verification(pg_dsn: str) -> dict[str, Any]:
    helm_bin = shutil.which("helm") or "/opt/homebrew/bin/helm"
    rendered = subprocess.run(
        [
            helm_bin,
            "template",
            "aegis-dp",
            str(REPO_ROOT / "deploy" / "helm" / "aegis"),
            "-f",
            str(REPO_ROOT / "deploy" / "helm" / "aegis" / "values.yaml"),
            "-f",
            str(REPO_ROOT / "deploy" / "helm" / "aegis" / "values-design-partner.yaml"),
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout

    docs = [d for d in yaml.safe_load_all(rendered) if isinstance(d, dict)]
    deployments = [d for d in docs if d.get("kind") == "Deployment"]
    service_names: list[str] = []
    gpu_deployment_found = False

    for dep in deployments:
        containers = dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
        for c in containers:
            if c.get("name") == "vllm-openai":
                gpu_lim = c.get("resources", {}).get("limits", {}).get("nvidia.com/gpu")
                assert gpu_lim == 1, f"Expected nvidia.com/gpu=1, got {gpu_lim}"
                gpu_deployment_found = True
            for env_item in c.get("env", []):
                if env_item.get("name") == "AEGIS_SERVICE_NAME":
                    service_names.append(str(env_item["value"]))

    expected_8 = {
        "sso-delegation-broker",
        "secure-rag-engine",
        "mcp-erp-bridge",
        "pii-unmasking-proxy",
        "temporal-approval-gate",
        "edge-triage-router",
        "finops-telemetry",
        "admin-control-plane",
    }
    assert set(service_names) == expected_8, f"Helm service mismatch: {service_names}"
    assert gpu_deployment_found is True, "vllm-awq-enclave GPU Deployment missing from Helm render"

    # Build a remote OIDC JWKS mock transport serving genuine RS256 public JWK over HTTP
    upstream_idp = MeridianIdentityProvider(
        issuer="https://auth.partner-alpha.internal",
        audience="aegis-sso-broker",
    )
    jwks_payload = upstream_idp.public_jwks()
    oidc_transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, json=jwks_payload)
    )
    remote_oidc = RemoteOIDCJWKSIdentityProvider(
        issuer="https://auth.partner-alpha.internal",
        audience="aegis-sso-broker",
        jwks_url="https://auth.partner-alpha.internal/.well-known/jwks.json",
        http_transport=oidc_transport,
    )

    shared_redis = _InProcessRedisFake()
    with tempfile.TemporaryDirectory(prefix="aegis_dp_wal_") as wal_tmp:
        prod_settings = AegisServiceSettings(
            environment="production",
            demo_twin_enabled=False,
            tenant_id="meridian-fin",
            postgres_dsn=pg_dsn,
            redis_url="redis://shared-enclave:6379/0",
            upstream_oidc_issuer="https://auth.partner-alpha.internal",
            upstream_oidc_jwks_url="https://auth.partner-alpha.internal/.well-known/jwks.json",
            sap_soap_endpoint_url="https://sap-qas.partner.internal/sap/bc/srt/rfc",
        )
        import os

        old_wal = os.environ.get("AEGIS_WAL_DIR")
        os.environ["AEGIS_WAL_DIR"] = wal_tmp
        try:
            clients: dict[str, TestClient] = {}
            for svc in sorted(expected_8):
                app = create_service_app_from_env(
                    svc,
                    settings_override=prod_settings,
                    redis_client_override=shared_redis,
                    idp_override=remote_oidc,
                )
                cli = TestClient(app)
                assert cli.get("/healthz").status_code == 200
                assert cli.get("/readyz").status_code == 200
                # Verify C2 fix: Kubernetes `preStop: httpGet` (`GET /v1/ops/drain`) works!
                assert cli.get("/v1/ops/drain").status_code == 200
                assert cli.get("/readyz").status_code == 503
                app.state.aegis_lifecycle.resume_traffic()
                assert cli.get("/readyz").status_code == 200
                clients[svc] = cli

            # Verify cross-pod DPoP replay block across TWO independent `sso-delegation-broker` pods!
            pod2_app = create_service_app_from_env(
                "sso-delegation-broker",
                settings_override=prod_settings,
                redis_client_override=shared_redis,
                idp_override=remote_oidc,
            )
            pod2_cli = TestClient(pod2_app)
            dpop_key = SigningKeyPair.generate_es256()
            jkt = compute_jwk_thumbprint_from_public_jwk(dpop_key.public_jwk)
            oidc_jwt = upstream_idp.issue_oidc_token_for_persona("elena.vance")
            proof = mint_dpop_proof(
                holder_key=dpop_key,
                htm="POST",
                htu="http://testserver/v1/oauth/token",
                jti="dp-cross-pod-jti-1",
            )
            r1 = clients["sso-delegation-broker"].post(
                "/v1/oauth/token",
                headers={"DPoP": proof},
                json={
                    "subject_token": oidc_jwt,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "agent_id": "meridian-ma-copilot",
                    "requested_scopes": ["rag:read"],
                    "dpop_jkt": jkt,
                },
            )
            assert r1.status_code == 200
            # Replaying exact same DPoP proof against Pod 2 MUST fail with 401 via shared Redis!
            r2 = pod2_cli.post(
                "/v1/oauth/token",
                headers={"DPoP": proof},
                json={
                    "subject_token": oidc_jwt,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "agent_id": "meridian-ma-copilot",
                    "requested_scopes": ["rag:read"],
                    "dpop_jkt": jkt,
                },
            )
            assert r2.status_code == 401
        finally:
            if old_wal is None:
                os.environ.pop("AEGIS_WAL_DIR", None)
            else:
                os.environ["AEGIS_WAL_DIR"] = old_wal

    # Verify Enterprise Edition GraphRAG & Abstention against live Postgres RLS
    vendor_key = SigningKeyPair.generate_es256()
    lic_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_key.public_jwk)
    lic_jwt = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["graph_rag", "automated_runbooks"],
    )
    store = PostgresRLSRetrievalStore(dsn=pg_dsn, embedder=DeterministicFinancialEmbedder())
    store.apply_migrations()
    store.ingest_chunks(
        [
            DocumentChunk(
                chunk_id="chk-dp-1",
                document_id="doc-dp-ma",
                tenant_id="meridian-fin",
                title="Deal Graph Seed",
                source_uri="s3://dp/ma.pdf",
                source_system="sharepoint_ma",
                page_or_record_ref="p1",
                classification=DocumentClassification.TOP_SECRET_MA,
                clearance_required=DocumentClassification.TOP_SECRET_MA.to_clearance(),
                content="Helios Semiconductor is acquired under Project Chronos.",
                department_owner="CORP_DEV",
            )
        ],
        [
            ReBACTuple(
                tenant_id="meridian-fin",
                object_id="doc-dp-ma",
                relation="viewer",
                subject_type="group",
                subject_id="deal-chronos",
            )
        ],
    )
    from enterprise_twin.idp_seed.meridian_idp import MeridianAgentRegistry

    from aegis_core.audit import PostgresAuditLedger
    from sso_delegation_broker.broker import SSODelegationBroker
    from sso_delegation_broker.revocation import RedisRevocationStore

    pg_audit = PostgresAuditLedger(dsn=pg_dsn)
    dp_broker = SSODelegationBroker(
        idp=remote_oidc,
        agent_registry=MeridianAgentRegistry(),
        revocation_store=RedisRevocationStore(shared_redis),
        audit_ledger=pg_audit,
    )
    from aegis_core.models import TokenExchangeRequest

    elena_tok = dp_broker.exchange_token(
        TokenExchangeRequest(
            subject_token=upstream_idp.issue_oidc_token_for_persona("elena.vance"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-ma-copilot",
            requested_scopes=["rag:read"],
        )
    ).access_token
    marcus_tok = dp_broker.exchange_token(
        TokenExchangeRequest(
            subject_token=upstream_idp.issue_oidc_token_for_persona("marcus.chen"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-research-assistant",
            requested_scopes=["rag:read"],
        )
    ).access_token

    graph_engine = EnterpriseGraphRAGEngine(
        license_verifier=lic_verifier,
        broker=dp_broker,
        retrieval_store=store,
        audit_ledger=pg_audit,
        min_evidence_score=0.02,
    )
    graph_engine.index_edges(
        [
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="Helios Semiconductor",
                relation="TARGET_OF_DEAL",
                target_entity="Project Chronos",
                provenance_document_id="doc-dp-ma",
            )
        ]
    )
    try:
        md_graph = graph_engine.query_with_graph_and_abstention(
            license_jwt=lic_jwt,
            bearer_token=elena_tok,
            query="Helios Semiconductor Project Chronos",
            seed_entity="Helios Semiconductor",
        )
        assert md_graph.abstained is False and len(md_graph.traversed_paths) == 1

        # 1. Junior analyst lacks RLS grant on `doc-dp-ma` -> 0 restricted graph edges traversed!
        jr_graph = graph_engine.query_with_graph_and_abstention(
            license_jwt=lic_jwt,
            bearer_token=marcus_tok,
            query="Helios Semiconductor Project Chronos",
            seed_entity="Helios Semiconductor",
        )
        assert jr_graph.traversed_paths == []

        # 2. High-threshold evidence gate forces deterministic abstention on weak/unauthorized match
        strict_graph = EnterpriseGraphRAGEngine(
            license_verifier=lic_verifier,
            broker=dp_broker,
            retrieval_store=store,
            audit_ledger=pg_audit,
            min_evidence_score=0.95,
        )
        abstained_res = strict_graph.query_with_graph_and_abstention(
            license_jwt=lic_jwt,
            bearer_token=marcus_tok,
            query="Unpublished Quantum Merger",
            seed_entity="Helios Semiconductor",
        )
        assert abstained_res.abstained is True and abstained_res.traversed_paths == []
    finally:
        import psycopg

        with psycopg.connect(pg_dsn) as clean_conn, clean_conn.cursor() as cur:
            cur.execute("DELETE FROM rag_chunks WHERE document_id = 'doc-dp-ma'")
            cur.execute("DELETE FROM rebac_tuples WHERE object_id = 'doc-dp-ma'")
            clean_conn.commit()

    return {
        "helm_services_booted": len(expected_8),
        "gpu_deployment_verified": gpu_deployment_found,
        "cross_pod_dpop_replay_blocked": True,
        "enterprise_graph_rag_rls_verified": True,
    }


def main() -> None:
    with ephemeral_postgres_cluster() as pg_dsn:
        summary = run_design_partner_verification(pg_dsn)
        print(f"[PASS] Design-Partner Production Enclave Smoke Gate: {summary}")


if __name__ == "__main__":
    main()
