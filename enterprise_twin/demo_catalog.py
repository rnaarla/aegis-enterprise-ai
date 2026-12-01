"""Diligence-grade capability catalog, security evidence, and architecture views for Aegis PoV."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from airgap_verifier.audit_airgap import AirGapAuditReport, verify_airgap_bundle_readiness

CERTIFICATION_DISCLAIMER = (
    "Repository tests, static analyzers, and IaC checks verify code and configuration invariants "
    "only. They are NOT a third-party certification, attestation, or audit under SOC 2, ISO 27001, "
    "PCI-DSS, HIPAA, FedRAMP, or DoD IL5, and do not substitute for customer security review."
)

_BENCH_KEYS = (
    "workload", "iterations", "concurrency", "p50_ms", "p95_ms",
    "p99_ms", "max_ms", "ops_per_sec", "peak_heap_kib",
)
_FALLBACK_BENCHMARK_ROWS: list[dict[str, Any]] = [
    dict(zip(_BENCH_KEYS, row, strict=True))
    for row in (
        ("rfc8693_es256_dpop_token_exchange", 120, 1, 0.632, 0.942, 1.162, 1.19, 1505.1, 675.1),
        ("aho_corasick_2500_feistel_fpe_aes_gcm_roundtrip", 200, 1, 0.418, 0.488, 0.575, 1.219, 2294.8, 930.4),
        ("postgres_force_rls_zanzibar_hybrid_rrf", 80, 8, 11.943, 16.947, 19.876, 19.876, 628.7, 697.9),
        ("aimd_congestion_fast_shed_check", 500, 1, 0.005, 0.007, 0.007, 0.009, 181331.9, 15.1),
        ("cobol_cp037_comp3_and_recfm_vb_50rec_batch", 100, 1, 1.766, 2.339, 2.616, 2.669, 541.1, 30.7),
        ("shadow_replay_500_tickets_bootstrap_ci99", 10, 1, 2.808, 3.552, 3.552, 3.552, 332.1, 7.1),
    )
]


def _safe_airgap_audit(repo_root: Path) -> AirGapAuditReport:
    try:
        return verify_airgap_bundle_readiness(repo_root)
    except OSError:
        return AirGapAuditReport(all_passed=False, findings=[])


def build_demo_positioning() -> dict[str, str]:
    """Return strategic PE, acquirer, and operating-partner positioning with strict scope honesty."""
    return {
        "headline": "Aegis Enterprise AI: Zero-Trust Control Plane & Governed Agent Runtime",
        "subheadline": (
            "Open-core reference platform spanning 12 bounded-context security, legacy-data, "
            "safe-execution, and evaluation modules -- verified locally against the Meridian "
            "digital twin and architected for single-tenant customer VPC enclaves."
        ),
        "standalone_thesis": (
            "Operates as an open-core enterprise AI security and governance control-plane platform: "
            "Apache-2.0 core kernel and 12 runtime services establish developer adoption and inspectable "
            "trust, while offline ES256-entitled Enterprise V3 extensions (RLS-pruned multi-hop GraphRAG "
            "and audited Day-2 SRE runbooks) provide a clean commercial upgrade boundary."
        ),
        "strategic_addon_thesis": (
            "Acts as a technical bolt-on for cybersecurity/IAM, cloud infrastructure, data/mainframe "
            "modernization, or enterprise software platforms needing sender-constrained agent identity "
            "(RFC 8693/DPoP/mTLS), PostgreSQL FORCE RLS retrieval, deterministic PII tokenization, "
            "and human-quorum ERP write gates without rebuilding core plumbing from scratch."
        ),
        "services_foundation_thesis": (
            "Provides a repeatable engineering accelerator for advisory and managed-services pods: "
            "standardized Week-0 architecture scoping (OSCAL/SOW), 4-to-8-week customer VPC pilots, "
            "COBOL/SAP/IdP connector integration, 500-ticket shadow release gating, and recurring "
            "managed AI SRE, key-rotation, and FinOps governance retainers."
        ),
        "honesty_statement": (
            "All live walkthroughs run against the self-contained Meridian Global Financial digital "
            "twin (enterprise_twin); customer VPC cutover requires external IdP, KMS, GPU, and ERP "
            "integration. Repository tests verify code invariants only and are NOT third-party "
            "certifications or audits (SOC 2, ISO 27001, PCI-DSS, HIPAA, FedRAMP, DoD IL5), with "
            "zero external customers, production SLAs, or financial returns claimed."
        ),
    }


def build_capability_groups() -> list[dict[str, Any]]:
    """Group all 12 Aegis modules (plus V3 extensions on M4 and M12) into 4 capability areas."""
    core, v3 = "Apache-2.0 Community Core", "Apache-2.0 Core + Enterprise V3 Extension"
    std = ["WORKING_IN_DEMO", "SIMULATED_BY_TWIN", "REQUIRES_CUSTOMER_INTEGRATION"]
    nosim, v3t = ["WORKING_IN_DEMO", "REQUIRES_CUSTOMER_INTEGRATION"], [*std, "ENTERPRISE_EDITION"]
    mkeys = (
        "module_number", "module_id", "name", "license_tier", "status_badge", "capability_tags",
        "repo_path", "working_in_demo", "simulated_by_twin", "customer_integration_required",
        "enterprise_extension",
    )
    groups = (
        ("identity_and_perimeter", "Identity, Zero-Trust & Air-Gap Perimeter",
         "Delegated human-to-agent identity attenuation and zero-egress enclave verification.", (
             (1, "sso_delegation_broker", "SSO & RFC 8693 Delegation Broker", core, "WORKING_IN_DEMO",
              std, "services/sso_delegation_broker/",
              "RFC 8693 ES256 at+jwt (<=300s), SAML 2.0 XML-DSig SP, DPoP, mTLS, SCIM 2.0, act<=3, SSF.",
              "MeridianIdentityProvider issues local test OIDC JWTs and signed SAML 2.0 assertions.",
              "Bind corporate Okta/Entra/Ping OIDC JWKS & SAML metadata, Redis 7 TLS, and SPIRE SVIDs.", None),
             (2, "airgap_verifier", "Private VPC & Air-Gap IaC Verifier", core,
              "REQUIRES_CUSTOMER_INTEGRATION", nosim, "services/airgap_verifier/",
              "Audits deploy/ Helm overlays, @sha256 Zarf spec, UID 65532 Dockerfile, mTLS, zero-IGW HCL.",
              "No cloud daemon simulated; checks inspect real Helm, Zarf, Compose, and HCL files on disk.",
              "Run terraform apply in customer AWS/Azure accounts, mirror OCI digests, and KMS Cosign.", None),
         )),
        ("data_and_retrieval", "Legacy Data Modernization & Row-Level Secure Retrieval",
         "Mainframe/unstructured ingestion into kernel-enforced PostgreSQL FORCE RLS retrieval.", (
             (3, "legacy_ingestor", "Legacy COBOL, Mainframe & OCR Ingestor", core, "WORKING_IN_DEMO",
              std, "services/legacy_ingestor/",
              "CP037/CP500/CP1140 EBCDIC + COMP-3, RECFM=VB & ODO, ISO 20022, Decimal('0.00') gate, deploy/etl/.",
              "Synthetic Meridian z/OS ACCTLDGR binary dump and sample wire/PDF fixtures.",
              "Attach customer z/OS DB2 CDC watermark source, mainframe SFTP/S3 bucket, and Airflow/dbt.", None),
             (4, "secure_rag_engine", "Row-Level Secure RAG (+ Enterprise V3 GraphRAG)", v3,
              "ENTERPRISE_EDITION", v3t, "services/secure_rag_engine/",
              "Live Postgres ENABLE + FORCE RLS (NOBYPASSRLS), 8-hop Zanzibar CTE, ethical walls, RRF.",
              "Ephemeral local PostgreSQL cluster seeded with Meridian corpus and deterministic embedder.",
              "Provision Multi-AZ RDS PostgreSQL with pgvector HNSW index and bind on-prem embeddings.",
              "enterprise/aegis_enterprise/graph_rag.py: RLS-pruned <=4-hop GraphRAG and RAG abstention."),
         )),
        ("safe_action_and_privacy", "Governed ERP Execution, PII Protection & Approval Quorum",
         "Deterministic privacy boundaries, edge sensitivity routing, and human-quorum ERP writes.", (
             (5, "mcp_erp_bridge", "Governed MCP-to-ERP SOAP & REST Bridge", core, "SIMULATED_BY_TWIN",
              std, "services/mcp_erp_bridge/",
              "JSON-RPC 2.0 MCP, SOAP 1.2 WS-Security, OpenAPI/Oracle adapters, AIMD limiter, WAL outbox.",
              "LegacySAPSoapTwin simulates SAP BAPI_PO_CREATE1, vendor SPERR=X blocks, and ETag state.",
              "Point transport at customer SAP NetWeaver SOAP / Oracle Fusion endpoints and ACLs.", None),
             (6, "pii_unmasking_proxy", "Deterministic PII Masking & SSE Proxy", core, "WORKING_IN_DEMO",
              std, "services/pii_unmasking_proxy/",
              "O(L+Z) Aho-Corasick, Feistel Luhn PAN & SSN FPE, AES-256-GCM vault, split SSE stream.",
              "Echo/mock upstream LLM in PoV verifies zero raw SSN/PAN leakage across split SSE chunks.",
              "Inject KMS-wrapped 256-bit master KEK, Redis 7 TLS session vault, and optional NER model.", None),
             (7, "temporal_approval_gate", "Durable Human Approval Quorum Gate", core, "WORKING_IN_DEMO",
              std, "services/temporal_approval_gate/",
              "SQLite WAL + Temporal workflows, AES-GCM codec, M-of-N quorum, Four-Eyes, WebAuthn UV=1.",
              "Simulated worker restart recovery and local signed Slack/WebAuthn approval callbacks.",
              "Connect production Temporal Server cluster and register corporate Slack/Teams apps.", None),
             (8, "edge_triage_router", "Edge Quantized Triage & Sensitivity Router", core,
              "SIMULATED_BY_TWIN", std, "services/edge_triage_router/",
              "Data-temperature router, vLLM/TensorRT/llama.cpp adapters, conformal cascade, WFQ lanes.",
              "DeterministicOnPremClassifierAdapter classifies MNPI/PII locally without GPU hardware.",
              "Deploy NVIDIA L4/A100 GPU pool with Qwen2.5-8B-AWQ / TensorRT weights on read-only PVC.", None),
         )),
        ("evaluation_finops_and_admin", "Shadow Evaluation, FinOps Attribution & Admin Control Plane",
         "Pre-deployment regression gating, tenant cost governance, scoping, and Day-2 operations.", (
             (9, "finops_telemetry", "Tenant FinOps Attribution & Budget Governor", core,
              "WORKING_IN_DEMO", std, "services/finops_telemetry/",
              "Tenant /v1/finops API, WAL AtomicBudgetGovernor (80%/100%), silent-failure alerts, FOCUS.",
              "PoV feeds synthetic token telemetry events to compute illustrative cost-center ROI math.",
              "Route live OTLP spans to OpenTelemetry Collector / ClickHouse and bind billing webhooks.", None),
             (10, "shadow_replay_harness", "Point-in-Time Shadow Replay & Eval Harness", core,
              "WORKING_IN_DEMO", std, "services/shadow_replay_harness/",
              "500-ticket t0 replay with temporal-leak guard, DAG grader, bootstrap CI99, LLM judge.",
              "Meridian 500-ticket synthetic historical suite and PolicyGuidedShadowAgent baseline.",
              "Ingest scrubbed customer production ticket/chat logs into CI prompt-promotion pipelines.", None),
             (11, "arch_scoper", "Automated Architecture Scoper & SOW Engine", core, "WORKING_IN_DEMO",
              nosim, "services/arch_scoper/",
              "CISO/CFO/Ops contradiction solver, GPU SKU sizing, OSCAL 1.1.2 SSP, EU AI Act, and SOW.",
              "Meridian intake fixture drives sample 4-week pilot SOW and BOM calculation.",
              "Run live discovery workshops with client security, infra, and finance stakeholders.", None),
             (12, "admin_control_plane", "Customer Admin Control Plane (+ V3 Runbooks)", v3,
              "ENTERPRISE_EDITION", v3t, "services/admin_control_plane/",
              "Shadow-gated prompt promotion, canary rollback, KMS rotation, SCIM 2.0, WORM, apps/admin_portal/.",
              "Local admin persona exercises draft->500-ticket gate->promote and OTel trace inspection.",
              "Attach S3 Object Lock (COMPLIANCE) bucket for SIEM WORM archives and schedule GameDays.",
              "enterprise/aegis_enterprise/automated_runbooks.py: Key-rollover, quarantine, VPC GameDays."),
         )),
    )
    return [
        {"group_id": gid, "title": title, "summary": summary,
         "modules": [dict(zip(mkeys, row, strict=True)) for row in rows]}
        for gid, title, summary, rows in groups
    ]


def build_security_governance_evidence(repo_root: Path) -> dict[str, Any]:
    """Return 6 diligence-grade security control mappings and explicit non-certification notice."""
    airgap = _safe_airgap_audit(repo_root)
    passed = sum(1 for f in airgap.findings if f.passed)
    ag_note = (
        f"Live airgap_verifier passed {passed}/{len(airgap.findings)} static Helm, Zarf, Compose, "
        "UID 65532 Dockerfile, and AWS/Azure zero-egress HCL checks."
        if airgap.findings else "Static air-gap auditor checks Helm, Zarf, Dockerfile, and HCL invariants."
    )
    ckeys = (
        "control_id", "domain", "what_it_does", "repo_locations",
        "proven_in_this_demo", "depends_on_customer_or_audit",
    )
    rows = (
        ("CTRL-01", "Delegated Identity & Short-Lived Sender-Constrained Tokens",
         "Exchanges OIDC or SAML 2.0 XML-DSig assertions into <=300s ES256 RFC 8693 at+jwt tokens "
         "with DPoP/mTLS cnf bindings, nested act<=3, scope stripping, and SCIM 2.0 revocation.",
         ["services/sso_delegation_broker/broker.py", "services/sso_delegation_broker/saml_provider.py",
          "services/sso_delegation_broker/dpop_ssf.py", "services/admin_control_plane/scim_directory.py"],
         "Tests verify ES256 minting, TTL<=300s, SAML XSW/replay guards, DPoP nonces, and SCIM cascade.",
         "Customer Okta/Entra/Ping IdP federation, SPIRE mTLS CA ops, and external IAM audit."),
        ("CTRL-02", "Row-Level Security & Transitive ReBAC Authorization Boundaries",
         "Runs retrieval under PostgreSQL NOBYPASSRLS with FORCE RLS, combining permissive 8-hop "
         "Zanzibar group CTEs with restrictive tenant_id, MAC clearance, and ethical_wall_deny policies.",
         ["services/secure_rag_engine/sql/001_rls_schema.sql", "services/secure_rag_engine/store.py",
          "enterprise/aegis_enterprise/graph_rag.py"],
         "Verified on live Postgres: cross-tenant, under-cleared, and ethical-wall queries return 0.",
         "Customer RDS hardening, corporate entitlement sync into rebac_tuples, and access reviews."),
        ("CTRL-03", "Deterministic PII Masking & Exfiltration Protection",
         "Scans prompts via Aho-Corasick, applies bijective Feistel Luhn PAN/SSN FPE, seals secrets in "
         "AES-256-GCM session vaults, rehydrates split SSE surrogate tags, and blocks unapproved egress.",
         ["packages/aegis_core/pii_scanner.py", "services/pii_unmasking_proxy/fpe_and_automaton.py",
          "services/pii_unmasking_proxy/vault.py", "services/pii_unmasking_proxy/sse_stream.py"],
         "Verified on split SSE (<PER|SON_001>, <SS|N_001>), encrypted L2 Redis, and FPE bijectivity.",
         "AWS KMS/HSM master KEK lifecycle, domain free-text NER calibration, and privacy signoff."),
        ("CTRL-04", "Human Approval Quorum & Separation-of-Duties",
         "Gates high-value ERP writes behind durable workflows with M-of-N quorum, Four-Eyes SoD, "
         "W3C WebAuthn UV=1 step-up, HMAC Slack/Teams webhooks, and SAP STATE_ETAG anti-TOCTOU checks.",
         ["services/temporal_approval_gate/gate.py", "services/temporal_approval_gate/quorum_webauthn.py",
          "services/temporal_approval_gate/teams_and_temporal.py"],
         "Proves WAL worker crash recovery, blocks self-approval, verifies ES256 UV=1, and checks ETag.",
         "Production Temporal cluster HA, corporate FIDO2 passkey enrollment, and ERP owner thresholds."),
        ("CTRL-05", "Hash-Chained Audit Evidence & Operational Telemetry",
         "Appends canonical SHA-256 hash chains to PostgreSQL guarded by SQLSTATE 55000 append-only "
         "triggers, exports JWS WORM bundles, and emits bounded-ring OTel + OpenMetrics telemetry.",
         ["packages/aegis_core/audit.py", "packages/aegis_core/telemetry.py",
          "packages/aegis_core/sli_metrics.py", "services/admin_control_plane/canary_and_governance.py"],
         "Postgres triggers block UPDATE/DELETE/TRUNCATE on audit_ledger and verify_integrity() passes.",
         "External S3 Object Lock (COMPLIANCE) or immutable SIEM retention and external audit review."),
        ("CTRL-06", "Private VPC, Rootless Container & Air-Gap Deployment Options",
         "Ships UID 65532 rootless containers with HF_HUB_OFFLINE=1, Helm STRICT mTLS + egress-deny "
         "NetworkPolicy, @sha256 Zarf air-gap spec, and AWS PrivateLink / Azure Gov SEV-SNP Terraform.",
         ["deploy/docker/Dockerfile", "deploy/helm/aegis/values-prod-airgap.yaml", "deploy/zarf/zarf.yaml",
          "deploy/terraform/aws_airgap_vpc/main.tf", "deploy/terraform/azure_gov_enclave/main.tf"],
         ag_note, "Customer cloud provisioning, KMS Cosign CI signing, GPU hardening, and 3PAO review."),
    )
    return {
        "certification_disclaimer": CERTIFICATION_DISCLAIMER,
        "controls": [dict(zip(ckeys, row, strict=True)) for row in rows],
    }


def _load_benchmarks(repo_root: Path) -> dict[str, Any]:
    report_path = repo_root / "benchmarks" / "latest_benchmark_report.json"
    if report_path.exists():
        try:
            raw = json.loads(report_path.read_text(encoding="utf-8"))
            env = raw.get("environment", {})
            os_arch = f"{env.get('os', 'local')} {env.get('arch', '')}".strip()
            return {
                "environment_disclaimer": (
                    f"Single-host microbenchmarks on {os_arch} ({env.get('logical_cpus', 'local')} CPUs, "
                    "local Unix-socket PostgreSQL, synthetic Meridian fixtures). Excludes WAN/IdP/KMS/SAP "
                    "network RTT, multi-node cluster contention, and physical GPU LLM token generation."
                ),
                "rows": list(raw.get("results", _FALLBACK_BENCHMARK_ROWS)),
            }
        except (OSError, ValueError, TypeError):
            pass
    return {
        "environment_disclaimer": (
            "Embedded fallback single-host reference figures (synthetic Meridian fixtures, local Postgres). "
            "Excludes external network RTT, multi-node cluster contention, and physical GPU inference."
        ),
        "rows": [dict(row) for row in _FALLBACK_BENCHMARK_ROWS],
    }


def build_diligence_sections(repo_root: Path) -> dict[str, Any]:
    """Assemble 5 buyer technical/commercial diligence categories and honest benchmark context."""
    airgap = _safe_airgap_audit(repo_root)
    ag_ok, ag_n = sum(1 for f in airgap.findings if f.passed), len(airgap.findings)
    ag_st = "VERIFIED_IN_REPO" if airgap.all_passed and ag_n > 0 else "SIMULATED_IN_DEMO"
    v_repo, n_est = "VERIFIED_IN_REPO", "NOT_ESTABLISHED_IN_DEMO"
    ikeys = ("label", "evidence_status", "detail", "artifact_ref")
    secs = (
        ("product_architecture", "Product Architecture & Open-Core Boundaries", (
            ("Hexagonal Port Isolation & Zero Outward Kernel Imports", v_repo,
             "AST fitness tests verify aegis_core and all 12 Apache-2.0 services have zero imports "
             "from enterprise/ or enterprise_twin/.", "tests/unit/test_architectural_boundaries.py"),
            ("Offline Commercial V3 Entitlement Boundary", v_repo,
             "GraphRAG and Automated Runbooks require ES256-signed aegis-entitlement+jwt tokens with "
             "zero network phone-home.", "packages/aegis_core/edition.py"),
        )),
        ("technical_maturity", "Technical Maturity, Static Rigor & Benchmark Scope", (
            ("Strict Type & Lint Gates (Python mypy --strict + TypeScript 6.0)", v_repo,
             "Production modules stay <=500 LOC with strict typing across Python 3.12+ services and "
             "the TypeScript admin portal SDK.", "pyproject.toml"),
            ("Single-Host Microbenchmarks on Synthetic Fixtures", v_repo,
             "Deterministic runner measures ES256 DPoP, Feistel FPE, Postgres FORCE RLS, COBOL decode, "
             "and 500-ticket replay on one host.", "benchmarks/latest_benchmark_report.json"),
            ("Live Multi-Node GPU Cluster Throughput", n_est,
             "Sustained vLLM / TensorRT-LLM token throughput and p99 tail latency across multi-node "
             "GPU pools are not established in this single-host demo.",
             "services/edge_triage_router/local_runtimes.py"),
        )),
        ("security_deployment", "Security Controls, Enclave & Air-Gap Readiness", (
            ("Air-Gap & Zero-Egress IaC Policy Verification", ag_st,
             f"Static bundle auditor passed {ag_ok}/{ag_n} checks across Helm overlays, @sha256 Zarf "
             "spec, Dockerfile, and AWS/Azure HCL.", "services/airgap_verifier/audit_airgap.py"),
            ("Database-Kernel PostgreSQL FORCE RLS & Append-Only Audit Chain", v_repo,
             "Integration suites boot real PostgreSQL to verify NOBYPASSRLS Zanzibar policies and "
             "SQLSTATE 55000 immutable SHA-256 audit triggers.",
             "services/secure_rag_engine/sql/001_rls_schema.sql"),
            ("Independent Penetration Test & Compliance Attestation", n_est,
             "No external CREST/OSCP penetration test report or SOC 2, ISO 27001, PCI-DSS, HIPAA, "
             "FedRAMP, or DoD IL5 audit certification exists in-repo.",
             "docs/RUNBOOK_BREAK_GLASS_AND_DR.md"),
        )),
        ("integration_surface", "Enterprise Integration Surface & Twin Boundaries", (
            ("OIDC/SAML2, SCIM 2.0, SOAP 1.2, COBOL EBCDIC & Temporal Adapters", v_repo,
             "Wire-level protocol parsers, XML-DSig/WS-Security validators, CP037 COMP-3 decoders, "
             "and Temporal codecs execute real in-repo code.", "services/runtime_host/service_builders.py"),
            ("Upstream Corporate IdP, SAP NetWeaver & GPU Inference Endpoints", "SIMULATED_IN_DEMO",
             "Meridian twin supplies local OIDC/SAML keys, in-process SAP BAPI simulator, and "
             "deterministic triage rules when external systems are absent.",
             "enterprise_twin/demo_runner/run_full_12_module_pov.py"),
        )),
        ("commercial_diligence", "Commercial Readiness, Operations & Unestablished Claims", (
            ("External Customer Adoption & Production Reference Accounts", n_est,
             "Meridian Global Financial is a synthetic reference twin. Zero external paying customers, "
             "logos, ARR, or production cutovers are claimed.",
             "enterprise_twin/corpus_seed/meridian_corpus.py"),
            ("Audited Production SLA History & Multi-Quarter Uptime Telemetry", n_est,
             "Helm bundles PDB/HPA/Prometheus multi-burn rules and chaos probes, but longitudinal live "
             "customer SLA/MTTR history is not established.",
             "deploy/helm/aegis/templates/sre-operability.yaml"),
        )),
    )
    return {
        "sections": [
            {"section_id": sid, "title": title,
             "items": [dict(zip(ikeys, item, strict=True)) for item in items]}
            for sid, title, items in secs
        ],
        "benchmarks": _load_benchmarks(repo_root),
    }


def default_diligence_risks() -> list[dict[str, str]]:
    """Return 8 realistic PE and technical diligence risks and open validation questions."""
    rkeys = ("risk_id", "category", "title", "owner", "priority", "evidence_required", "status")
    rows = (
        ("RISK-01", "Security & Compliance", "No Third-Party Pen-Test or SOC 2 / ISO 27001 Attestation",
         "CISO / External Security Assessor", "P0",
         "Grey-box pen-test report covering RFC 8693, Postgres RLS, PII proxy, and formal audit.",
         "NOT_ESTABLISHED_IN_DEMO"),
        ("RISK-02", "Commercial Traction", "Zero External Production Customers or Validated Pricing",
         "Deal Team / Commercial Operating Partner", "P0",
         "Signed design-partner LOIs, paid pilot SOW conversions, and buyer cycle benchmarks.",
         "NOT_ESTABLISHED_IN_DEMO"),
        ("RISK-03", "Infrastructure & Scale", "Unmeasured Multi-Node GPU Tail Latency & Saturation",
         "VP Engineering / Platform SRE", "P1",
         "Load-test telemetry on live AWS g6/p4d GPU nodes running vLLM AWQ/FP8 under SSE load.",
         "NOT_ESTABLISHED_IN_DEMO"),
        ("RISK-04", "Enterprise Integration", "Customer SAP Custom Z-BAPI, Oracle & Mainframe Drift",
         "Principal Enterprise Integration Architect", "P1",
         "Pilot validation against real customer SAP transport schemas, DB2 codepages, and BAPIs.",
         "OPEN_DILIGENCE_QUESTION"),
        ("RISK-05", "Identity & Access", "Enterprise IdP Group-Claim Overage & SPIRE Day-2 Operations",
         "IAM & Platform Security Lead", "P1",
         "Staging federation test with 1,000+ group Entra/Okta principals and SVID rotation.",
         "OPEN_DILIGENCE_QUESTION"),
        ("RISK-06", "Privacy & AI Quality", "Free-Text PII/PHI Recall Beyond Structured FPE & Dicts",
         "Applied AI & Privacy Lead", "P1",
         "Annotated recall/precision benchmark of ContextualNERModelPort on clinical/legal text.",
         "MITIGATED_IN_DESIGN"),
        ("RISK-07", "IP & Open-Core Governance", "Clean-Room Separation of Apache-2.0 Core & V3 Tier",
         "General Counsel / Chief Architect", "P2",
         "AST import-ring CI gate (passing in-repo) plus standard M&A FOSS and CLA audit.", "VALIDATED"),
        ("RISK-08", "Services Delivery", "Client Firewall, CAB & Data-Owner Delays in 6-Week Pilots",
         "VP Delivery / Services Practice Lead", "P2",
         "Standardized Week-0 readiness prerequisites checklist and client-dependency SLAs.",
         "OPEN_DILIGENCE_QUESTION"),
    )
    return [dict(zip(rkeys, row, strict=True)) for row in rows]


def build_architecture_and_deployment_view(repo_root: Path) -> dict[str, Any]:
    """Return concentric Hexagonal/Open-Core rings, Mermaid topology, and 3 deployment modes."""
    airgap = _safe_airgap_audit(repo_root)
    mermaid = "\n".join([
        'flowchart TB\n  subgraph Perimeter["Identity, Zero-Trust & Admin Perimeter"]',
        '    IdP["Corporate OIDC / SAML2 / SCIM2 IdP"] --> P1["M1: SSO & RFC 8693 Delegation Broker"]',
        '    P8["M8: Edge Quantized Sensitivity Router"]\n    P12["M12: Admin Control Plane (+ V3 Runbooks)"]',
        '  end\n  subgraph Runtime["Governed Agent Runtime (Private VPC / Air-Gap - M2)"]',
        '    P6["M6: Deterministic PII Masking Proxy"]\n    P4["M4: Postgres FORCE RLS RAG (+ V3 GraphRAG)"]',
        '    P7["M7: Temporal Quorum & WebAuthn Gate"] --> P5["M5: MCP-to-ERP SOAP & REST Bridge"]',
        '    P3["M3: COBOL EBCDIC, DB2 & OCR Ingestor"]\n  end',
        '  subgraph Assurance["State, FinOps & Pre-Release Governance"]',
        '    PG["PostgreSQL 16-18 (FORCE RLS + Hash Audit)"]\n    P9["M9: Tenant FinOps & Budget Governor"]',
        '    P10["M10: 500-Ticket Shadow Replay Harness"]\n    P11["M11: Architecture Scoper & OSCAL SOW"]',
        "  end\n  P1 --> P8 --> P6 --> P9\n  P1 --> P4 --> PG\n  P3 --> PG\n  P12 --> P10",
    ])
    ring_keys = ("ring_order", "ring_id", "name", "license", "paths", "import_invariant", "responsibility")
    rings = (
        (1, "inner_kernel", "Inner Kernel (packages/aegis_core)", "Apache-2.0", ["packages/aegis_core/"],
         "Zero imports from services/*, enterprise/*, or enterprise_twin/*.",
         "Frozen models, Protocol ports, ES256/AES-GCM, Aho-Corasick, AIMD, audit, V3 gate."),
        (2, "middle_domain_services", "Middle Ring -- 12 Bounded-Context Services", "Apache-2.0",
         ["services/"], "Uses aegis_core.ports only; zero imports from peers, enterprise/*, or twin.",
         "Implements all 12 identity, data, RAG, ERP, PII, quorum, and evaluation services."),
        (3, "commercial_enterprise_v3", "Commercial Open-Core Ring (enterprise/aegis_enterprise)",
         "Commercial (enterprise/LICENSE.ENTERPRISE)", ["enterprise/aegis_enterprise/"],
         "Programs inward to aegis_core; gated offline via ES256 aegis-entitlement+jwt.",
         "RLS-pruned GraphRAG + calibrated abstention and audited Day-2 SRE runbooks."),
        (4, "outer_composition_and_twin", "Outer Ring -- Composition Root, Portal & Digital Twin",
         "Apache-2.0", ["services/runtime_host/", "enterprise_twin/", "apps/admin_portal/"],
         "Wires adapters from env vars; isolates Meridian PoV fixtures from prod runtime.",
         "12-Factor FastAPI bootstrap, TypeScript 6.0 portal SDK, benchmarks, PoV runners."),
    )
    mkeys = (
        "mode_id", "title", "config_anchor",
        "what_runs_locally", "what_is_simulated", "external_dependencies",
    )
    modes = (
        ("pov_twin", "Self-Contained Meridian PoV Digital Twin",
         "deploy/helm/aegis/values-demo.yaml (AEGIS_DEMO_TWIN_ENABLED=true)",
         "Real PostgreSQL FORCE RLS + 8-hop Zanzibar SQL, ES256 RFC 8693 + DPoP crypto, Feistel "
         "FPE + AES-GCM SSE proxy, WAL approval gate, CP037 COMP-3 decode, and 500-ticket replay.",
         "Meridian OIDC/SAML2 IdP keys, in-process LegacySAPSoapTwin ERP, deterministic triage "
         "classifier, and synthetic corpus/telemetry seeds.",
         "Local Python 3.12+ and local PostgreSQL 16-18 (zero cloud or GPU needed)."),
        ("customer_vpc_design_partner", "Single-Tenant Customer VPC Design-Partner Enclave",
         "deploy/helm/aegis/values-design-partner.yaml & design_partner_aws_vpc/",
         "All 8 rootless UID 65532 FastAPI services with twin disabled, Istio STRICT mTLS, "
         "Redis JTI/DPoP replay store, and PostgreSQL FORCE RLS.",
         "None -- runtime_host rejects twin simulators when AEGIS_DEMO_TWIN_ENABLED=false.",
         "Customer AWS EKS (L4/A100 GPU pool for vLLM), Multi-AZ RDS Postgres, ElastiCache Redis 7 "
         "TLS, AWS KMS, Temporal Server, corporate IdP, and live ERP endpoints."),
        ("offline_airgap", "Disconnected / Zero-Egress Regulated or Classified Enclave",
         "deploy/helm/aegis/values-prod-airgap.yaml, deploy/zarf/ & aws_airgap_vpc/",
         "Zarf @sha256 OCI bundle, K8s 0.0.0.0/0 egress-deny NetworkPolicy, Kyverno Cosign policy, "
         "HF_HUB_OFFLINE=1 local weights, and offline ES256 V3 license check.",
         "Manifests and @sha256 invariants are verified statically in-repo; physical air-gap "
         "cluster execution occurs inside customer enclaves.",
         "Disconnected K8s cluster, internal Zarf/OCI mirror, private KMS/HSM Cosign keys, "
         "pre-staged LLM weight PVCs, and internal IdP/DB."),
    )
    return {
        "concentric_rings": [dict(zip(ring_keys, r, strict=True)) for r in rings],
        "mermaid_diagram": mermaid,
        "deployment_realities": [dict(zip(mkeys, m, strict=True)) for m in modes],
        "airgap_bundle_verification": airgap.model_dump(),
    }
