"""Operating-model and illustrative value-creation planner for PE and strategic buyers."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

BuyerProfileLiteral = Literal[
    "cybersecurity_identity", "cloud_platform", "data_mainframe",
    "enterprise_integrator", "ai_managed_services",
]

_ORDERED_PROFILES: tuple[BuyerProfileLiteral, ...] = (
    "cybersecurity_identity", "cloud_platform", "data_mainframe",
    "enterprise_integrator", "ai_managed_services",
)

BUYER_PROFILES: tuple[str, ...] = _ORDERED_PROFILES

PLANNING_DISCLAIMER = (
    "All effort, staffing, and commercial figures below are illustrative planning calculations "
    "derived strictly from user-entered assumptions. They are NOT historical financials, revenue "
    "projections, guaranteed margins, customer commitments, or valuation claims."
)


class PlannerAssumptions(BaseModel):
    """Frozen, validated planning inputs supplied by an operator or diligence team."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    buyer_profile: BuyerProfileLiteral = "cybersecurity_identity"
    target_pilot_clients_yr1: int = Field(default=4, ge=1, le=100)
    avg_pilot_weeks: int = Field(default=6, ge=2, le=52)
    delivery_pod_fte: int = Field(default=4, ge=1, le=50)
    illustrative_day_rate_usd: int = Field(default=1800, ge=200, le=10000)


class _ProfileBlueprint(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_id: BuyerProfileLiteral
    title: str
    ideal_acquirer_or_partner: str
    headline_play: str
    strategic_fit_rationale: str
    stage_multipliers: tuple[float, float, float, float, float]
    stage_packages: tuple[tuple[str, str], ...]
    relevant_modules: tuple[tuple[str, str, str], ...]
    implementation_work: tuple[str, ...]
    skills_and_deps: tuple[str, ...]
    risks_and_questions: tuple[str, ...]
    days_1_to_30: tuple[str, ...]
    days_31_to_60: tuple[str, ...]
    days_61_to_90: tuple[str, ...]


def _bp(
    pid: BuyerProfileLiteral, title: str, partner: str, play: str, fit: str,
    mults: tuple[float, float, float, float, float], pkgs: tuple[tuple[str, str], ...],
    mods: tuple[tuple[str, str, str], ...], work: tuple[str, ...], skills: tuple[str, ...],
    risks: tuple[str, ...], d30: tuple[str, ...], d60: tuple[str, ...], d90: tuple[str, ...],
) -> _ProfileBlueprint:
    return _ProfileBlueprint(
        profile_id=pid, title=title, ideal_acquirer_or_partner=partner, headline_play=play,
        strategic_fit_rationale=fit, stage_multipliers=mults, stage_packages=pkgs,
        relevant_modules=mods, implementation_work=work, skills_and_deps=skills,
        risks_and_questions=risks, days_1_to_30=d30, days_31_to_60=d60, days_61_to_90=d90,
    )


_BLUEPRINTS: dict[BuyerProfileLiteral, _ProfileBlueprint] = {
    "cybersecurity_identity": _bp(
        "cybersecurity_identity", "Cybersecurity, IAM & Zero-Trust Platform Bolt-On",
        "IAM, PAM, CASB/DLP, or Zero-Trust Security Vendor / PE Roll-Up",
        "Extend human SSO/PAM governance to non-human AI agents, RAG data, and PII streams.",
        "IAM and DLP platforms govern human logins and static files, but struggle with delegated "
        "agent tokens, split-chunk LLM PII leakage, and row-level vector retrieval. Aegis adds "
        "RFC 8693/DPoP/mTLS delegation, bijective Feistel FPE masking, and WebAuthn approval gates.",
        (0.25, 1.00, 0.45, 0.65, 0.55),
        (("Agent Identity & DLP Gap Assessment", "Map OIDC/SAML claims, MNPI boundaries, and agent scopes."),
         ("Zero-Trust Agent Perimeter Pilot", "Deploy M1 Broker, M6 PII Proxy, and M4 RLS RAG in staging."),
         ("Single-Tenant Security Enclave Rollout", "Harden Istio STRICT mTLS, KMS KEKs, and Redis TLS."),
         ("Corporate IdP, SCIM 2.0 & SIEM Wiring", "Integrate Okta/Entra, SPIRE SVIDs, and JWS WORM export."),
         ("Managed Agent PAM & Key-Rotation Retainer", "Operate Two-Person KMS rotation and SSF revocations.")),
        (("sso_delegation_broker", "SSO & Delegation Broker", "Mints <=300s ES256 DPoP/mTLS agent tokens."),
         ("pii_unmasking_proxy", "PII Unmasking Proxy", "Tokenizes PAN/SSN via Feistel FPE and AES-GCM vault."),
         ("secure_rag_engine", "Row-Level Secure RAG", "Enforces Postgres FORCE RLS and ethical walls."),
         ("temporal_approval_gate", "Temporal Approval Gate", "Requires FIDO2 UV=1 step-up on writes.")),
        ("Federate upstream Okta/Entra OIDC JWKS and SAML 2.0 XML-DSig metadata with M1 Broker.",
         "Provision AWS KMS / HSM master KEKs and Redis 7 TLS session vaults for M6 PII Proxy.",
         "Map SCIM 2.0 enterprise groups into PostgreSQL rebac_tuples and OpenID SSF revocation streams.",
         "Bind JWS-signed audit_ledger WORM exports into customer Splunk/Sentinel Object Lock sinks."),
        ("IAM engineers versed in OAuth 2.0 RFC 8693, RFC 9449 DPoP, SAML 2.0, and SPIFFE/SPIRE.",
         "Customer IdP admin access, KMS key-policy approvals, and privacy counsel NER signoff."),
        ("Do target customers hit Entra/Okta group-overage limits requiring SCIM graph hydration?",
         "What unstructured free-text NER recall threshold is required beyond deterministic PAN/SSN FPE?",
         "Require third-party grey-box pen-test before marketing security-control parity to CISOs."),
        ("Audit open-core boundaries, run grey-box pen-test on M1/M4/M6, and package IdP Terraform.",
         "Train IAM sales-engineering pod on live Meridian CISO PoV and OSCAL control mappings."),
        ("Launch first design-partner security pilots integrating live Okta/Entra and KMS vaults.",
         "Calibrate ContextualNERModelPort recall on anonymized partner PII/PHI evaluation sets."),
        ("Convert pilot telemetry into repeatable IAM+AI attach playbooks and SIEM connector packs.",
         "Gate Enterprise V3 automated_runbooks for recurring key-rollover and quarantine retainers."),
    ),
    "cloud_platform": _bp(
        "cloud_platform", "Cloud, Sovereign Enclave & Air-Gap Infrastructure Platform",
        "Cloud Infrastructure, Sovereign AI Hosting, or Defense/Gov Enclave Provider",
        "Deliver turnkey private-VPC and Zarf air-gapped AI enclaves with local GPU routing.",
        "Regulated and defense buyers reject multi-tenant SaaS LLM APIs. Aegis supplies pre-wired "
        "AWS PrivateLink / Azure Gov SEV-SNP Terraform, @sha256 Zarf air-gap specs, rootless UID "
        "65532 containers, and edge AWQ/TensorRT routing with offline ES256 commercial licensing.",
        (0.25, 1.00, 0.70, 0.50, 0.60),
        (("Enclave & GPU Sizing Readiness Review", "Run M11 Scoper to resolve air-gap vs LLM SKU sizing."),
         ("Private VPC Enclave & Triage Pilot", "Boot 8 Helm services with local vLLM AWQ 8B triage."),
         ("Zero-Egress Terraform & Zarf Cutover", "Apply PrivateLink/SEV-SNP HCL and Cosign admission."),
         ("Private KMS, RDS & OCI Mirror Plumbing", "Wire internal registry mirrors, Multi-AZ RDS, and OTLP."),
         ("Managed Enclave SRE & GameDay Operations", "Run weekly chaosGameday probes and weight updates.")),
        (("airgap_verifier", "Air-Gap IaC Verifier", "Audits zero-egress NetworkPolicy, Zarf, and HCL."),
         ("edge_triage_router", "Edge Quantized Router", "Routes HOT_MNPI prompts to local vLLM GPUs."),
         ("arch_scoper", "Architecture Scoper", "Sizes L4/A100 GPU BOM and drafts OSCAL 1.1.2 SSP."),
         ("admin_control_plane", "Admin Control Plane", "Executes offline V3 GameDay and drain runbooks.")),
        ("Execute terraform apply for AWS PrivateLink or Azure Gov Confidential VM enclaves.",
         "Mirror @sha256-pinned container images and Qwen/Llama AWQ weights into disconnected storage.",
         "Enforce Kyverno Cosign signature verification, Istio STRICT mTLS, and PDB/HPA policies.",
         "Benchmark multi-node vLLM GPU tail latency under realistic SSE concurrency before cutover."),
        ("Kubernetes/Istio platform SREs, Terraform cloud architects, and vLLM/TensorRT GPU operators.",
         "Customer cloud landing-zone quotas (L4/A100 GPUs), KMS Cosign keys, and Zarf registry host."),
        ("Are GPU instance quotas (g6.xlarge / p4d) available in target sovereign or gov regions?",
         "Measure real multi-node GPU throughput (not established in single-host repo microbenchmarks).",
         "Confirm customer 3PAO / Authorizing Official timeline for ATO or regulated enclave signoff."),
        ("Stand up reference AWS EKS L4 GPU lab and record empirical multi-node vLLM p99 benchmarks.",
         "Automate CI Cosign signing and Zarf tarball build pipelines for air-gapped delivery."),
        ("Deploy single-tenant VPC pilots for initial regulated finance or public-sector partners.",
         "Validate zero-egress VPC chaos GameDay runbooks and PodDisruptionBudget failover behavior."),
        ("Package standardized Sovereign AI Enclave SKUs with Enterprise V3 runbook licensing.",
         "Publish hardware-validated sizing matrices across NVIDIA L4, L40S, and A100 profiles."),
    ),
    "data_mainframe": _bp(
        "data_mainframe", "Legacy Data, Mainframe Modernization & Governed Knowledge Platform",
        "Data Platform, ETL/Mainframe Modernization Vendor, or Banking Tech Provider",
        "Unlock z/OS COBOL, DB2, and scanned records inside kernel-enforced RLS & GraphRAG.",
        "Core banking, insurance, and industrial records sit in CP037/CP1140 EBCDIC copybooks, "
        "ISO 20022 wires, and scanned PDFs where naive RAG leaks restricted rows. Aegis pairs "
        "reconciled COBOL/DB2 ingestion with PostgreSQL FORCE RLS and V3 multi-hop GraphRAG.",
        (0.30, 1.00, 0.45, 0.85, 0.50),
        (("Copybook, Lineage & Entitlement Audit", "Inventory COBOL RECFM=VB layouts, DB2 CDC, and ACLs."),
         ("Reconciled Mainframe-to-RLS RAG Pilot", "Ingest batch dumps with Decimal('0.00') control totals."),
         ("RDS pgvector & Airflow/dbt Deployment", "Deploy HNSW vector indexes and scheduled ETL DAGs."),
         ("z/OS DB2 CDC, OCR & ReBAC Tuple Sync", "Bind mainframe landing zones and 8-hop group tuples."),
         ("Managed Corpus Hygiene & Drift Assurance", "Monitor Merkle delta sync and abstention floors.")),
        (("legacy_ingestor", "Legacy COBOL Ingestor", "Decodes EBCDIC COMP-3/ODO/VB with reconciliation."),
         ("secure_rag_engine", "Secure RAG (+ V3 GraphRAG)", "Enforces Postgres FORCE RLS + <=4-hop GraphRAG."),
         ("pii_unmasking_proxy", "PII Unmasking Proxy", "Protects account/tax IDs during synthesis."),
         ("shadow_replay_harness", "Shadow Replay Harness", "Verifies citation grounding and zero leakage.")),
        ("Map client COBOL copybooks (OCCURS DEPENDING ON, REDEFINES) and CP037/CP1140 codepages.",
         "Connect z/OS DB2 watermark CDC or mainframe SFTP landing buckets to Airflow/dbt pipelines.",
         "Enable 002_optional_pgvector_hnsw.sql on Multi-AZ RDS and bind on-prem embedding models.",
         "Calibrate Enterprise V3 GraphRAG relevance-floor abstention against domain golden queries."),
        ("Mainframe data engineers (COBOL/EBCDIC/DB2), PostgreSQL/dbt specialists, and RAG architects.",
         "Sample scrubbed mainframe dumps, control-total ledgers, and data-steward ACL mappings."),
        ("How messy are client-specific COBOL REDEFINES variants vs clean reference copybooks?",
         "Can source systems export deterministic control totals for automated Decimal reconciliation?",
         "Benchmark pgvector HNSW recall/latency at 1M+ chunks with 8-hop Zanzibar CTE policies active."),
        ("Build copybook onboarding toolkit and benchmark pgvector HNSW at 1M-chunk scale.",
         "Demonstrate live EBCDIC COMP-3 to RLS-filtered V3 GraphRAG lineage for banking prospects."),
        ("Execute 2 mainframe ingestion pilots with strict control-total quarantine gates.",
         "Tune cross-encoder reranking and RAG abstention thresholds with client compliance officers."),
        ("Productize vertical accelerators (Core Banking Nostro/Wire, Claims, Treasury M&A).",
         "Upsell Enterprise V3 GraphRAG licenses on multi-entity research and diligence workloads."),
    ),
    "enterprise_integrator": _bp(
        "enterprise_integrator", "Global / Regional Systems Integrator & ERP Transformation Practice",
        "SAP/Oracle Systems Integrator, Consultancy, or PE IT Services Platform",
        "Turn AI hype into governed 6-week SAP/Oracle execution pilots with durable human quorum.",
        "Enterprise SI clients want agents that act inside SAP and Oracle without rogue writes "
        "or scope creep. Aegis gives SIs an automated Week-0 SOW scoper, SOAP/REST-to-MCP ERP "
        "bridges with saga compensation, and Temporal Four-Eyes + WebAuthn approval workflows.",
        (0.30, 1.00, 0.50, 0.90, 0.55),
        (("Week-0 Stakeholder & SOW Discovery", "Resolve CISO/CFO contradictions and emit 4-week SOW/BOM."),
         ("Governed ERP Action & Quorum Pilot", "Run M5 MCP Bridge + M7 Temporal Gate on staging BAPIs."),
         ("Production VPC & Temporal HA Cutover", "Deploy containerized runtime, Redis, and Temporal."),
         ("SAP NetWeaver / Oracle Fusion Integration", "Compile custom Z-BAPI WSDLs, ETags, and Teams apps."),
         ("Post-Go-Live Hypercare & Shadow Gate", "Gated prompt updates against 500 historical tickets.")),
        (("arch_scoper", "Architecture Scoper", "Generates contradiction-free pilot SOWs and GPU BOMs."),
         ("mcp_erp_bridge", "MCP-to-ERP Bridge", "Wraps SAP SOAP 1.2 & Oracle REST with AIMD and WAL."),
         ("temporal_approval_gate", "Temporal Approval Gate", "Enforces M-of-N quorum, SoD, and ETag checks."),
         ("finops_telemetry", "FinOps & ROI Telemetry", "Tracks cost-center token spend and budget gates.")),
        ("Run M11 StakeholderDiscoverySession workshops to lock pilot KPIs and write thresholds.",
         "Compile customer SAP NetWeaver WSDLs / Oracle OpenAPI specs into scoped MCP tool definitions.",
         "Deploy Temporal cluster, Slack/Microsoft Teams HMAC apps, and FIDO2 approver enrollments.",
         "Implement compensating saga rollbacks and idempotency keys aligned with ERP Basis teams."),
        ("SAP ABAP/Basis and Oracle Fusion consultants, Python/FastAPI integrators, Temporal engineers.",
         "Sandbox ERP transport access, service-account credentials, and business-owner SoD matrices."),
        ("Will client CAB, firewall, and SAP Basis transport approvals fit inside a 6-week pilot?",
         "Which legacy UIs lack SOAP/REST APIs and require governed Playwright RPA allowlisting?",
         "Validate ERP rate-limit ceilings so AIMD concurrency shedding protects legacy cores."),
        ("Standardize Week-0 discovery playbook using M11 Scoper across ERP practice directors.",
         "Stand up shared SI sandbox pairing Aegis with staging SAP S/4HANA and ECC instances."),
        ("Deliver initial fixed-scope procurement/finance copilot pilots with Four-Eyes PO gates.",
         "Capture reusable WSDL/OpenAPI connector templates and ERP error-catalog mappings."),
        ("Scale pod delivery factories pairing 1 principal architect with 3 integration engineers.",
         "Transition pilot accounts into multi-department rollouts and shadow-gated release ops."),
    ),
    "ai_managed_services": _bp(
        "ai_managed_services", "Managed AI SRE, Evaluation & FinOps Governance Practice",
        "MSP / MSSP, Cloud FinOps Provider, or AI Operations Specialist",
        "Build recurring Day-2 retainers around shadow release gating, FinOps budgets, and AI SRE.",
        "Post-pilot enterprise AI stalls on silent quality drift, runaway token bills, and manual "
        "prompt changes. Aegis provides a multi-tenant-ready control plane: 500-ticket CI99 shadow "
        "replay, silent-failure monitors, atomic budget step-downs, and V3 automated SRE runbooks.",
        (0.20, 1.00, 0.45, 0.55, 0.85),
        (("AI Governance & FinOps Baseline Audit", "Audit prompt drift, silent failures, and token spend."),
         ("Shadow Gate & Budget Governor Pilot", "Curate 500-ticket replay suite and 80%/100% caps."),
         ("Control Plane & Telemetry Stack Setup", "Deploy M12 Portal, M9 FinOps API, and OTLP sinks."),
         ("Log Curation, Billing & SIEM Wiring", "Connect production JSONL curators and FOCUS 1.0 exports."),
         ("24x7 Managed AI SRE & Eval Retainer", "Operate canary promotions, WORM exports, and V3 runbooks.")),
        (("shadow_replay_harness", "Shadow Replay Harness", "Gates prompt changes via paired bootstrap CI99."),
         ("finops_telemetry", "FinOps Governor", "Enforces tenant caps, FOCUS 1.0, and health alerts."),
         ("admin_control_plane", "Admin Control Plane", "Manages canary rollbacks, SCIM, and V3 runbooks."),
         ("edge_triage_router", "Edge Triage Router", "Fails over cleanly and routes low-risk traffic.")),
        ("Ingest and PII-scrub historical production logs via ProductionLogDatasetCurator.",
         "Calibrate LLM-as-a-judge against human annotators (Cohen's kappa + Rogan-Gladen debiasing).",
         "Configure AtomicBudgetGovernor step-down policies and SilentFailureHealthMonitor alerts.",
         "Automate weekly VPC chaos GameDays, KMS dual-control rotations, and WORM compliance archives."),
        ("AI evaluation engineers, OpenTelemetry/ClickHouse FinOps analysts, and Kubernetes SREs.",
         "Historical ticket exports, model pricing rate-cards, and PagerDuty/SIEM webhook endpoints."),
        ("Do clients have sufficient labeled historical outcomes to seed t0 shadow replay baselines?",
         "Ensure FinOps ROI reports clearly separate measured token spend from customer value assumptions.",
         "Establish contractual incident response boundaries when canary auto-rollback triggers."),
        ("Package multi-client observability dashboards (OpenMetrics SLIs + FOCUS 1.0 FinOps schemas).",
         "Train MSP operations pod on M10 bootstrap CI99 gating and M12 canary rollback workflows."),
        ("Onboard pilot cohorts onto automated nightly shadow replay and budget governance.",
         "Run live compromised-agent quarantine and key-rollover drills using V3 automated_runbooks."),
        ("Productize tiered bronze/silver/gold Managed AI Governance SLA retainers.",
         "Expand per-tenant usage metering and automated compliance dossier exports."),
    ),
}

_STAGES: tuple[str, ...] = ("Assessment", "Pilot", "Deployment", "Integration", "Managed Operations")


def list_buyer_profiles() -> list[dict[str, str]]:
    """Return metadata for all 5 strategic acquirer and operating-partner profiles."""
    return [
        {
            "profile_id": bp.profile_id, "title": bp.title,
            "ideal_acquirer_or_partner": bp.ideal_acquirer_or_partner, "headline_play": bp.headline_play,
        }
        for bp in (_BLUEPRINTS[k] for k in _ORDERED_PROFILES)
    ]


def generate_operating_value_plan(assumptions: PlannerAssumptions) -> dict[str, Any]:
    """Generate a profile-specific operating plan and transparent assumption-driven fee model."""
    bp = _BLUEPRINTS[assumptions.buyer_profile]
    pilot_days = assumptions.avg_pilot_weeks * 5 * assumptions.delivery_pod_fte
    rate = assumptions.illustrative_day_rate_usd
    packages: list[dict[str, Any]] = []
    stage_rows = zip(_STAGES, bp.stage_multipliers, bp.stage_packages, strict=True)
    for stage, mult, (pkg_name, scope_summary) in stage_rows:
        days = pilot_days if stage == "Pilot" else max(5, round(pilot_days * mult))
        basis = (
            f"{assumptions.avg_pilot_weeks} wks * 5 d/wk * {assumptions.delivery_pod_fte} FTE = {days} d"
            if stage == "Pilot"
            else f"round({pilot_days} pilot person-days * {mult:.2f} stage weight) = {days} d"
        )
        packages.append({
            "stage": stage, "package_name": pkg_name, "scope_summary": scope_summary,
            "formula_basis": f"{basis}; * ${rate:,}/day",
            "illustrative_effort_person_days": days, "illustrative_service_fee_usd": days * rate,
        })

    pilot_fee = int(packages[1]["illustrative_service_fee_usd"])
    full_lifecycle_fee = sum(int(p["illustrative_service_fee_usd"]) for p in packages)
    annual_pilot_book = pilot_fee * assumptions.target_pilot_clients_yr1
    mods = [{"module_id": i, "name": n, "role_in_offering": r} for i, n, r in bp.relevant_modules]
    md_lines = [
        f"# Illustrative Operating & Value-Creation Plan: {bp.title}", "",
        f"> **Disclaimer:** {PLANNING_DISCLAIMER}", "",
        f"**Strategic Fit:** {bp.strategic_fit_rationale}", "",
        "## 1. User-Entered Planning Assumptions & Illustrative Summary",
        f"- **Buyer Profile:** `{assumptions.buyer_profile}` ({bp.ideal_acquirer_or_partner})",
        f"- **Year-1 Pilot Clients:** {assumptions.target_pilot_clients_yr1} | "
        f"**Pilot Duration:** {assumptions.avg_pilot_weeks} wks | **Pod:** {assumptions.delivery_pod_fte} FTE",
        f"- **Illustrative Day Rate:** ${rate:,}/day | **Pilot Fee / Client:** ${pilot_fee:,} ({pilot_days} d)",
        f"- **5-Stage Lifecycle / Client:** ${full_lifecycle_fee:,} | "
        f"**Year-1 Pilot Book:** ${annual_pilot_book:,}", "",
        "## 2. Illustrative 5-Stage Service Packages",
        "| Stage | Package | Effort (Days) | Illustrative Fee (USD) | Formula Basis |",
        "| :--- | :--- | ---: | ---: | :--- |",
        *[
            f"| {p['stage']} | {p['package_name']} | {p['illustrative_effort_person_days']} | "
            f"${p['illustrative_service_fee_usd']:,} | {p['formula_basis']} |"
            for p in packages
        ], "",
        "## 3. Core Aegis Modules Leveraged",
        *[f"- **{m['name']} (`{m['module_id']}`):** {m['role_in_offering']}" for m in mods], "",
        "## 4. Key Risks & Diligence Validation Questions",
        *[f"- {r}" for r in bp.risks_and_questions], "",
        "## 5. 30 / 60 / 90-Day Operating Plan",
        "### Days 1-30", *[f"- {x}" for x in bp.days_1_to_30],
        "### Days 31-60", *[f"- {x}" for x in bp.days_31_to_60],
        "### Days 61-90", *[f"- {x}" for x in bp.days_61_to_90],
    ]
    return {
        "disclaimer": PLANNING_DISCLAIMER, "buyer_profile": assumptions.buyer_profile,
        "profile_title": bp.title, "strategic_fit_rationale": bp.strategic_fit_rationale,
        "relevant_modules": mods, "implementation_and_integration_work": list(bp.implementation_work),
        "service_packages": packages, "required_skills_and_dependencies": list(bp.skills_and_deps),
        "risks_and_validation_questions": list(bp.risks_and_questions),
        "plan_30_60_90": {
            "days_1_to_30": list(bp.days_1_to_30),
            "days_31_to_60": list(bp.days_31_to_60),
            "days_61_to_90": list(bp.days_61_to_90),
        },
        "illustrative_summary": {
            "buyer_profile": assumptions.buyer_profile,
            "target_pilot_clients_yr1": assumptions.target_pilot_clients_yr1,
            "avg_pilot_weeks": assumptions.avg_pilot_weeks,
            "delivery_pod_fte": assumptions.delivery_pod_fte,
            "illustrative_day_rate_usd": rate,
            "illustrative_pilot_person_days": pilot_days,
            "illustrative_pilot_fee_per_client_usd": pilot_fee,
            "illustrative_full_lifecycle_per_client_usd": full_lifecycle_fee,
            "illustrative_annual_pilot_book_usd": annual_pilot_book,
        },
        "markdown_export": "\n".join(md_lines),
    }
