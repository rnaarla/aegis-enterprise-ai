"""Stage 11: Multi-Stakeholder Discovery Interview Engine & Executive "AI Hype" De-Scoper.

Translates conflicting CISO / CFO / Infra / Data / Ops interview transcripts and unbounded
executive AI ambitions into:
1. Cross-stakeholder contradiction detection (`StakeholderContradiction`)
2. Quantitative `0-100` Deployment Readiness Score (`readiness_score`)
3. Concrete `HypeTranslationMatrix` separating realistic Week 1-4 Production Pilot deliverables
   from Phase-2+ roadmap deferrals
4. Canonical `ScopeDiscoveryIntake` ready for `ArchitectureScoperEngine.generate_sow()`.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from arch_scoper.scoper import ScopeDiscoveryIntake

StakeholderRole = Literal["CISO", "CFO", "INFRA_LEAD", "DATA_OWNER", "OPS_LEAD"]


class StakeholderInterviewResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    role: StakeholderRole
    stakeholder_name: str
    mandates_airgap_zero_egress: bool = False
    prefers_public_saas_llm_for_cost: bool = False
    max_acceptable_autonomous_usd: float | None = None
    desired_autonomous_write_usd: float | None = None
    legacy_data_documented_and_accessible: bool = True
    sso_idp_ready: bool = True
    raw_executive_ask: str = ""


class StakeholderContradiction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    roles_involved: list[StakeholderRole]
    issue_code: str
    summary: str
    fde_mediation_decision: str


class HypeTranslationMatrix(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    original_executive_hype: str
    week_1_to_4_pilot_scope: list[str]
    phase_2_deferred_scope: list[str]


class DiscoverySynthesisResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    client_name: str
    readiness_score: int = Field(ge=0, le=100)
    contradictions: list[StakeholderContradiction]
    hype_translation: HypeTranslationMatrix
    synthesized_intake: ScopeDiscoveryIntake


_HYPE_TRIGGERS: tuple[tuple[str, str, str], ...] = (
    (
        "replace",
        "Deploy copilot + human-in-the-loop Temporal approval workflow augmenting analysts",
        "Full headcount replacement / unsupervised autonomous legal & ERP sign-off",
    ),
    (
        "100%",
        "Target >=96% shadow trajectory accuracy with calibrated RAG abstention on ambiguous cases",
        "Unbounded 100% zero-escalation autonomy on unindexed legacy edge cases",
    ),
    (
        "every",
        "Ingest top 2 high-ROI bounded corpora (SAP POs + M&A / Policy docs) with Merkle sync",
        "Enterprise-wide ingestion of every historical department share drive in Week 1",
    ),
    (
        "fine-tune",
        "Deploy permission-filtered Hybrid RAG + Cross-Encoder reranking + Multi-LoRA routing",
        "Custom pre-training / full-weight 70B foundation model fine-tuning before baseline evals",
    ),
)


class StakeholderDiscoverySession:
    """Synthesizes multi-role stakeholder interviews into conflict-free 4-week SOW intakes."""

    def synthesize(
        self,
        *,
        client_name: str,
        interviews: list[StakeholderInterviewResponse],
        compliance_regimes: list[
            Literal["SOC2", "PCI_DSS", "HIPAA", "SEC_FINRA_MNPI", "FEDRAMP_HIGH"]
        ],
        legacy_sources: list[
            Literal[
                "SAP_SOAP",
                "ORACLE_ERP",
                "COBOL_MAINFRAME",
                "DB2_CDC",
                "SCANNED_PDFS",
                "SHAREPOINT",
            ]
        ],
        peak_concurrent_users: int = 250,
        corpus_document_count: int = 50_000,
    ) -> DiscoverySynthesisResult:
        if not interviews:
            raise ValueError("Discovery synthesis requires >= 1 stakeholder interview")

        contradictions: list[StakeholderContradiction] = []
        airgap_roles = [i.role for i in interviews if i.mandates_airgap_zero_egress]
        public_llm_roles = [i.role for i in interviews if i.prefers_public_saas_llm_for_cost]

        if airgap_roles and public_llm_roles:
            contradictions.append(
                StakeholderContradiction(
                    roles_involved=sorted(set(airgap_roles + public_llm_roles)),
                    issue_code="CISO_AIRGAP_VS_CFO_PUBLIC_SAAS",
                    summary=(
                        f"{airgap_roles} mandated zero-egress air-gapped VPC while "
                        f"{public_llm_roles} requested public SaaS LLM APIs to reduce GPU CapEx."
                    ),
                    fde_mediation_decision=(
                        "Enforce CISO air-gap boundary using quantized L40S AWQ 8B triage + "
                        "conformal cascade to cut self-hosted GPU BOM cost by ~55%."
                    ),
                )
            )

        ciso_caps = [
            i.max_acceptable_autonomous_usd
            for i in interviews
            if i.max_acceptable_autonomous_usd is not None
        ]
        ops_wants = [
            i.desired_autonomous_write_usd
            for i in interviews
            if i.desired_autonomous_write_usd is not None
        ]
        effective_write_usd = max(ops_wants) if ops_wants else 0.0
        if ciso_caps and ops_wants and max(ops_wants) > min(ciso_caps):
            cap_val = min(ciso_caps)
            contradictions.append(
                StakeholderContradiction(
                    roles_involved=["CISO", "OPS_LEAD"],
                    issue_code="AUTONOMOUS_AUTHORITY_CEILING_CLASH",
                    summary=(
                        f"Operations requested USD {max(ops_wants):,.0f} autonomous writes, "
                        f"exceeding CISO ceiling of USD {cap_val:,.0f}."
                    ),
                    fde_mediation_decision=(
                        f"Bound autonomous MCP ceiling at USD {cap_val:,.0f} and route higher "
                        "amounts through P7 Temporal Slack/Teams M-of-N Quorum + WebAuthn."
                    ),
                )
            )
            effective_write_usd = max(cap_val, 1.0)

        readiness = 100
        if not all(i.legacy_data_documented_and_accessible for i in interviews):
            readiness -= 25
        if not all(i.sso_idp_ready for i in interviews):
            readiness -= 20
        readiness -= 10 * len(contradictions)
        readiness = max(15, min(100, readiness))

        combined_asks = " ".join(i.raw_executive_ask for i in interviews if i.raw_executive_ask).strip()
        exec_hype = combined_asks or f"Deploy governed enterprise AI copilot for {client_name}"
        pilot_items: list[str] = []
        deferred_items: list[str] = []
        lower_hype = exec_hype.lower()
        for keyword, pilot_str, defer_str in _HYPE_TRIGGERS:
            if keyword in lower_hype:
                pilot_items.append(pilot_str)
                deferred_items.append(defer_str)
        if not pilot_items:
            pilot_items.append(
                "4-week production VPC deployment of SSO RBAC, Force-RLS RAG, and 500-ticket Shadow Gate"
            )
            deferred_items.append("Multi-region active-active cross-continent ERP federation")

        intake = ScopeDiscoveryIntake(
            client_name=client_name,
            executive_objective=pilot_items[0],
            compliance_regimes=compliance_regimes,
            air_gapped_vpc_required=bool(airgap_roles),
            requested_hosted_public_llm_api=bool(public_llm_roles) and not bool(airgap_roles),
            legacy_sources=legacy_sources,
            peak_concurrent_users=peak_concurrent_users,
            corpus_document_count=corpus_document_count,
            autonomous_write_max_usd=effective_write_usd,
        )
        return DiscoverySynthesisResult(
            client_name=client_name,
            readiness_score=readiness,
            contradictions=contradictions,
            hype_translation=HypeTranslationMatrix(
                original_executive_hype=exec_hype,
                week_1_to_4_pilot_scope=pilot_items,
                phase_2_deferred_scope=deferred_items,
            ),
            synthesized_intake=intake,
        )
