"""Domain Service for Project 12 Admin Control Plane (Canary, Two-Person Rule, SCIM & Explain).

Programs strictly against `aegis_core.ports` (`ShadowEvaluationPort`, `FinOpsReportPort`,
`TokenVerifierPort`, `AuditLedgerPort`, `ReBACDirectoryStorePort`, `RevocationStorePort`)
with zero concrete sibling-service coupling (Hexagonal Ports & Adapters + GRASP Controller).
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from admin_control_plane.app import create_admin_control_plane_app
from admin_control_plane.canary_and_governance import (
    CanaryRolloutController,
    CanaryStatusView,
    DualControlGovernanceRegistry,
    DualControlProposal,
    PolicyExplainPlanResult,
    explain_zero_plaintext_policy_access,
    export_signed_worm_audit_bundle,
    sync_scim2_group_payload,
)
from admin_control_plane.prompt_governance import (
    DEFAULT_PRODUCTION_SYSTEM_PROMPT,
    PromptAndConfigCatalog,
    PromptPromotionError,
    PromptVersionRecord,
    RuntimeTenantConfig,
    TraceSpanSummary,
    summarize_otel_spans,
)
from admin_control_plane.scim_directory import SCIMDirectoryManager, SCIMUserResource
from admin_control_plane.secret_vault import (
    EnvelopeConnectorSecretStore,
    MaskedConnectorSecret,
)
from aegis_core.crypto import SigningKeyPair
from aegis_core.models import (
    AuditEventType,
    ClearanceLevel,
    DepartmentROIReport,
    HistoricalSupportTicket,
    ReBACGroupHierarchyEdge,
    ReBACTuple,
)
from aegis_core.ports import (
    AuditLedgerPort,
    FinOpsReportPort,
    ReBACDirectoryStorePort,
    RevocationStorePort,
    ShadowEvaluationPort,
    TokenVerifierPort,
)
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from aegis_core.telemetry import AegisTelemetry


class ControlPlaneService:
    """Governs prompt rollouts, canary SLOs, Two-Person Rule KMS, SCIM 2.0, Explain & WORM SIEM."""

    def __init__(
        self,
        *,
        broker: TokenVerifierPort,
        replay_harness: ShadowEvaluationPort,
        golden_tickets: list[HistoricalSupportTicket],
        finops_engine: FinOpsReportPort,
        telemetry: AegisTelemetry,
        audit_ledger: AuditLedgerPort,
        kms_master_key: bytes | None = None,
        worm_signing_key: SigningKeyPair | None = None,
        sli_registry: SLIRegistry | None = None,
        db_path: Path | None = None,
        directory_store: ReBACDirectoryStorePort | None = None,
        revocation_store: RevocationStorePort | None = None,
    ) -> None:
        self._broker = broker
        self._replay = replay_harness
        self._tickets = golden_tickets
        self._finops = finops_engine
        self._telemetry = telemetry
        self._audit = audit_ledger
        self._secrets = EnvelopeConnectorSecretStore(kms_master_key)
        self._worm_key = worm_signing_key or SigningKeyPair.generate_es256()
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY
        self._catalog = PromptAndConfigCatalog(db_path=db_path)
        self.canary = CanaryRolloutController(
            baseline_version_id=self._catalog.active_production_version_id()
        )
        self.dual_control = DualControlGovernanceRegistry()
        self._directory_store = directory_store
        self.scim = SCIMDirectoryManager(
            directory_store=directory_store, revocation_store=revocation_store
        )
        self._lock = threading.RLock()
        self._rebac_tuples: list[ReBACTuple] = []
        self._hierarchy_edges: list[ReBACGroupHierarchyEdge] = []

    def create_prompt_draft(
        self,
        *,
        bearer_token: str,
        system_prompt: str,
    ) -> PromptVersionRecord:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:prompts:write"
        )
        return self._catalog.create_draft(system_prompt=system_prompt, author_sub=claims.sub)

    def promote_prompt_version(
        self,
        *,
        bearer_token: str,
        version_id: str,
    ) -> PromptVersionRecord:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:prompts:write"
        )
        candidate = self._catalog.get_prompt_or_raise(version_id, label="prompt")
        summary = self._replay.evaluate_prompt_candidate(
            prompt_version_id=candidate.version_id,
            system_prompt=candidate.system_prompt,
            tickets=self._tickets,
        )
        if not summary.release_gate_passed:
            self._audit.append(
                tenant_id=claims.tenant_id,
                event_type=AuditEventType.PROMPT_VERSION_PROMOTED,
                human_subject=claims.sub,
                actor_id=claims.act.sub,
                jti=claims.jti,
                decision="DENY",
                detail={
                    "version_id": version_id,
                    "accuracy": summary.trajectory_accuracy,
                    "policy_violations": summary.policy_violations,
                },
            )
            raise PromptPromotionError(
                f"Promotion blocked by Shadow Replay Gate: accuracy={summary.trajectory_accuracy:.2%}, "
                f"policy_violations={summary.policy_violations}",
                replay_summary=summary,
            )

        promoted_record = self._catalog.mark_promoted(version_id=version_id, summary=summary)
        self.canary.set_baseline(version_id)
        self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.PROMPT_VERSION_PROMOTED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW",
            detail={
                "version_id": version_id,
                "accuracy": summary.trajectory_accuracy,
                "ci99_lower": summary.accuracy_ci99_lower,
                "tickets_tested": summary.total_tickets,
            },
        )
        return promoted_record

    def configure_canary_stage(
        self,
        *,
        bearer_token: str,
        canary_version_id: str,
        weight_pct: int,
    ) -> CanaryStatusView:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:prompts:write"
        )
        candidate = self._catalog.get_prompt_or_raise(canary_version_id, label="canary")
        summary = self._replay.evaluate_prompt_candidate(
            prompt_version_id=candidate.version_id,
            system_prompt=candidate.system_prompt,
            tickets=self._tickets,
        )
        if not summary.release_gate_passed:
            raise PromptPromotionError(
                f"Canary stage blocked by Shadow Replay Gate ({summary.trajectory_accuracy:.2%})",
                replay_summary=summary,
            )
        view = self.canary.configure_canary(
            canary_version_id=canary_version_id, weight_pct=weight_pct
        )
        self._sli.set_gauge(
            "aegis_canary_traffic_weight_pct",
            float(view.canary_weight_pct),
            {"tenant": claims.tenant_id},
        )
        return view

    def record_canary_sample(
        self,
        *,
        tenant_id: str,
        is_error: bool,
        latency_ms: float,
    ) -> CanaryStatusView:
        rolled_back, view = self.canary.record_canary_outcome(
            is_error=is_error, latency_ms=latency_ms
        )
        if rolled_back:
            self._sli.inc_counter("aegis_canary_auto_rollbacks_total", 1.0, {"tenant": tenant_id})
            self._audit.append(
                tenant_id=tenant_id,
                event_type=AuditEventType.CANARY_AUTO_ROLLED_BACK,
                human_subject="sre_slo_watchdog",
                actor_id="admin-control-plane",
                jti=None,
                decision="REVOKE",
                detail={"reason": view.last_rollback_reason or "slo_breach"},
            )
        return view

    def rotate_connector_secret(
        self,
        *,
        bearer_token: str,
        connector_name: str,
        raw_secret: str,
    ) -> MaskedConnectorSecret:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self._secrets.rotate(
            tenant_id=claims.tenant_id,
            connector_name=connector_name,
            raw_secret=raw_secret,
            updated_by=claims.sub,
        )

    def propose_dual_control_secret_rotation(
        self,
        *,
        bearer_token: str,
        connector_name: str,
        raw_secret: str,
    ) -> DualControlProposal:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self.dual_control.propose(
            action_type="ROTATE_PROD_KMS_SECRET",
            target_resource=connector_name,
            secret_or_payload=raw_secret,
            proposer_sub=claims.sub,
        )

    def approve_dual_control_secret_rotation(
        self,
        *,
        bearer_token: str,
        proposal_id: str,
    ) -> tuple[DualControlProposal, MaskedConnectorSecret]:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        approved, raw_secret = self.dual_control.approve_and_release(
            proposal_id=proposal_id, co_signer_sub=claims.sub
        )
        masked = self._secrets.rotate(
            tenant_id=claims.tenant_id,
            connector_name=approved.target_resource,
            raw_secret=raw_secret,
            updated_by=f"{approved.proposer_sub}+{claims.sub}",
        )
        self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.DUAL_CONTROL_APPROVED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW",
            detail={
                "proposal_id": proposal_id,
                "proposer": approved.proposer_sub,
                "co_signer": claims.sub,
                "connector": approved.target_resource,
            },
        )
        return approved, masked

    def sync_scim2_group(
        self,
        *,
        bearer_token: str,
        scim_group: dict[str, Any],
        granted_document_ids: list[str] | None = None,
    ) -> dict[str, int]:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        edges, tuples = sync_scim2_group_payload(
            tenant_id=claims.tenant_id,
            scim_group=scim_group,
            granted_document_ids=granted_document_ids,
        )
        with self._lock:
            self._hierarchy_edges.extend(edges)
            self._rebac_tuples.extend(tuples)
        if self._directory_store is not None:
            self._directory_store.upsert_rebac_hierarchy_and_tuples(edges=edges, tuples=tuples)
        return {"hierarchy_edges_synced": len(edges), "rebac_tuples_synced": len(tuples)}

    def scim_create_user(
        self,
        *,
        bearer_token: str,
        payload: dict[str, Any],
    ) -> SCIMUserResource:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        created = self.scim.create_user(tenant_id=claims.tenant_id, payload=payload)
        if created.active and created.groups:
            with self._lock:
                for grp in created.groups:
                    self._hierarchy_edges.append(
                        ReBACGroupHierarchyEdge(
                            tenant_id=claims.tenant_id,
                            parent_group=grp,
                            child_type="user",
                            child_id=created.userName,
                        )
                    )
        return created

    def scim_list_users(
        self,
        *,
        bearer_token: str,
        scim_filter: str | None = None,
        start_index: int = 1,
        count: int = 50,
    ) -> dict[str, Any]:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self.scim.list_users(
            tenant_id=claims.tenant_id,
            scim_filter=scim_filter,
            start_index=start_index,
            count=count,
        )

    def scim_patch_user(
        self,
        *,
        bearer_token: str,
        user_id: str,
        patch_payload: dict[str, Any],
    ) -> SCIMUserResource:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self.scim.patch_user(
            tenant_id=claims.tenant_id, user_id=user_id, patch_payload=patch_payload
        )

    def scim_delete_user(
        self,
        *,
        bearer_token: str,
        user_id: str,
    ) -> dict[str, Any]:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self.scim.delete_user(tenant_id=claims.tenant_id, user_id=user_id)

    def get_runtime_config(self, *, bearer_token: str) -> RuntimeTenantConfig:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self._catalog.get_config(claims.tenant_id)

    def update_runtime_config(
        self,
        *,
        bearer_token: str,
        llm_temperature: float = 0.1,
        rag_min_relevance_score: float = 0.0,
        autonomous_po_ceiling_usd: float = 50_000.0,
        canary_max_error_rate: float = 0.02,
        enable_local_failover: bool = True,
        enable_uuid_pii_surrogates: bool = False,
    ) -> RuntimeTenantConfig:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self._catalog.upsert_config(
            RuntimeTenantConfig(
                tenant_id=claims.tenant_id,
                llm_temperature=llm_temperature,
                rag_min_relevance_score=rag_min_relevance_score,
                autonomous_po_ceiling_usd=autonomous_po_ceiling_usd,
                canary_max_error_rate=canary_max_error_rate,
                enable_local_failover=enable_local_failover,
                enable_uuid_pii_surrogates=enable_uuid_pii_surrogates,
                updated_by=claims.sub,
                updated_at=datetime.now(tz=UTC),
            )
        )

    def register_policy_metadata_for_explain(
        self,
        *,
        tuples: list[ReBACTuple],
        edges: list[ReBACGroupHierarchyEdge] | None = None,
    ) -> None:
        with self._lock:
            self._rebac_tuples.extend(tuples)
            if edges:
                self._hierarchy_edges.extend(edges)

    def explain_policy_access(
        self,
        *,
        bearer_token: str,
        subject_id: str,
        direct_groups: list[str],
        subject_clearance: ClearanceLevel,
        document_id: str,
        document_clearance_required: ClearanceLevel,
    ) -> PolicyExplainPlanResult:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        with self._lock:
            tuples = list(self._rebac_tuples)
            edges = list(self._hierarchy_edges)
        return explain_zero_plaintext_policy_access(
            tenant_id=claims.tenant_id,
            subject_id=subject_id,
            direct_groups=direct_groups,
            subject_clearance=subject_clearance,
            document_id=document_id,
            document_tenant_id=claims.tenant_id,
            document_clearance_required=document_clearance_required,
            rebac_tuples=tuples,
            hierarchy_edges=edges,
        )

    def export_worm_audit_bundle(self, *, bearer_token: str) -> dict[str, Any]:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        records = [r for r in self._audit.list_records() if r.tenant_id == claims.tenant_id]
        return export_signed_worm_audit_bundle(
            signing_key=self._worm_key,
            tenant_id=claims.tenant_id,
            records=records,
        )

    def canary_status(self) -> CanaryStatusView:
        """Tell-Don't-Ask facade returning current canary rollout state."""
        return self.canary.status()

    def route_prompt_version(self, tenant_id: str, subject_id: str) -> str:
        """Tell-Don't-Ask facade resolving active prompt version for `(tenant_id, subject_id)`."""
        return self.canary.route_version(tenant_id, subject_id)

    def inspect_otel_traces(self, *, bearer_token: str) -> list[TraceSpanSummary]:
        self._broker.verify_and_check_revocation(bearer_token, required_scope="admin:traces:read")
        return summarize_otel_spans(self._telemetry.finished_spans())

    def get_finops_dashboard(self, *, bearer_token: str) -> list[DepartmentROIReport]:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        return self._finops.department_roi_reports(claims.tenant_id)


__all__ = [
    "DEFAULT_PRODUCTION_SYSTEM_PROMPT",
    "CanaryStatusView",
    "ControlPlaneService",
    "DualControlProposal",
    "MaskedConnectorSecret",
    "PolicyExplainPlanResult",
    "PromptPromotionError",
    "PromptVersionRecord",
    "RuntimeTenantConfig",
    "SCIMDirectoryManager",
    "SCIMUserResource",
    "TraceSpanSummary",
    "create_admin_control_plane_app",
]
