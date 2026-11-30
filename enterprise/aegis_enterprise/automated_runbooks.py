"""Enterprise V3 Stage 12: Audited Day-2 Automated Runbook Executor & VPC GameDay Probe.

Governed by `enterprise/LICENSE.ENTERPRISE`. Requires a valid offline `aegis-entitlement+jwt`
token with `feature="automated_runbooks"` plus `admin:control_plane` delegated scope.
"""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
from pydantic import BaseModel, ConfigDict

from aegis_core.edition import EnterpriseLicenseVerifier
from aegis_core.models import AuditEventType
from aegis_core.ports import AuditLedgerPort, KeyRotatorPort


class RunbookExecutionReceipt(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    runbook_id: str
    tenant_id: str
    executed_by: str
    executed_at: datetime
    succeeded: bool
    summary: str
    audit_entry_hash: str


class EndpointProbeOutcome(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    service_name: str
    healthz_ok: bool
    readyz_ok: bool
    metrics_exposed: bool
    unauth_rejected_401: bool


class GameDayEndpointProbeReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    all_invariants_passed: bool
    outcomes: list[EndpointProbeOutcome]
    audit_entry_hash: str


class AutomatedRunbookExecutor:
    """Executes deterministic, cryptographically audited Day-2 SRE operational runbooks."""

    def __init__(
        self,
        *,
        license_verifier: EnterpriseLicenseVerifier,
        broker: KeyRotatorPort,
        audit_ledger: AuditLedgerPort,
    ) -> None:
        self._license = license_verifier
        self._broker = broker
        self._audit = audit_ledger

    def execute_zero_downtime_key_rollover(
        self,
        *,
        license_jwt: str | None,
        bearer_token: str,
    ) -> RunbookExecutionReceipt:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        self._license.require_feature(
            license_jwt, feature="automated_runbooks", tenant_id=claims.tenant_id
        )

        before_kids = {str(k.get("kid")) for k in self._broker.public_jwks().get("keys", [])}
        new_kid = self._broker.rotate_signing_key(tenant_id=claims.tenant_id)
        after_kids = {str(k.get("kid")) for k in self._broker.public_jwks().get("keys", [])}

        # Verify both new active key AND prior grace keys remain published in JWKS
        grace_preserved = new_kid in after_kids and before_kids.issubset(after_kids)
        rec = self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.KEYRING_ROTATED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW" if grace_preserved else "DENY",
            detail={
                "runbook": "RB-01-ZERO-DOWNTIME-KEY-ROLLOVER",
                "new_kid": new_kid,
                "jwks_key_count": len(after_kids),
                "grace_keys_preserved": grace_preserved,
            },
        )
        return RunbookExecutionReceipt(
            runbook_id="RB-01-ZERO-DOWNTIME-KEY-ROLLOVER",
            tenant_id=claims.tenant_id,
            executed_by=claims.sub,
            executed_at=datetime.now(tz=UTC),
            succeeded=grace_preserved,
            summary=f"Rotated signing key to {new_kid}; {len(after_kids)} keys active in JWKS ring",
            audit_entry_hash=rec.entry_hash,
        )

    def execute_compromised_agent_quarantine(
        self,
        *,
        license_jwt: str | None,
        bearer_token: str,
        target_agent_id: str,
        incident_id: str,
    ) -> RunbookExecutionReceipt:
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        self._license.require_feature(
            license_jwt, feature="automated_runbooks", tenant_id=claims.tenant_id
        )

        revoked_count, _ = self._broker.killswitch_agent(
            tenant_id=claims.tenant_id,
            agent_id=target_agent_id,
            reason=f"automated_runbook_quarantine:{incident_id}",
        )
        chain_ok, chain_msg = self._audit.verify_integrity()
        rec = self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.AGENT_KILLSWITCH,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="REVOKE",
            detail={
                "runbook": "RB-02-AGENT-QUARANTINE",
                "target_agent_id": target_agent_id,
                "incident_id": incident_id,
                "revoked_tokens": revoked_count,
                "audit_chain_intact": chain_ok,
            },
        )
        return RunbookExecutionReceipt(
            runbook_id="RB-02-AGENT-QUARANTINE",
            tenant_id=claims.tenant_id,
            executed_by=claims.sub,
            executed_at=datetime.now(tz=UTC),
            succeeded=chain_ok,
            summary=(
                f"Quarantined {target_agent_id} ({revoked_count} active tokens revoked); {chain_msg}"
            ),
            audit_entry_hash=rec.entry_hash,
        )

    def execute_vpc_gameday_probes(
        self,
        *,
        license_jwt: str | None,
        bearer_token: str,
        protected_routes_by_service: dict[str, tuple[httpx.Client, str, str]],
    ) -> GameDayEndpointProbeReport:
        """Probe live service endpoints `(client, method, protected_path)` inside customer VPC."""
        claims = self._broker.verify_and_check_revocation(
            bearer_token, required_scope="admin:control_plane"
        )
        self._license.require_feature(
            license_jwt, feature="automated_runbooks", tenant_id=claims.tenant_id
        )

        outcomes: list[EndpointProbeOutcome] = []
        for svc_name, (client, method, protected_path) in sorted(
            protected_routes_by_service.items()
        ):
            hz = client.get("/healthz").status_code == 200
            rz = client.get("/readyz").status_code == 200
            mx_resp = client.get("/metrics")
            mx = mx_resp.status_code == 200 and "aegis_http_" in mx_resp.text
            unauth_code = client.request(method, protected_path, json={}).status_code
            outcomes.append(
                EndpointProbeOutcome(
                    service_name=svc_name,
                    healthz_ok=hz,
                    readyz_ok=rz,
                    metrics_exposed=mx,
                    unauth_rejected_401=unauth_code in (401, 403),
                )
            )

        all_ok = all(
            o.healthz_ok and o.readyz_ok and o.metrics_exposed and o.unauth_rejected_401
            for o in outcomes
        )
        rec = self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.PROMPT_VERSION_PROMOTED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW" if all_ok else "DENY",
            detail={
                "runbook": "RB-03-VPC-GAMEDAY-PROBE",
                "services_probed": len(outcomes),
                "all_invariants_passed": all_ok,
            },
        )
        return GameDayEndpointProbeReport(
            tenant_id=claims.tenant_id,
            all_invariants_passed=all_ok,
            outcomes=outcomes,
            audit_entry_hash=rec.entry_hash,
        )
