"""Pure policy engine for RFC 8693 monotonic scope/RAR attenuation, cycle checks & DPoP/mTLS."""

from __future__ import annotations

import time
from collections.abc import Iterable, Sequence
from typing import Protocol, TypeVar

from aegis_core.crypto import MAX_DELEGATED_TTL_SECONDS, TokenVerificationError
from aegis_core.models import AuthorizationDetail, ClearanceLevel, DelegatedTokenClaims
from aegis_core.ports import DelegationPolicyError
from sso_delegation_broker.dpop_ssf import DPoPProofVerifier, verify_mtls_cert_thumbprint


class _AgentSubject(Protocol):
    @property
    def agent_id(self) -> str: ...
    @property
    def spiffe_id(self) -> str: ...
    @property
    def active(self) -> bool: ...
    @property
    def allowed_scopes(self) -> Iterable[str]: ...
    @property
    def max_clearance(self) -> ClearanceLevel: ...
    @property
    def max_ttl_seconds(self) -> int: ...


_AgentT = TypeVar("_AgentT", bound=_AgentSubject)


def attenuate_rar_details(
    requested: Sequence[AuthorizationDetail],
    *,
    po_ceiling_usd: float,
    parent_details: tuple[AuthorizationDetail, ...] | None = None,
) -> tuple[AuthorizationDetail, ...]:
    """Monotonically narrow RFC 9396 `authorization_details` against principal/parent limits."""
    parent_by_type = {d.type: d for d in parent_details} if parent_details else None
    attenuated: list[AuthorizationDetail] = []
    for item in requested:
        if parent_by_type is not None and item.type not in parent_by_type:
            continue
        p_detail = parent_by_type[item.type] if parent_by_type is not None else None
        actions = (
            tuple(a for a in item.actions if a in p_detail.actions)
            if p_detail is not None and p_detail.actions
            else item.actions
        )
        max_amt = item.max_amount_usd
        if item.type == "sap_po":
            cap = (
                min(po_ceiling_usd, p_detail.max_amount_usd)
                if p_detail is not None and p_detail.max_amount_usd is not None
                else po_ceiling_usd
            )
            max_amt = cap if max_amt is None else min(max_amt, cap)
        cost_centers = (
            tuple(cc for cc in item.allowed_cost_centers if cc in p_detail.allowed_cost_centers)
            if p_detail is not None and p_detail.allowed_cost_centers
            else item.allowed_cost_centers
        )
        sources = (
            tuple(s for s in item.allowed_sources if s in p_detail.allowed_sources)
            if p_detail is not None and p_detail.allowed_sources
            else item.allowed_sources
        )
        attenuated.append(
            AuthorizationDetail(
                type=item.type, actions=actions, max_amount_usd=max_amt,
                allowed_cost_centers=cost_centers, allowed_sources=sources,
            )
        )
    return tuple(attenuated)


_attenuate_rar_details = attenuate_rar_details


class DelegationAttenuationPolicy:
    """Information-expert policy evaluating monotonic scope, clearance, TTL, RAR & sender bounds."""

    def __init__(
        self, *, max_delegated_ttl_seconds: int = MAX_DELEGATED_TTL_SECONDS, max_delegation_depth: int | None = None
    ) -> None:
        self.max_delegated_ttl_seconds = max_delegated_ttl_seconds
        self.max_delegation_depth = max_delegation_depth

    def validate_active_agent(
        self,
        agent: _AgentT | None,
        *,
        agent_id: str,
        subject_label: str = "Agent",
        inactive_reason: str = "is unregistered or disabled",
    ) -> _AgentT:
        """Ensure target autonomous agent exists and is enabled in the registry."""
        if agent is None or not agent.active:
            raise DelegationPolicyError(
                "unauthorized_client", f"{subject_label} {agent_id!r} {inactive_reason}", status_code=403
            )
        return agent

    def validate_delegation_depth(self, parent_depth: int) -> int:
        """Compute next subdelegation hop depth and enforce optional policy depth ceiling."""
        next_depth = parent_depth + 1
        if self.max_delegation_depth is not None and next_depth > self.max_delegation_depth:
            raise DelegationPolicyError(
                "invalid_request",
                f"Delegation depth {next_depth} exceeds max depth {self.max_delegation_depth}",
                status_code=400,
            )
        return next_depth

    def ensure_acyclic_act_chain(self, *, candidate_spiffe_id: str, parent_claims: DelegatedTokenClaims) -> None:
        """Block subdelegation loops across all SPIFFE identities in the RFC 8693 `act` chain."""
        if candidate_spiffe_id in parent_claims.act.chain_spiffe_ids():
            raise DelegationPolicyError(
                "invalid_request",
                f"Delegation cycle blocked: {candidate_spiffe_id} is already in act chain",
                status_code=400,
            )

    def intersect_scopes(
        self,
        requested_scopes: Sequence[str],
        *,
        grantor_scopes: Iterable[str],
        grantee_allowed_scopes: Iterable[str],
        empty_error_message: str,
    ) -> tuple[list[str], list[str]]:
        """Compute order-preserving monotonic scope intersection and narrowed-out scope list."""
        grantor_set, grantee_set = set(grantor_scopes), set(grantee_allowed_scopes)
        effective_list: list[str] = []
        narrowed_out: list[str] = []
        for scope in dict.fromkeys(requested_scopes):
            (effective_list if scope in grantor_set and scope in grantee_set else narrowed_out).append(scope)
        if not effective_list:
            raise DelegationPolicyError("invalid_scope", empty_error_message, status_code=403)
        return effective_list, narrowed_out

    def compute_effective_clearance(
        self, grantor_clearance: ClearanceLevel, grantee_max_clearance: ClearanceLevel
    ) -> ClearanceLevel:
        """Monotonically cap security clearance at `min(grantor, grantee)`."""
        return ClearanceLevel(min(int(grantor_clearance), int(grantee_max_clearance)))

    def compute_effective_ttl(
        self,
        *,
        requested_ttl_seconds: int,
        agent_max_ttl_seconds: int,
        parent_exp_epoch: int | None = None,
        now_epoch: int | None = None,
    ) -> int:
        """Bound delegated JWT lifetime by request, agent cap, parent expiry, and hard 5m ceiling."""
        if parent_exp_epoch is not None:
            now = now_epoch if now_epoch is not None else int(time.time())
            remaining_parent_ttl = max(0, parent_exp_epoch - now)
            if remaining_parent_ttl < 1:
                raise DelegationPolicyError("invalid_grant", "Parent token expired", status_code=401)
            return min(
                requested_ttl_seconds, agent_max_ttl_seconds, remaining_parent_ttl, self.max_delegated_ttl_seconds
            )
        return min(requested_ttl_seconds, agent_max_ttl_seconds, self.max_delegated_ttl_seconds)

    def attenuate_rar(
        self,
        requested: Sequence[AuthorizationDetail],
        *,
        po_ceiling_usd: float,
        parent_details: tuple[AuthorizationDetail, ...] | None = None,
    ) -> tuple[AuthorizationDetail, ...]:
        """Delegate RFC 9396 Rich Authorization Requests narrowing."""
        return attenuate_rar_details(requested, po_ceiling_usd=po_ceiling_usd, parent_details=parent_details)

    def validate_exchange_dpop(
        self,
        *,
        dpop_verifier: DPoPProofVerifier,
        dpop_proof_jwt: str | None,
        dpop_jkt: str | None,
        http_method: str,
        http_url: str,
        now_epoch: int | None = None,
    ) -> None:
        """Verify optional RFC 9449 DPoP proof presented during initial token exchange."""
        if dpop_proof_jwt is None:
            return
        if not dpop_jkt:
            raise DelegationPolicyError(
                "invalid_dpop_proof", "dpop_jkt thumbprint required when presenting DPoP proof header", status_code=400
            )
        try:
            dpop_verifier.verify_proof(
                dpop_proof_jwt, expected_htm=http_method, expected_htu=http_url,
                expected_jkt=dpop_jkt, now_epoch=now_epoch,
            )
        except TokenVerificationError as exc:
            raise DelegationPolicyError("invalid_dpop_proof", str(exc), status_code=401) from exc

    def validate_presented_sender_constraints(
        self,
        *,
        claims: DelegatedTokenClaims,
        access_token: str,
        dpop_verifier: DPoPProofVerifier,
        dpop_proof_jwt: str | None = None,
        expected_htm: str | None = None,
        expected_htu: str | None = None,
        presented_mtls_x5t_s256: str | None = None,
        required_scope: str | None = None,
        now_epoch: int | None = None,
    ) -> None:
        """Verify sender-constrained DPoP (`cnf.jkt`), mTLS (`cnf.x5t#S256`), and required scope."""
        if claims.cnf_jkt is not None and expected_htm is not None and expected_htu is not None:
            if not dpop_proof_jwt:
                raise TokenVerificationError("Sender-constrained token requires DPoP proof header")
            dpop_verifier.verify_proof(
                dpop_proof_jwt, expected_htm=expected_htm, expected_htu=expected_htu,
                expected_jkt=claims.cnf_jkt, access_token=access_token, now_epoch=now_epoch,
            )
        verify_mtls_cert_thumbprint(claims.cnf_x5t_s256, presented_mtls_x5t_s256)
        if required_scope is not None and required_scope not in claims.scopes:
            raise DelegationPolicyError(
                "insufficient_scope", f"Delegated token lacks required scope {required_scope!r}", status_code=403
            )
