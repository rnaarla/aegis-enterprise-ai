"""Core RFC 8693 OAuth 2.0 Token Exchange, Multi-Hop Subdelegation, RAR, DPoP & SSF Broker."""

from __future__ import annotations

import threading
import time
from typing import Any, Literal

from aegis_core.crypto import (
    MAX_DELEGATED_TTL_SECONDS,
    JWKSVerifier,
    SigningKeyPair,
    SigningKeyRing,
    TokenVerificationError,
    mint_delegated_jwt,
)
from aegis_core.models import (
    ActorClaim,
    AuditEventType,
    AuthorizationDetail,
    ClearanceLevel,
    DelegatedTokenClaims,
    HumanPrincipal,
    TokenExchangeRequest,
    TokenExchangeResponse,
)
from aegis_core.ports import AgentRegistryPort, AuditLedgerPort, IdentityProviderPort, RevocationStorePort
from aegis_core.ports import DelegationPolicyError as DelegationPolicyError
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from aegis_core.telemetry import AegisTelemetry
from sso_delegation_broker.attenuation_policy import DelegationAttenuationPolicy
from sso_delegation_broker.attenuation_policy import _attenuate_rar_details as _attenuate_rar_details
from sso_delegation_broker.dpop_ssf import DPoPProofVerifier, SSFSecurityEventReceiver


class SSODelegationBroker:
    """Enterprise OIDC/SAML -> 5m Scoped `at+jwt` Broker with DPoP, mTLS, RAR, SSF & Subdelegation."""

    def __init__(
        self,
        *,
        issuer: str = "https://auth.aegis.meridian.fin",
        default_audience: str = "aegis-data-plane",
        idp: IdentityProviderPort,
        agent_registry: AgentRegistryPort,
        revocation_store: RevocationStorePort,
        audit_ledger: AuditLedgerPort,
        signing_key: SigningKeyPair | None = None,
        remote_jwks_url: str | None = None,
        telemetry: AegisTelemetry | None = None,
        trusted_ssf_jwks: dict[str, Any] | None = None,
        ssf_issuer: str = "https://idp.meridian.fin",
        sli_registry: SLIRegistry | None = None,
        attenuation_policy: DelegationAttenuationPolicy | None = None,
    ) -> None:
        self.issuer = issuer
        self.default_audience = default_audience
        self._idp = idp
        self._agents = agent_registry
        self._revocation = revocation_store
        self._audit = audit_ledger
        self._keyring = SigningKeyRing(signing_key, max_retained_keys=8)
        self._rotation_lock = threading.RLock()
        self._telemetry = telemetry or AegisTelemetry("aegis-sso-broker")
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY
        self._dpop_verifier = DPoPProofVerifier(sli_registry=self._sli)
        self._policy = attenuation_policy or DelegationAttenuationPolicy()
        self._verifier = JWKSVerifier(
            issuer=self.issuer,
            expected_audience=self.default_audience,
            jwks=self.public_jwks(),
            jwks_url=remote_jwks_url,
        )
        self._ssf_receiver: SSFSecurityEventReceiver | None = None
        if trusted_ssf_jwks is not None:
            self.configure_ssf_receiver(trusted_idp_jwks=trusted_ssf_jwks, ssf_issuer=ssf_issuer)

    def configure_ssf_receiver(
        self, *, trusted_idp_jwks: dict[str, Any], ssf_issuer: str = "https://idp.meridian.fin"
    ) -> None:
        self._ssf_receiver = SSFSecurityEventReceiver(
            trusted_idp_jwks=trusted_idp_jwks, expected_issuer=ssf_issuer, expected_audience=self.issuer,
            revocation_store=self._revocation, audit_ledger=self._audit, sli_registry=self._sli,
        )

    def public_jwks(self) -> dict[str, Any]:
        """Publish RFC 7517 JWKS containing active signing key + retained rollover grace keys."""
        return self._keyring.public_jwks()

    def rotate_signing_key(self, *, tenant_id: str = "system") -> str:
        """Zero-downtime signing key rollover; pre-stages public JWK before switching signer."""
        with self._rotation_lock:
            candidate = SigningKeyPair.generate_es256()
            self._verifier.reload_jwks({"keys": [candidate.public_jwk, *self.public_jwks()["keys"]]})
            new_key = self._keyring.rotate(candidate)
            self._verifier.reload_jwks(self.public_jwks())
        self._sli.inc_counter("aegis_keyring_rotations_total", 1.0)
        self._audit.append(
            tenant_id=tenant_id, event_type=AuditEventType.KEYRING_ROTATED,
            human_subject="kms_rotation_daemon", actor_id="sso-delegation-broker", jti=None,
            decision="ALLOW", detail={"new_active_kid": new_key.kid, "retained_keys": len(self.public_jwks()["keys"])},
        )
        return new_key.kid

    def _record_exchange_denial(
        self, *, tenant_id: str, human_subject: str, actor_id: str, detail: dict[str, Any]
    ) -> None:
        self._audit.append(
            tenant_id=tenant_id, event_type=AuditEventType.TOKEN_EXCHANGE_DENIED,
            human_subject=human_subject, actor_id=actor_id, jti=None, decision="DENY", detail=detail,
        )

    def _assert_act_chain_unrevoked(self, claims: DelegatedTokenClaims) -> None:
        curr_act = claims.act
        while True:
            revoked, reason = self._revocation.is_revoked(claims.jti, claims.sub, curr_act.client_id)
            if revoked:
                raise TokenVerificationError(f"Delegated token revoked ({reason})")
            if curr_act.act is None:
                break
            curr_act = curr_act.act

    def _mint_and_finalize(
        self,
        *,
        audience: str,
        principal: HumanPrincipal,
        agent_spiffe_id: str,
        agent_id: str,
        effective_scopes: list[str],
        narrowed_out_scopes: list[str],
        effective_clearance: ClearanceLevel,
        ttl_seconds: int,
        attenuated_rar: tuple[AuthorizationDetail, ...],
        grant_label: str,
        delegation_depth: int,
        audit_event: AuditEventType,
        audit_detail: dict[str, Any],
        dpop_jkt: str | None = None,
        mtls_cert_thumbprint_s256: str | None = None,
        parent_actor: ActorClaim | None = None,
        max_exp_epoch: int | None = None,
        now_epoch: int | None = None,
        compute_expires_from_exp: int | None = None,
    ) -> TokenExchangeResponse:
        try:
            token, jti, exp_epoch = mint_delegated_jwt(
                signing_key=self._keyring.active_key, issuer=self.issuer, audience=audience,
                principal=principal, agent_spiffe_id=agent_spiffe_id, agent_client_id=agent_id,
                effective_scopes=tuple(effective_scopes), effective_clearance=effective_clearance,
                ttl_seconds=ttl_seconds, dpop_jkt=dpop_jkt,
                mtls_cert_thumbprint_s256=mtls_cert_thumbprint_s256,
                authorization_details=attenuated_rar, parent_actor=parent_actor,
                max_exp_epoch=max_exp_epoch, now_epoch=now_epoch,
            )
        except ValueError as exc:
            raise DelegationPolicyError("invalid_request", str(exc), status_code=400) from exc

        expires_in = ttl_seconds if compute_expires_from_exp is None else exp_epoch - compute_expires_from_exp
        if compute_expires_from_exp is not None:
            audit_detail["ttl_seconds"] = expires_in
        self._revocation.register_issued_token(
            jti=jti, human_subject=principal.subject_id, agent_id=agent_id, exp_epoch=exp_epoch
        )
        token_type: Literal["Bearer", "DPoP"] = "DPoP" if dpop_jkt else "Bearer"
        self._sli.inc_counter(
            "aegis_tokens_minted_total", 1.0, {"grant": grant_label, "token_type": token_type}
        )
        audit_rec = self._audit.append(
            tenant_id=principal.tenant_id, event_type=audit_event, human_subject=principal.subject_id,
            actor_id=agent_spiffe_id, jti=jti, decision="ALLOW", detail=audit_detail,
        )
        return TokenExchangeResponse(
            access_token=token, token_type=token_type, expires_in=expires_in,
            scope=" ".join(effective_scopes), jti=jti, effective_clearance=effective_clearance,
            narrowed_out_scopes=narrowed_out_scopes, audit_entry_hash=audit_rec.entry_hash,
            authorization_details=list(attenuated_rar), delegation_depth=delegation_depth,
        )

    def exchange_token(
        self,
        req: TokenExchangeRequest,
        *,
        dpop_proof_jwt: str | None = None,
        http_method: str = "POST",
        http_url: str = "https://auth.aegis.meridian.fin/v1/oauth/token",
        now_epoch: int | None = None,
    ) -> TokenExchangeResponse:
        """Validate upstream human token, optional DPoP proof, RAR, and issue 5m `at+jwt`."""
        with self._telemetry.span(
            "aegis.oauth.token_exchange",
            {"aegis.agent_id": req.agent_id, "aegis.token_type": req.subject_token_type},
        ):
            self._policy.validate_exchange_dpop(
                dpop_verifier=self._dpop_verifier, dpop_proof_jwt=dpop_proof_jwt,
                dpop_jkt=req.dpop_jkt, http_method=http_method, http_url=http_url, now_epoch=now_epoch,
            )
            try:
                principal = self._idp.verify_subject_token(req.subject_token, req.subject_token_type)
            except Exception as exc:
                self._record_exchange_denial(
                    tenant_id="unknown", human_subject="unverified", actor_id=req.agent_id,
                    detail={"reason": f"upstream_auth_failed:{exc}"},
                )
                raise DelegationPolicyError(
                    "invalid_grant", f"Upstream IdP credential rejected: {exc}", status_code=401
                ) from exc

            try:
                agent = self._policy.validate_active_agent(
                    self._agents.get_agent(req.agent_id), agent_id=req.agent_id
                )
            except DelegationPolicyError:
                self._record_exchange_denial(
                    tenant_id=principal.tenant_id, human_subject=principal.subject_id,
                    actor_id=req.agent_id, detail={"reason": "unregistered_or_disabled_agent"},
                )
                raise

            revoked, rev_reason = self._revocation.is_revoked("precheck", principal.subject_id, agent.agent_id)
            if revoked:
                self._record_exchange_denial(
                    tenant_id=principal.tenant_id, human_subject=principal.subject_id,
                    actor_id=agent.spiffe_id, detail={"reason": rev_reason or "revoked"},
                )
                raise DelegationPolicyError(
                    "invalid_grant", f"Delegation blocked by active revocation: {rev_reason}", status_code=403
                )

            try:
                effective_list, narrowed_out = self._policy.intersect_scopes(
                    req.requested_scopes, grantor_scopes=principal.scopes,
                    grantee_allowed_scopes=agent.allowed_scopes,
                    empty_error_message=(
                        "Zero authorized scopes remain after intersecting human and agent boundaries"
                    ),
                )
            except DelegationPolicyError:
                self._record_exchange_denial(
                    tenant_id=principal.tenant_id, human_subject=principal.subject_id,
                    actor_id=agent.spiffe_id,
                    detail={"reason": "empty_scope_intersection", "requested": req.requested_scopes},
                )
                raise

            effective_clearance = self._policy.compute_effective_clearance(
                principal.clearance, agent.max_clearance
            )
            effective_ttl = self._policy.compute_effective_ttl(
                requested_ttl_seconds=req.requested_ttl_seconds, agent_max_ttl_seconds=agent.max_ttl_seconds
            )
            attenuated_rar = self._policy.attenuate_rar(
                req.authorization_details, po_ceiling_usd=float(principal.po_approval_limit_usd)
            )
            return self._mint_and_finalize(
                audience=req.audience, principal=principal, agent_spiffe_id=agent.spiffe_id,
                agent_id=agent.agent_id, effective_scopes=effective_list, narrowed_out_scopes=narrowed_out,
                effective_clearance=effective_clearance, ttl_seconds=effective_ttl,
                attenuated_rar=attenuated_rar, grant_label="human_to_agent", delegation_depth=1,
                audit_event=AuditEventType.TOKEN_EXCHANGED, dpop_jkt=req.dpop_jkt,
                mtls_cert_thumbprint_s256=req.mtls_cert_thumbprint_s256, now_epoch=now_epoch,
                audit_detail={
                    "auth_method": principal.auth_method, "granted_scopes": effective_list,
                    "narrowed_out_scopes": narrowed_out, "effective_clearance": int(effective_clearance),
                    "ttl_seconds": effective_ttl, "dpop_bound": bool(req.dpop_jkt),
                    "mtls_bound": bool(req.mtls_cert_thumbprint_s256), "rar_count": len(attenuated_rar),
                },
            )

    def exchange_agent_to_agent(
        self,
        *,
        parent_agent_token: str,
        target_subagent_id: str,
        requested_scopes: list[str],
        requested_ttl_seconds: int = 120,
        authorization_details: list[AuthorizationDetail] | None = None,
        dpop_jkt: str | None = None,
        now_epoch: int | None = None,
    ) -> TokenExchangeResponse:
        """Multi-hop RFC 8693 `act`-chain subdelegation with strict monotonic attenuation."""
        try:
            parent_claims = self.verify_and_check_revocation(parent_agent_token, now_epoch=now_epoch)
        except (TokenVerificationError, DelegationPolicyError) as exc:
            raise DelegationPolicyError(
                "invalid_grant", f"Parent agent token invalid: {exc}", status_code=401
            ) from exc

        subagent = self._policy.validate_active_agent(
            self._agents.get_agent(target_subagent_id), agent_id=target_subagent_id,
            subject_label="Subagent", inactive_reason="unregistered or inactive",
        )
        self._policy.ensure_acyclic_act_chain(
            candidate_spiffe_id=subagent.spiffe_id, parent_claims=parent_claims
        )
        new_depth = self._policy.validate_delegation_depth(parent_claims.delegation_depth)
        effective_list, narrowed_out = self._policy.intersect_scopes(
            requested_scopes, grantor_scopes=parent_claims.scopes,
            grantee_allowed_scopes=subagent.allowed_scopes,
            empty_error_message="Zero scopes remain after monotonic parent-to-subagent attenuation",
        )
        effective_clearance = self._policy.compute_effective_clearance(
            parent_claims.clearance, subagent.max_clearance
        )
        now = now_epoch if now_epoch is not None else int(time.time())
        effective_ttl = self._policy.compute_effective_ttl(
            requested_ttl_seconds=requested_ttl_seconds, agent_max_ttl_seconds=subagent.max_ttl_seconds,
            parent_exp_epoch=parent_claims.exp, now_epoch=now,
        )
        synthetic_principal = HumanPrincipal(
            tenant_id=parent_claims.tenant_id, subject_id=parent_claims.sub,
            email=parent_claims.email, display_name=parent_claims.sub,
            department=parent_claims.department, groups=parent_claims.groups,
            scopes=parent_claims.scopes, clearance=effective_clearance,
            po_approval_limit_usd=parent_claims.po_approval_limit_usd,
            auth_method="oidc", upstream_session_id=f"subdel-{parent_claims.jti[:12]}",
        )
        attenuated_rar = self._policy.attenuate_rar(
            authorization_details if authorization_details is not None else list(parent_claims.authorization_details),
            po_ceiling_usd=float(parent_claims.po_approval_limit_usd),
            parent_details=parent_claims.authorization_details or None,
        )
        return self._mint_and_finalize(
            audience=parent_claims.aud[0], principal=synthetic_principal,
            agent_spiffe_id=subagent.spiffe_id, agent_id=subagent.agent_id,
            effective_scopes=effective_list, narrowed_out_scopes=narrowed_out,
            effective_clearance=effective_clearance, ttl_seconds=effective_ttl,
            attenuated_rar=attenuated_rar, grant_label="agent_subdelegation",
            delegation_depth=new_depth, audit_event=AuditEventType.AGENT_SUBDELEGATED,
            dpop_jkt=dpop_jkt, parent_actor=parent_claims.act, max_exp_epoch=parent_claims.exp,
            now_epoch=now_epoch, compute_expires_from_exp=now,
            audit_detail={
                "parent_actor": parent_claims.act.sub, "delegation_depth": new_depth,
                "granted_scopes": effective_list, "ttl_seconds": effective_ttl,
            },
        )

    def verify_and_check_revocation(
        self,
        token: str,
        *,
        required_scope: str | None = None,
        dpop_proof_jwt: str | None = None,
        expected_htm: str | None = None,
        expected_htu: str | None = None,
        presented_mtls_x5t_s256: str | None = None,
        now_epoch: int | None = None,
    ) -> DelegatedTokenClaims:
        """Verify JWT signature, revocation across all actors in `act` chain, DPoP, & mTLS."""
        claims = self._verifier.verify_delegated_jwt(token, now_epoch=now_epoch)
        self._assert_act_chain_unrevoked(claims)
        self._policy.validate_presented_sender_constraints(
            claims=claims, access_token=token, dpop_verifier=self._dpop_verifier,
            dpop_proof_jwt=dpop_proof_jwt, expected_htm=expected_htm, expected_htu=expected_htu,
            presented_mtls_x5t_s256=presented_mtls_x5t_s256, required_scope=required_scope, now_epoch=now_epoch,
        )
        return claims

    def ingest_ssf_security_event(self, set_jwt: str) -> dict[str, Any]:
        if self._ssf_receiver is None:
            raise DelegationPolicyError("server_error", "SSF receiver not configured", status_code=501)
        try:
            return self._ssf_receiver.ingest_set_token(set_jwt)
        except TokenVerificationError as exc:
            raise DelegationPolicyError("invalid_token", str(exc), status_code=401) from exc

    def introspect_token(self, token: str) -> dict[str, Any]:
        """RFC 7662 OAuth 2.0 Token Introspection response."""
        try:
            claims = self.verify_and_check_revocation(token)
        except (TokenVerificationError, DelegationPolicyError):
            return {"active": False}
        return {
            "active": True, "iss": claims.iss, "sub": claims.sub, "jti": claims.jti,
            "exp": claims.exp, "iat": claims.iat, "tenant_id": claims.tenant_id,
            "scope": " ".join(claims.scopes), "clearance": int(claims.clearance),
            "delegation_depth": claims.delegation_depth, "act": claims.act.model_dump(exclude_none=True),
            "authorization_details": [d.model_dump(exclude_none=True) for d in claims.authorization_details],
        }

    def revoke_token_by_jti(
        self, *, jti: str, tenant_id: str, human_subject: str, actor_id: str,
        reason: str = "explicit_jti_revocation", exp_epoch: int | None = None,
    ) -> str:
        exp = exp_epoch if exp_epoch is not None else int(time.time()) + MAX_DELEGATED_TTL_SECONDS
        self._revocation.revoke_jti(jti, exp, reason)
        rec = self._audit.append(
            tenant_id=tenant_id, event_type=AuditEventType.TOKEN_REVOKED,
            human_subject=human_subject, actor_id=actor_id, jti=jti,
            decision="REVOKE", detail={"reason": reason},
        )
        return rec.entry_hash

    def killswitch_agent(self, *, tenant_id: str, agent_id: str, reason: str) -> tuple[int, str]:
        """Immediately revoke all live tokens held by an autonomous agent across all users."""
        revoked_count = self._revocation.revoke_all_for_agent(agent_id, reason)
        rec = self._audit.append(
            tenant_id=tenant_id, event_type=AuditEventType.AGENT_KILLSWITCH,
            human_subject="sec_ops_system", actor_id=agent_id, jti=None,
            decision="REVOKE", detail={"reason": reason, "revoked_active_tokens": revoked_count},
        )
        return revoked_count, rec.entry_hash
