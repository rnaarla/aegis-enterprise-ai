"""Open-Core Edition Guard & Offline ES256 Cryptographic Entitlement Verifier.

Keeps all `packages/aegis_core`, `services/*`, and `enterprise_twin/*` 100% Apache-2.0 while
providing a clean, zero-phone-home cryptographic verification boundary for commercial `enterprise/*`
modules (`graph_rag`, `automated_runbooks`, etc.) inside air-gapped VPCs.
"""

from __future__ import annotations

import json
import time
import uuid
from enum import StrEnum
from typing import Any, Literal

import jwt
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.crypto import SigningKeyPair


class EditionTier(StrEnum):
    COMMUNITY = "community"
    ENTERPRISE = "enterprise"


class EnterpriseLicenseRequiredError(PermissionError):
    """Raised when an Enterprise-tier capability is invoked without a valid entitlement token."""

    def __init__(self, feature: str, message: str, *, status_code: int = 402) -> None:
        super().__init__(message)
        self.feature = feature
        self.message = message
        self.status_code = status_code


class EnterpriseEntitlementClaims(BaseModel):
    """Verified offline entitlement claims bound to a customer `tenant_id` and feature set."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    iss: str
    tenant_id: str = Field(min_length=2)
    edition: Literal["enterprise"] = "enterprise"
    features: tuple[str, ...]
    max_nodes: int = Field(ge=1)
    iat: int
    exp: int
    jti: str


def mint_enterprise_entitlement_jwt(
    *,
    vendor_signing_key: SigningKeyPair,
    tenant_id: str,
    features: list[str],
    max_nodes: int = 32,
    ttl_days: int = 365,
    issuer: str = "https://licensing.aegis-ai.io",
    now_epoch: int | None = None,
) -> str:
    """Mint an offline-verifiable ES256/RS256 `aegis-entitlement+jwt` license token."""
    if not features:
        raise ValueError("At least one licensed feature must be specified")
    now = now_epoch if now_epoch is not None else int(time.time())
    exp = now + (ttl_days * 86_400)
    payload: dict[str, Any] = {
        "iss": issuer,
        "sub": f"tenant:{tenant_id}",
        "tenant_id": tenant_id,
        "edition": "enterprise",
        "features": sorted(set(features)),
        "max_nodes": max_nodes,
        "iat": now,
        "nbf": now,
        "exp": exp,
        "jti": f"lic-{uuid.uuid4()}",
    }
    return jwt.encode(
        payload=payload,
        key=vendor_signing_key.private_pem,
        algorithm=vendor_signing_key.algorithm,
        headers={"typ": "aegis-entitlement+jwt", "kid": vendor_signing_key.kid},
    )


class EnterpriseLicenseVerifier:
    """Zero-egress offline verifier for `aegis-entitlement+jwt` Enterprise license tokens."""

    def __init__(
        self,
        *,
        vendor_public_jwk: dict[str, Any] | None = None,
        expected_issuer: str = "https://licensing.aegis-ai.io",
    ) -> None:
        self._issuer = expected_issuer
        self._pub_jwk = vendor_public_jwk

    @property
    def tier(self) -> EditionTier:
        return EditionTier.ENTERPRISE if self._pub_jwk is not None else EditionTier.COMMUNITY

    def require_feature(
        self,
        license_jwt: str | None,
        *,
        feature: str,
        tenant_id: str,
        now_epoch: int | None = None,
    ) -> EnterpriseEntitlementClaims:
        """Verify offline signature, expiry, tenant binding, and feature entitlement."""
        if not license_jwt or self._pub_jwk is None:
            raise EnterpriseLicenseRequiredError(
                feature,
                f"Feature {feature!r} requires an Aegis Enterprise Edition license token",
            )

        try:
            header = jwt.get_unverified_header(license_jwt)
        except jwt.PyJWTError as exc:
            raise EnterpriseLicenseRequiredError(
                feature, f"Malformed Enterprise license header: {exc}"
            ) from exc

        if header.get("typ") != "aegis-entitlement+jwt":
            raise EnterpriseLicenseRequiredError(
                feature, "License token must carry typ='aegis-entitlement+jwt'"
            )

        alg = str(self._pub_jwk.get("alg", "ES256"))
        jwk_json = json.dumps(self._pub_jwk)
        pub_key: Any = (
            jwt.algorithms.ECAlgorithm.from_jwk(jwk_json)
            if alg == "ES256"
            else jwt.algorithms.RSAAlgorithm.from_jwk(jwk_json)
        )

        try:
            raw: dict[str, Any] = jwt.decode(
                license_jwt,
                key=pub_key,
                algorithms=[alg],
                issuer=self._issuer,
                options={
                    "require": ["iss", "tenant_id", "edition", "features", "max_nodes", "iat", "exp", "jti"],
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise EnterpriseLicenseRequiredError(
                feature, f"Enterprise license signature verification failed: {exc}"
            ) from exc

        now = now_epoch if now_epoch is not None else int(time.time())
        exp = int(raw["exp"])
        nbf = int(raw.get("nbf", raw["iat"]))
        if now >= exp or now < nbf - 60:
            raise EnterpriseLicenseRequiredError(
                feature, "Enterprise license token has expired or is not yet valid"
            )

        tok_tenant = str(raw["tenant_id"])
        if tok_tenant != tenant_id:
            raise EnterpriseLicenseRequiredError(
                feature,
                f"Enterprise license bound to tenant {tok_tenant!r}, cannot authorize {tenant_id!r}",
                status_code=403,
            )

        raw_feats = raw.get("features", [])
        feats = tuple(str(f) for f in raw_feats) if isinstance(raw_feats, list) else ()
        if "*" not in feats and feature not in feats:
            raise EnterpriseLicenseRequiredError(
                feature,
                f"Enterprise license for {tenant_id!r} does not include feature {feature!r}",
                status_code=403,
            )

        return EnterpriseEntitlementClaims(
            iss=str(raw["iss"]),
            tenant_id=tok_tenant,
            edition="enterprise",
            features=feats,
            max_nodes=int(raw["max_nodes"]),
            iat=int(raw["iat"]),
            exp=exp,
            jti=str(raw["jti"]),
        )
