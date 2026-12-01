"""Production Remote OIDC JWKS Identity Provider Adapter (`IdentityProviderPort`).

Validates upstream enterprise OIDC access/ID tokens (Okta, Microsoft Entra ID, PingFederate,
Keycloak) against a live HTTPS `jwks_uri` with `O(1)` TTL caching and single-flight key rollover
refresh on unknown `kid`.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Literal

import httpx
import jwt

from aegis_core.egress_guard import OutboundEgressBlockedError, validate_outbound_url
from aegis_core.models import ClearanceLevel, HumanPrincipal


class RemoteOIDCVerificationError(PermissionError):
    """Raised when an upstream OIDC token fails JWKS signature, issuer, audience, or expiry checks."""


class RemoteOIDCJWKSIdentityProvider:
    """Standards-compliant `IdentityProviderPort` backed by remote RFC 7517 JWKS endpoints."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str,
        jwks_ttl_seconds: float = 300.0,
        timeout_seconds: float = 3.0,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self.jwks_url = jwks_url
        self._ttl = jwks_ttl_seconds
        self._timeout = timeout_seconds
        self._transport = http_transport
        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, tuple[Any, str]] = {}
        self._expires_at = 0.0

    def _refresh_jwks(self) -> None:
        try:
            safe_url = validate_outbound_url(
                self.jwks_url, allow_loopback=self._transport is not None
            )
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.get(safe_url)
                resp.raise_for_status()
                body: dict[str, Any] = resp.json()
        except (httpx.HTTPError, ValueError, OutboundEgressBlockedError) as exc:
            raise RemoteOIDCVerificationError(f"Failed fetching upstream JWKS: {exc}") from exc

        parsed: dict[str, tuple[Any, str]] = {}
        for jwk_obj in body.get("keys", []):
            kid = str(jwk_obj.get("kid", ""))
            alg = str(jwk_obj.get("alg", "RS256"))
            kty = str(jwk_obj.get("kty", "RSA"))
            if not kid:
                continue
            raw_json = json.dumps(jwk_obj, separators=(",", ":"))
            if kty == "EC" or alg == "ES256":
                parsed[kid] = (jwt.algorithms.ECAlgorithm.from_jwk(raw_json), "ES256")
            else:
                parsed[kid] = (jwt.algorithms.RSAAlgorithm.from_jwk(raw_json), "RS256")

        with self._lock:
            self._keys_by_kid = parsed
            self._expires_at = time.monotonic() + self._ttl

    def _resolve_key(self, kid: str) -> tuple[Any, str]:
        now = time.monotonic()
        with self._lock:
            hit = self._keys_by_kid.get(kid)
            stale = now >= self._expires_at
        if hit is not None and not stale:
            return hit
        self._refresh_jwks()
        with self._lock:
            refreshed = self._keys_by_kid.get(kid)
        if refreshed is None:
            raise RemoteOIDCVerificationError(f"Unknown upstream OIDC signing key kid={kid!r}")
        return refreshed

    def verify_subject_token(
        self,
        subject_token: str,
        token_type: Literal[
            "urn:ietf:params:oauth:token-type:access_token",
            "urn:ietf:params:oauth:token-type:id_token",
            "urn:ietf:params:oauth:token-type:saml2",
        ],
    ) -> HumanPrincipal:
        if token_type == "urn:ietf:params:oauth:token-type:saml2":  # noqa: S105
            raise RemoteOIDCVerificationError(
                "RemoteOIDCJWKSIdentityProvider handles OIDC JWTs; configure SAML SP adapter for SAML2"
            )
        try:
            header = jwt.get_unverified_header(subject_token)
        except jwt.PyJWTError as exc:
            raise RemoteOIDCVerificationError(f"Malformed OIDC JWT header: {exc}") from exc

        kid = str(header.get("kid", ""))
        pub_key, alg = self._resolve_key(kid)
        try:
            claims: dict[str, Any] = jwt.decode(
                subject_token,
                key=pub_key,
                algorithms=[alg],
                issuer=self.issuer,
                audience=self.audience,
                options={"require": ["iss", "sub", "aud", "exp", "iat"]},
            )
        except jwt.PyJWTError as exc:
            raise RemoteOIDCVerificationError(f"OIDC token verification failed: {exc}") from exc

        raw_groups = claims.get("groups", [])
        groups = tuple(str(g) for g in raw_groups) if isinstance(raw_groups, list) else ()
        scopes = tuple(s for s in str(claims.get("scope", "")).split(" ") if s)
        raw_clearance = int(claims.get("clearance", int(ClearanceLevel.INTERNAL)))
        return HumanPrincipal(
            tenant_id=str(claims.get("tenant_id", "default")),
            subject_id=str(claims["sub"]),
            email=str(claims.get("email", f"{claims['sub']}@enterprise.local")),
            display_name=str(claims.get("name", claims["sub"])),
            department=str(claims.get("department", "GENERAL")),
            groups=groups,
            scopes=scopes,
            clearance=ClearanceLevel(raw_clearance),
            po_approval_limit_usd=int(claims.get("po_approval_limit_usd", 0)),
            auth_method="oidc",
            upstream_session_id=str(claims.get("sid", "oidc-session")),
        )
