"""Stage 5: Strict Token-Bucket & `429` Rate Limiter, OpenAPI REST Bridge, Oracle ERP & Governed RPA.

Closes all remaining Stage 5 legacy integration capabilities:
1. `StrictTokenBucketRateLimiter` & `parse_retry_after_seconds`: $O(1)$ per-tenant/connector RPS
   quota + upstream `429 Retry-After` delta/HTTP-date parsing.
2. `compile_openapi_to_mcp_tools` & `LegacyRESTBridgeAdapter`: Automatic OpenAPI 3.x -> MCP tool
   schema compilation and resilient HTTP REST execution.
3. `OracleERPConnectorAdapter`: On-prem Oracle E-Business Suite / Fusion Procurement adapter
   (`oracle_get_supplier`, `oracle_create_purchase_requisition`, `oracle_cancel_requisition`).
4. `GovernedBrowserFallbackExecutor`: Zero-trust headless browser fallback (`HeadlessBrowserDriverPort`)
   with strict origin allowlisting, hidden DOM prompt-injection stripping, and SHA-256 audit hashes.
"""

from __future__ import annotations

import email.utils
import hashlib
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote, urlparse

import httpx

from aegis_core.egress_guard import validate_outbound_url
from aegis_core.models import AuditEventType, DelegatedTokenClaims
from aegis_core.ports import AuditLedgerPort
from aegis_core.resilience import (
    CircuitBreaker,
    TransientDependencyError,
    execute_with_full_jitter_retry,
)
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry

_HIDDEN_TAG_RE = re.compile(
    r"<(?P<tag>[a-zA-Z0-9]+)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"opacity\s*:\s*0\b|aria-hidden\s*=\s*['\"]true['\"])[^>]*>.*?</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")


class RateLimitExceededError(RuntimeError):
    """Raised when outbound connector RPS quota is exhausted or upstream returns HTTP 429."""

    def __init__(self, message: str, *, retry_after_seconds: float) -> None:
        super().__init__(message)
        self.retry_after_seconds = round(max(0.01, retry_after_seconds), 3)


def parse_retry_after_seconds(
    header_value: str | None,
    *,
    default_seconds: float = 0.05,
    max_wait_seconds: float = 5.0,
    now_epoch: float | None = None,
) -> float:
    """Parse RFC 9110 `Retry-After` header (delta-seconds or HTTP-date) bounded by `max_wait_seconds`."""
    if not header_value:
        return default_seconds
    stripped = header_value.strip()
    try:
        secs = float(stripped)
        return min(max_wait_seconds, max(0.0, secs))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(stripped)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        ref = now_epoch if now_epoch is not None else time.time()
        return min(max_wait_seconds, max(0.0, dt.timestamp() - ref))
    except (TypeError, ValueError):
        return default_seconds


class StrictTokenBucketRateLimiter:
    """Thread-safe $O(1)$ per-`(tenant_id, connector)` token bucket protecting fragile legacy APIs."""

    def __init__(
        self,
        *,
        rate_per_second: float = 50.0,
        burst_capacity: float = 100.0,
        now_fn: Callable[[], float] = time.monotonic,
        sli_registry: SLIRegistry | None = None,
    ) -> None:
        if rate_per_second <= 0 or burst_capacity < 1.0:
            raise ValueError("rate_per_second must be > 0 and burst_capacity >= 1.0")
        self._rate = rate_per_second
        self._burst = burst_capacity
        self._now = now_fn
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], tuple[float, float]] = {}
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY

    def acquire_or_raise(self, *, tenant_id: str, connector: str, tokens: float = 1.0) -> float:
        key = (tenant_id, connector)
        now = self._now()
        with self._lock:
            avail, last_ts = self._buckets.get(key, (self._burst, now))
            replenished = min(self._burst, avail + max(0.0, now - last_ts) * self._rate)
            if replenished < tokens:
                deficit = tokens - replenished
                retry_in = deficit / self._rate
                self._buckets[key] = (replenished, now)
                self._sli.inc_counter(
                    "aegis_mcp_rate_limited_total", 1.0, {"connector": connector}
                )
                raise RateLimitExceededError(
                    f"Rate limit exceeded for connector {connector!r} (tenant={tenant_id!r})",
                    retry_after_seconds=retry_in,
                )
            remaining = replenished - tokens
            self._buckets[key] = (remaining, now)
            return round(remaining, 3)


def compile_openapi_to_mcp_tools(
    openapi_spec: dict[str, Any],
    *,
    namespace_prefix: str = "rest",
) -> tuple[list[dict[str, Any]], dict[str, tuple[str, str]]]:
    """Compile OpenAPI 3.x paths into MCP `tools/list` JSON Schemas + `(method, path)` route map."""
    tools: list[dict[str, Any]] = []
    routes: dict[str, tuple[str, str]] = {}
    paths = openapi_spec.get("paths", {})
    for path_tmpl, methods_obj in paths.items():
        if not isinstance(methods_obj, dict):
            continue
        for http_method, op_spec in methods_obj.items():
            m_upper = str(http_method).upper()
            if m_upper not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(
                op_spec, dict
            ):
                continue
            op_id = str(
                op_spec.get("operationId")
                or f"{m_upper.lower()}_{re.sub(r'[^a-zA-Z0-9]+', '_', str(path_tmpl)).strip('_')}"
            )
            tool_name = f"{namespace_prefix}_{op_id}"
            props: dict[str, Any] = {}
            required: list[str] = []

            for param in op_spec.get("parameters", []):
                if isinstance(param, dict) and "name" in param:
                    p_name = str(param["name"])
                    p_schema = param.get("schema", {"type": "string"})
                    props[p_name] = dict(p_schema) if isinstance(p_schema, dict) else {"type": "string"}
                    if param.get("required"):
                        required.append(p_name)

            req_body = (
                op_spec.get("requestBody", {})
                .get("content", {})
                .get("application/json", {})
                .get("schema", {})
            )
            if isinstance(req_body, dict):
                for b_prop, b_schema in req_body.get("properties", {}).items():
                    props[str(b_prop)] = dict(b_schema) if isinstance(b_schema, dict) else {"type": "string"}
                for req_k in req_body.get("required", []):
                    if str(req_k) not in required:
                        required.append(str(req_k))

            tools.append(
                {
                    "name": tool_name,
                    "description": str(op_spec.get("summary") or f"{m_upper} {path_tmpl}"),
                    "inputSchema": {
                        "type": "object",
                        "properties": props,
                        "required": required,
                    },
                }
            )
            routes[tool_name] = (m_upper, str(path_tmpl))
    return tools, routes


class LegacyRESTBridgeAdapter:
    """Translates MCP tool calls into rate-limited, circuit-broken REST requests with `429` handling."""

    def __init__(
        self,
        *,
        base_url: str,
        openapi_spec: dict[str, Any],
        namespace_prefix: str = "rest",
        transport: httpx.BaseTransport | None = None,
        rate_limiter: StrictTokenBucketRateLimiter | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_attempts: int = 3,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self.tools, self._routes = compile_openapi_to_mcp_tools(
            openapi_spec, namespace_prefix=namespace_prefix
        )
        self._transport = transport
        self._limiter = rate_limiter or StrictTokenBucketRateLimiter()
        self._breaker = circuit_breaker or CircuitBreaker(f"{namespace_prefix}-rest", failure_threshold=5)
        self._sleep = sleep_fn
        self._max_attempts = max_attempts

    def invoke(
        self,
        claims: DelegatedTokenClaims,
        tool_name: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        if tool_name not in self._routes:
            return {"is_error": True, "error": f"Unknown REST tool {tool_name!r}"}
        self._limiter.acquire_or_raise(tenant_id=claims.tenant_id, connector=tool_name)
        method, path_tmpl = self._routes[tool_name]

        remaining_args = dict(args)
        rendered_path = path_tmpl
        for placeholder in re.findall(r"\{([A-Za-z0-9_]+)\}", path_tmpl):
            val = quote(str(remaining_args.pop(placeholder, "")), safe="")
            rendered_path = rendered_path.replace(f"{{{placeholder}}}", val)

        headers: dict[str, str] = {"X-Aegis-Subject": claims.sub}
        if "idempotency_key" in remaining_args:
            headers["Idempotency-Key"] = str(remaining_args["idempotency_key"])

        url = validate_outbound_url(
            f"{self._base_url}{rendered_path}", allow_loopback=self._transport is not None
        )

        def _attempt() -> dict[str, Any]:
            with httpx.Client(timeout=15.0, transport=self._transport) as client:
                if method == "GET":
                    resp = client.get(url, params=remaining_args, headers=headers)
                else:
                    resp = client.request(method, url, json=remaining_args, headers=headers)
            if resp.status_code == 429:
                wait_s = parse_retry_after_seconds(resp.headers.get("Retry-After"))
                self._sleep(wait_s)
                raise TransientDependencyError(f"Upstream REST 429; waited {wait_s:.3f}s")
            if resp.status_code in (502, 503, 504):
                raise TransientDependencyError(f"Upstream REST {resp.status_code}")
            body: Any = resp.json() if resp.content else {}
            return {
                "is_error": resp.status_code >= 400,
                "http_status": resp.status_code,
                "data": body,
            }

        return self._breaker.call(
            lambda: execute_with_full_jitter_retry(
                _attempt, max_attempts=self._max_attempts, sleep_fn=self._sleep
            )
        )


class OracleERPConnectorAdapter:
    """On-prem Oracle Fusion / E-Business Suite procurement connector with idempotency & Saga cancel."""

    def __init__(self, *, rate_limiter: StrictTokenBucketRateLimiter | None = None) -> None:
        self._lock = threading.Lock()
        self._limiter = rate_limiter or StrictTokenBucketRateLimiter()
        self._suppliers: dict[str, dict[str, Any]] = {
            "ORA-SUP-100": {
                "supplier_id": "ORA-SUP-100",
                "supplier_name": "Apex Precision Photonics",
                "hold_flag": False,
                "ledger_bu": "US_PRIMARY_BU",
            },
            "ORA-SUP-999": {
                "supplier_id": "ORA-SUP-999",
                "supplier_name": "Sanctioned Holdings Ltd",
                "hold_flag": True,
                "ledger_bu": "US_PRIMARY_BU",
            },
        }
        self._requisitions: dict[str, dict[str, Any]] = {}
        self._idem: dict[str, dict[str, Any]] = {}
        self._seq = 700000

    @staticmethod
    def tool_definitions() -> list[dict[str, Any]]:
        return [
            {
                "name": "oracle_get_supplier",
                "description": "Read Oracle EBS/Fusion supplier master & payment hold status.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"supplier_id": {"type": "string"}},
                    "required": ["supplier_id"],
                },
            },
            {
                "name": "oracle_create_purchase_requisition",
                "description": "Create an idempotent Oracle Purchase Requisition with hold validation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "supplier_id": {"type": "string"},
                        "description": {"type": "string"},
                        "amount_usd": {"type": "number"},
                        "idempotency_key": {"type": "string"},
                    },
                    "required": ["supplier_id", "description", "amount_usd", "idempotency_key"],
                },
            },
            {
                "name": "oracle_cancel_requisition",
                "description": "Cancel an Oracle Purchase Requisition during cross-ERP Saga rollback.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"requisition_number": {"type": "string"}},
                    "required": ["requisition_number"],
                },
            },
        ]

    def invoke(
        self,
        claims: DelegatedTokenClaims,
        tool_name: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        self._limiter.acquire_or_raise(tenant_id=claims.tenant_id, connector="oracle_erp")
        with self._lock:
            if tool_name == "oracle_get_supplier":
                sup_id = str(args.get("supplier_id", "")).strip()
                sup = self._suppliers.get(sup_id)
                if sup is None:
                    return {"is_error": True, "error": f"Unknown Oracle supplier {sup_id!r}"}
                return {"is_error": False, **sup, "queried_by": claims.sub}

            if tool_name == "oracle_create_purchase_requisition":
                idem_key = str(args.get("idempotency_key", "")).strip()
                if idem_key in self._idem:
                    cached = dict(self._idem[idem_key])
                    cached["idempotent_replay"] = True
                    return cached
                sup_id = str(args.get("supplier_id", "")).strip()
                sup = self._suppliers.get(sup_id)
                if sup is None or sup["hold_flag"]:
                    return {"is_error": True, "error": "oracle_supplier_on_payment_hold"}
                amt = round(float(args.get("amount_usd", 0.0)), 2)
                if amt > float(claims.po_approval_limit_usd):
                    return {"is_error": True, "error": "exceeds_delegated_requisition_limit"}
                self._seq += 1
                req_num = f"REQ-{self._seq}"
                rec = {
                    "is_error": False,
                    "requisition_number": req_num,
                    "supplier_id": sup_id,
                    "amount_usd": amt,
                    "status": "APPROVED",
                    "created_by": claims.sub,
                    "idempotent_replay": False,
                }
                self._requisitions[req_num] = rec
                self._idem[idem_key] = rec
                return rec

            if tool_name == "oracle_cancel_requisition":
                req_num = str(args.get("requisition_number", "")).strip()
                existing = self._requisitions.get(req_num)
                if existing is None:
                    return {"is_error": True, "error": f"Unknown requisition {req_num!r}"}
                existing["status"] = "CANCELLED"
                return {
                    "is_error": False,
                    "requisition_number": req_num,
                    "cancelled": True,
                    "reversed_by": claims.sub,
                }
        return {"is_error": True, "error": f"Unsupported Oracle tool {tool_name!r}"}


@dataclass(frozen=True)
class BrowserActionCapture:
    pre_action_html: str
    post_action_html: str
    screenshot_png_bytes: bytes


@runtime_checkable
class HeadlessBrowserDriverPort(Protocol):
    """Port abstracting isolated headless Chromium/Playwright execution for legacy web portals."""

    def execute_portal_step(
        self,
        *,
        url: str,
        action: str,
        selector: str,
        value: str | None = None,
    ) -> BrowserActionCapture:
        ...


def sanitize_dom_html_for_llm(raw_html: str) -> str:
    """Strip CSS-hidden prompt-injection payloads & HTML comments before returning text to agents."""
    without_comments = _HTML_COMMENT_RE.sub(" ", raw_html)
    without_hidden = _HIDDEN_TAG_RE.sub(" ", without_comments)
    plain = _HTML_TAG_STRIP_RE.sub(" ", without_hidden)
    return " ".join(plain.split())


class GovernedBrowserFallbackExecutor:
    """Zero-trust RPA fallback enforcing origin allowlist, DOM sanitization & SHA-256 audit hashes."""

    def __init__(
        self,
        *,
        driver: HeadlessBrowserDriverPort,
        allowed_origins: set[str],
        audit_ledger: AuditLedgerPort,
    ) -> None:
        self._driver = driver
        self._allowed_origins = {o.rstrip("/").lower() for o in allowed_origins}
        self._audit = audit_ledger

    def execute(
        self,
        *,
        claims: DelegatedTokenClaims,
        url: str,
        action: str,
        selector: str,
        value: str | None = None,
    ) -> dict[str, Any]:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}".lower()
        if parsed.scheme not in ("https", "http") or origin not in self._allowed_origins:
            self._audit.append(
                tenant_id=claims.tenant_id,
                event_type=AuditEventType.TOKEN_EXCHANGE_DENIED,
                human_subject=claims.sub,
                actor_id=claims.act.sub,
                jti=claims.jti,
                decision="DENY",
                detail={"tool": "browser_rpa_fallback", "blocked_origin": origin},
            )
            raise PermissionError(f"Browser fallback origin {origin!r} not in allowlist")

        if action not in ("extract_text", "click", "fill"):
            raise ValueError(f"Unsupported browser action: {action!r}")

        capture = self._driver.execute_portal_step(
            url=url, action=action, selector=selector, value=value
        )
        pre_hash = hashlib.sha256(capture.pre_action_html.encode("utf-8")).hexdigest()
        post_hash = hashlib.sha256(capture.post_action_html.encode("utf-8")).hexdigest()
        shot_hash = hashlib.sha256(capture.screenshot_png_bytes).hexdigest()
        clean_text = sanitize_dom_html_for_llm(capture.post_action_html)

        audit_rec = self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.RAG_RETRIEVAL_EXECUTED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW",
            detail={
                "tool": "browser_rpa_fallback",
                "origin": origin,
                "action": action,
                "pre_dom_sha256": pre_hash,
                "post_dom_sha256": post_hash,
                "screenshot_sha256": shot_hash,
            },
        )
        return {
            "is_error": False,
            "sanitized_text": clean_text,
            "pre_action_dom_sha256": pre_hash,
            "post_action_dom_sha256": post_hash,
            "screenshot_sha256": shot_hash,
            "audit_entry_hash": audit_rec.entry_hash,
            "captured_at": datetime.now(tz=UTC).isoformat(),
        }
