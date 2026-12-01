"""Resilient SOAP 1.2 + WS-Security Anti-Corruption Layer & XXE-Hardened `BAPIRET2` Codec."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

import httpx
from lxml import etree

from aegis_core.egress_guard import validate_outbound_url
from aegis_core.ports import SOAPEnvelopeHandlerPort
from aegis_core.resilience import (
    CircuitBreaker,
    TransientDependencyError,
    execute_with_full_jitter_retry,
)
from mcp_erp_bridge.rest_oracle_browser import (
    StrictTokenBucketRateLimiter,
    parse_retry_after_seconds,
)

SOAP12_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"
WSSE_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
SAP_BAPI_NS = "urn:sap-com:document:sap:rfc:functions"


class SOAPTransportPort(Protocol):
    """Pluggable SOAP 1.2 transport (resilient HTTP/mTLS in prod, direct handler in tests)."""

    def post_envelope(self, xml_payload: bytes) -> tuple[int, bytes]:
        ...


class DirectInProcessSOAPTransport:
    """In-process adapter to any `SOAPEnvelopeHandlerPort` (zero `enterprise_twin` coupling)."""

    def __init__(self, twin: SOAPEnvelopeHandlerPort) -> None:
        self._twin = twin

    def post_envelope(self, xml_payload: bytes) -> tuple[int, bytes]:
        return self._twin.handle_soap_envelope(xml_payload)


class HttpSOAPTransport:
    """Circuit-broken + rate-limited + full-jitter-retried HTTP/TLS SOAP 1.2 client."""

    def __init__(
        self,
        endpoint_url: str,
        timeout_seconds: float = 20.0,
        transport: httpx.BaseTransport | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        rate_limiter: StrictTokenBucketRateLimiter | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_attempts: int = 3,
    ) -> None:
        self._url = endpoint_url
        self._timeout = timeout_seconds
        self._transport = transport
        self._breaker = circuit_breaker or CircuitBreaker("sap-soap-erp", failure_threshold=5)
        self._limiter = rate_limiter
        self._sleep = sleep_fn
        self._max_attempts = max_attempts

    def post_envelope(self, xml_payload: bytes) -> tuple[int, bytes]:
        safe_url = validate_outbound_url(self._url, allow_loopback=self._transport is not None)
        if self._limiter is not None:
            self._limiter.acquire_or_raise(tenant_id="default", connector="sap_soap")
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}

        def _attempt() -> tuple[int, bytes]:
            try:
                with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                    resp = client.post(safe_url, content=xml_payload, headers=headers)
            except httpx.TransportError as exc:
                raise TransientDependencyError(f"SAP SOAP transport fault: {exc}") from exc
            if resp.status_code == 429:
                wait_s = parse_retry_after_seconds(resp.headers.get("Retry-After"))
                self._sleep(wait_s)
                raise TransientDependencyError(f"SAP SOAP HTTP 429; waited {wait_s:.3f}s")
            if resp.status_code in (502, 503, 504):
                raise TransientDependencyError(f"SAP SOAP gateway HTTP {resp.status_code}")
            return resp.status_code, resp.content

        return self._breaker.call(
            lambda: execute_with_full_jitter_retry(
                _attempt,
                max_attempts=self._max_attempts,
                sleep_fn=self._sleep,
            )
        )


def build_wsse_soap_envelope(
    operation: str,
    params: dict[str, str],
    *,
    wsse_username: str,
    wsse_credential: str,
) -> bytes:
    """Construct SOAP 1.2 XML envelope with OASIS WS-Security UsernameToken header."""
    nsmap = {"soap": SOAP12_ENV_NS, "wsse": WSSE_NS, "bapi": SAP_BAPI_NS}
    env = etree.Element(f"{{{SOAP12_ENV_NS}}}Envelope", nsmap=nsmap)
    hdr = etree.SubElement(env, f"{{{SOAP12_ENV_NS}}}Header")
    sec = etree.SubElement(hdr, f"{{{WSSE_NS}}}Security")
    ut = etree.SubElement(sec, f"{{{WSSE_NS}}}UsernameToken")
    u_el = etree.SubElement(ut, f"{{{WSSE_NS}}}Username")
    u_el.text = wsse_username
    p_el = etree.SubElement(ut, f"{{{WSSE_NS}}}Password")
    p_el.text = wsse_credential

    body = etree.SubElement(env, f"{{{SOAP12_ENV_NS}}}Body")
    op_el = etree.SubElement(body, f"{{{SAP_BAPI_NS}}}{operation}")
    for key, val in params.items():
        f_el = etree.SubElement(op_el, f"{{{SAP_BAPI_NS}}}{key}")
        f_el.text = val
    return bytes(etree.tostring(env, encoding="utf-8", xml_declaration=True))


def parse_sap_bapiret2_response(xml_bytes: bytes) -> tuple[dict[str, str], dict[str, str]]:
    """Parse SAP BAPI XML response with XXE-hardened `lxml` parser."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    root = etree.fromstring(xml_bytes, parser=parser)
    ns = {"soap": SOAP12_ENV_NS, "bapi": SAP_BAPI_NS}
    body = root.find("soap:Body", ns)
    if body is None or len(body) == 0:
        return {}, {"type": "E", "code": "SOAP-EMPTY", "message": "Empty SOAP body"}

    op_resp = body[0]
    fields: dict[str, str] = {}
    for child in op_resp:
        lname = etree.QName(child.tag).localname
        if lname != "RETURN" and child.text is not None:
            fields[lname] = child.text

    ret_item = op_resp.find("bapi:RETURN/bapi:item", ns)
    if ret_item is None:
        return fields, {"type": "S", "code": "00-000", "message": "OK"}

    r_type = ret_item.findtext("bapi:TYPE", default="S", namespaces=ns)
    r_id = ret_item.findtext("bapi:ID", default="00", namespaces=ns)
    r_num = ret_item.findtext("bapi:NUMBER", default="000", namespaces=ns)
    r_msg = ret_item.findtext("bapi:MESSAGE", default="", namespaces=ns)
    return fields, {"type": r_type, "code": f"{r_id}-{r_num}", "message": r_msg}
