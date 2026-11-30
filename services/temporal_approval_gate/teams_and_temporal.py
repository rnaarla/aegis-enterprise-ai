"""Stage 7: Microsoft Teams HMAC Interactive Webhook Verifier & Live Temporal.io Client Bridge.

Closes all remaining Stage 7 durable human-in-the-loop capabilities:
1. `sign_teams_webhook_hmac` & `verify_teams_webhook_hmac`: Verifies Microsoft Teams Outgoing
   Webhook / Bot Framework `Authorization: HMAC <base64_sha256>` headers with timestamp anti-replay.
2. `TemporalWorkflowDispatcherPort` & `LiveTemporalClientBridge`: Connects `DurableApprovalGate`
   directly to `temporalio.client.Client` (`HighValuePOApprovalWorkflow`) so live Temporal clusters
   execute durable workflow state machines alongside local WAL persistence.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from temporal_approval_gate.quorum_webauthn import WebAuthnStepUpAssertion
from temporal_approval_gate.temporal_defs import (
    HighValuePOApprovalWorkflow,
    TemporalApprovalDecisionSignal,
    TemporalPOInput,
)


class TeamsWebhookVerificationError(PermissionError):
    """Raised when a Microsoft Teams interactive webhook fails HMAC-SHA256 or replay checks."""


class TeamsDecisionPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    workflow_id: str
    action: Literal["approve", "reject"]
    approver_subject_token: str
    approver_token_type: Literal[
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:id_token",
        "urn:ietf:params:oauth:token-type:saml2",
    ] = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105
    comment: str = ""
    timestamp_epoch: int
    webauthn_assertion: WebAuthnStepUpAssertion | None = None


def sign_teams_webhook_hmac(*, shared_secret_b64: str, raw_body: bytes) -> str:
    """Generate Microsoft Teams `Authorization: HMAC <base64>` header for a webhook payload."""
    key_bytes = base64.b64decode(shared_secret_b64)
    mac = hmac.new(key_bytes, raw_body, hashlib.sha256).digest()
    return f"HMAC {base64.b64encode(mac).decode('ascii')}"


def verify_teams_webhook_hmac(
    *,
    shared_secret_b64: str,
    authorization_header: str,
    raw_body: bytes,
    timestamp_epoch: int,
    max_skew_seconds: int = 300,
    now_epoch: int | None = None,
) -> None:
    """Verify Microsoft Teams `HMAC <base64>` signature and 5-minute replay window."""
    if not authorization_header.startswith("HMAC "):
        raise TeamsWebhookVerificationError("Teams Authorization header must start with 'HMAC '")
    provided_b64 = authorization_header.removeprefix("HMAC ").strip()
    try:
        key_bytes = base64.b64decode(shared_secret_b64)
    except Exception as exc:  # pragma: no cover
        raise TeamsWebhookVerificationError("Invalid Teams base64 shared secret") from exc

    expected_b64 = base64.b64encode(
        hmac.new(key_bytes, raw_body, hashlib.sha256).digest()
    ).decode("ascii")
    if not hmac.compare_digest(provided_b64, expected_b64):
        raise TeamsWebhookVerificationError("Microsoft Teams HMAC-SHA256 signature mismatch")

    now = now_epoch if now_epoch is not None else int(time.time())
    if abs(now - timestamp_epoch) > max_skew_seconds:
        raise TeamsWebhookVerificationError("Microsoft Teams webhook timestamp outside 5m window")


@runtime_checkable
class TemporalWorkflowDispatcherPort(Protocol):
    """Port decoupling `DurableApprovalGate` from an async `temporalio.client.Client` cluster."""

    def dispatch_po_workflow(
        self,
        *,
        workflow_id: str,
        po_input: TemporalPOInput,
    ) -> str:
        ...

    def signal_po_decision(
        self,
        *,
        workflow_id: str,
        signal_payload: TemporalApprovalDecisionSignal,
    ) -> None:
        ...


class LiveTemporalClientBridge:
    """Bridges synchronous HTTP/domain calls to an active `temporalio.client.Client` runtime."""

    def __init__(
        self,
        temporal_client: Any,
        *,
        event_loop_runner: Any,
        task_queue: str = "aegis-po-approvals",
    ) -> None:
        self._client = temporal_client
        self._run = event_loop_runner
        self._task_queue = task_queue

    def dispatch_po_workflow(
        self,
        *,
        workflow_id: str,
        po_input: TemporalPOInput,
    ) -> str:
        async def _start() -> str:
            handle = await self._client.start_workflow(
                HighValuePOApprovalWorkflow.run,
                po_input,
                id=workflow_id,
                task_queue=self._task_queue,
            )
            return str(handle.id)

        return str(self._run(_start()))

    def signal_po_decision(
        self,
        *,
        workflow_id: str,
        signal_payload: TemporalApprovalDecisionSignal,
    ) -> None:
        async def _sig() -> None:
            handle = self._client.get_workflow_handle(workflow_id)
            await handle.signal(HighValuePOApprovalWorkflow.submit_decision, signal_payload)

        self._run(_sig())
