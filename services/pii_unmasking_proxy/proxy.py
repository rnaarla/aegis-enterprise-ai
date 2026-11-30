"""OpenAI-compatible HTTP & SSE PII Proxy with Feistel FPE, Aho-Corasick & Exfiltration Firewall."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from typing import Any, Literal, Protocol

import anyio
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.http_middleware import install_aegis_http_layer, require_bearer_token
from aegis_core.models import AuditEventType
from aegis_core.ports import AuditLedgerPort, TokenVerifierPort
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from pii_unmasking_proxy.fpe_and_automaton import (
    PIIExfiltrationBlockedError,
    assert_no_surrogate_exfiltration,
)
from pii_unmasking_proxy.token_rehydrator import SessionEntityTokenizer
from pii_unmasking_proxy.uuid_ner_fpe import ContextualNERModelPort
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault

_STREAM_END = object()


class UpstreamChatBackendPort(Protocol):
    """Port for upstream LLM receiving ONLY surrogate-masked payloads."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str: ...

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]: ...


class ChatMessage(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    role: str
    content: str


class ToolCallFunctionSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    arguments_json: str


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str = "gpt-5-enterprise"
    session_id: str = Field(min_length=3, max_length=128)
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    format_preserving_fpe: bool = False
    surrogate_format: Literal["tag", "uuid"] = "tag"
    tool_calls_to_rehydrate: list[ToolCallFunctionSpec] = Field(default_factory=list)


class DeterministicPIIProxy:
    """Swaps PII/PCI/Codenames pre-LLM (AES-GCM tags, RFC 4122 UUIDs, or Feistel FPE)."""

    def __init__(
        self,
        *,
        broker: TokenVerifierPort,
        vault: EnvelopeEncryptedPIIVault,
        upstream_llm: UpstreamChatBackendPort,
        audit_ledger: AuditLedgerPort,
        custom_entity_dictionary: dict[str, str] | None = None,
        fpe_master_key: bytes | None = None,
        ner_adapter: ContextualNERModelPort | None = None,
        allowlisted_rehydrate_tools: set[str] | None = None,
        sli_registry: SLIRegistry | None = None,
    ) -> None:
        self._broker = broker
        self._vault = vault
        self._llm = upstream_llm
        self._audit = audit_ledger
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY
        self._tokenizer = SessionEntityTokenizer(
            vault=vault,
            custom_entity_dictionary=custom_entity_dictionary,
            fpe_master_key=fpe_master_key,
            ner_adapter=ner_adapter,
            sli_registry=self._sli,
        )
        self._automaton = self._tokenizer.automaton
        self._fpe = self._tokenizer.fpe
        self._uuid_swapper = self._tokenizer.uuid_swapper
        self._allowlisted_tools = allowlisted_rehydrate_tools or {
            "sap_create_purchase_order",
            "sap_get_vendor_status",
            "wire_transfer_lookup",
        }

    def _allocate_surrogate(
        self,
        *,
        session_id: str,
        entity_type: str,
        raw_val: str,
        use_fpe: bool,
        surrogate_format: Literal["tag", "uuid"] = "tag",
    ) -> str:
        return self._tokenizer.allocate_surrogate(
            session_id=session_id,
            entity_type=entity_type,
            raw_val=raw_val,
            use_fpe=use_fpe,
            surrogate_format=surrogate_format,
        )

    def _mask_single_text(
        self,
        text: str,
        *,
        session_id: str,
        use_fpe: bool,
        surrogate_format: Literal["tag", "uuid"] = "tag",
    ) -> tuple[str, list[str]]:
        return self._tokenizer.mask_single_text(
            text, session_id=session_id, use_fpe=use_fpe, surrogate_format=surrogate_format
        )

    def _restore_fpe_tokens_in_text(self, *, session_id: str, text: str) -> tuple[str, list[str]]:
        return self._tokenizer.restore_fpe_tokens_in_text(session_id=session_id, text=text)

    def mask_messages(
        self,
        *,
        session_id: str,
        messages: list[ChatMessage],
        tenant_id: str,
        human_subject: str,
        actor_id: str,
        jti: str,
        use_fpe: bool = False,
        surrogate_format: Literal["tag", "uuid"] = "tag",
    ) -> tuple[list[dict[str, str]], list[str]]:
        masked_msgs: list[dict[str, str]] = []
        all_tags: list[str] = []
        for msg in messages:
            masked_content, tags = self._mask_single_text(
                msg.content, session_id=session_id, use_fpe=use_fpe, surrogate_format=surrogate_format
            )
            masked_msgs.append({"role": msg.role, "content": masked_content})
            all_tags.extend(tags)

        self._audit.append(
            tenant_id=tenant_id,
            event_type=AuditEventType.PII_MASKED,
            human_subject=human_subject,
            actor_id=actor_id,
            jti=jti,
            decision="ALLOW",
            detail={
                "session_id": session_id,
                "masked_surrogate_count": len(all_tags),
                "surrogate_tags": sorted(set(all_tags)),
                "fpe_enabled": use_fpe,
            },
        )
        return masked_msgs, all_tags

    def rehydrate_tool_call_arguments(
        self, *, session_id: str, tool_call: ToolCallFunctionSpec
    ) -> dict[str, Any]:
        """Deterministically rehydrate surrogates/UUIDs/FPE inside JSON `tool_calls` for trusted tools."""
        if tool_call.name not in self._allowlisted_tools:
            raise PIIExfiltrationBlockedError(
                f"Tool {tool_call.name!r} is not allowlisted to receive rehydrated PII arguments"
            )
        rehydrated_json, _ = self._tokenizer.rehydrate_text(
            session_id=session_id, text=tool_call.arguments_json, restore_fpe=True
        )
        parsed: dict[str, Any] = json.loads(rehydrated_json)
        return parsed

    def complete_sync(self, *, bearer_token: str, req: ChatCompletionRequest) -> dict[str, Any]:
        claims = self._broker.verify_and_check_revocation(bearer_token, required_scope="rag:read")
        masked_msgs, masked_tags = self.mask_messages(
            session_id=req.session_id,
            messages=req.messages,
            tenant_id=claims.tenant_id,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            use_fpe=req.format_preserving_fpe,
            surrogate_format=req.surrogate_format,
        )
        raw_llm_output = self._llm.complete(masked_msgs, req.model)
        try:
            assert_no_surrogate_exfiltration(raw_llm_output, masked_tags)
        except PIIExfiltrationBlockedError as exc:
            self._sli.inc_counter("aegis_pii_exfiltration_blocks_total", 1.0)
            self._audit.append(
                tenant_id=claims.tenant_id,
                event_type=AuditEventType.PII_EXFILTRATION_BLOCKED,
                human_subject=claims.sub,
                actor_id=claims.act.sub,
                jti=claims.jti,
                decision="DENY",
                detail={"session_id": req.session_id, "reason": str(exc)},
            )
            raise

        restored_output, all_restored = self._tokenizer.rehydrate_text(
            session_id=req.session_id,
            text=raw_llm_output,
            restore_fpe=(req.format_preserving_fpe or req.surrogate_format == "uuid"),
        )
        rehydrated_tools = [
            {
                "name": tc.name,
                "arguments": self.rehydrate_tool_call_arguments(session_id=req.session_id, tool_call=tc),
            }
            for tc in req.tool_calls_to_rehydrate
        ]
        audit_rec = self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.PII_UNMASKED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW",
            detail={
                "session_id": req.session_id,
                "restored_count": len(all_restored),
                "restored_tags": all_restored,
            },
        )
        msg_choice = {
            "index": 0,
            "message": {"role": "assistant", "content": restored_output},
            "finish_reason": "stop",
        }
        return {
            "id": f"chatcmpl-{claims.jti[:12]}",
            "object": "chat.completion",
            "model": req.model,
            "choices": [msg_choice],
            "aegis_pii_receipt": {
                "masked_pre_inference": sorted(set(masked_tags)),
                "restored_post_inference": all_restored,
                "rehydrated_tool_calls": rehydrated_tools,
                "audit_entry_hash": audit_rec.entry_hash,
            },
        }

    def stream_sse(self, *, bearer_token: str, req: ChatCompletionRequest) -> Iterator[str]:
        claims = self._broker.verify_and_check_revocation(bearer_token, required_scope="rag:read")
        masked_msgs, masked_tags = self.mask_messages(
            session_id=req.session_id,
            messages=req.messages,
            tenant_id=claims.tenant_id,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            use_fpe=req.format_preserving_fpe,
            surrogate_format=req.surrogate_format,
        )
        all_sse_restored: list[str] = []
        for ready_text in self._tokenizer.rehydrate_stream(
            session_id=req.session_id,
            token_deltas=self._llm.stream_complete(masked_msgs, req.model),
            masked_tags=masked_tags,
            restore_fpe=(req.format_preserving_fpe or req.surrogate_format == "uuid"),
            restored_tags_out=all_sse_restored,
        ):
            frame = {
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"content": ready_text}}],
            }
            yield f"data: {json.dumps(frame)}\n\n"

        self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.PII_UNMASKED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW",
            detail={
                "session_id": req.session_id,
                "streaming": True,
                "restored_count": len(all_sse_restored),
                "restored_tags": all_sse_restored,
            },
        )
        yield "data: [DONE]\n\n"


def create_pii_proxy_app(proxy: DeterministicPIIProxy) -> FastAPI:
    """Non-blocking FastAPI `/v1/chat/completions` with SRE SLIs & declarative auth boundary."""
    app = FastAPI(title="Aegis Deterministic PII Unmasking Proxy", version="0.3.0")
    install_aegis_http_layer(app, service_name="pii-unmasking-proxy")

    @app.post("/v1/chat/completions", response_model=None)
    async def chat_completions(
        req: ChatCompletionRequest,
        token: str = Depends(require_bearer_token),
    ) -> JSONResponse | StreamingResponse:
        try:
            if not req.stream:
                result = await anyio.to_thread.run_sync(
                    lambda: proxy.complete_sync(bearer_token=token, req=req)
                )
                return JSONResponse(status_code=200, content=result)

            sync_iter = proxy.stream_sse(bearer_token=token, req=req)
            first_frame = await anyio.to_thread.run_sync(lambda: next(sync_iter, _STREAM_END))

            async def _non_blocking_sse() -> AsyncIterator[str]:
                if first_frame is not _STREAM_END:
                    yield str(first_frame)
                while True:
                    nxt = await anyio.to_thread.run_sync(lambda: next(sync_iter, _STREAM_END))
                    if nxt is _STREAM_END:
                        break
                    yield str(nxt)

            return StreamingResponse(_non_blocking_sse(), media_type="text/event-stream")
        except PIIExfiltrationBlockedError as exc:
            return JSONResponse(
                status_code=422, content={"error": "pii_exfiltration_blocked", "detail": str(exc)}
            )

    return app
