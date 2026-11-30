"""OpenAI-compatible HTTP & SSE PII Proxy with Feistel FPE, Aho-Corasick & Exfiltration Firewall."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Iterator
from typing import Any, Literal, Protocol

import anyio
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.http_middleware import (
    install_aegis_http_layer,
    require_bearer_token,
)
from aegis_core.models import AuditEventType
from aegis_core.ports import AuditLedgerPort, TokenVerifierPort
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from pii_unmasking_proxy.fpe_and_automaton import (
    AhoCorasickEntityMatcher,
    FeistelNumericFPE,
    PIIExfiltrationBlockedError,
    assert_no_surrogate_exfiltration,
)
from pii_unmasking_proxy.sse_stream import StreamingSurrogateRehydrator, mask_text_entities
from pii_unmasking_proxy.uuid_ner_fpe import (
    ContextualNERModelPort,
    DeterministicUUIDSwapper,
)
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault

_STREAM_END = object()


class UpstreamChatBackendPort(Protocol):
    """Port for upstream LLM receiving ONLY surrogate-masked payloads."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        ...

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        ...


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
        self._automaton = AhoCorasickEntityMatcher(custom_entity_dictionary or {})
        key_bytes = fpe_master_key or os.urandom(32)
        self._fpe = FeistelNumericFPE(key_bytes)
        self._uuid_swapper = DeterministicUUIDSwapper(key_bytes)
        self._ner = ner_adapter
        self._allowlisted_tools = allowlisted_rehydrate_tools or {
            "sap_create_purchase_order",
            "sap_get_vendor_status",
            "wire_transfer_lookup",
        }
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY

    def _allocate_surrogate(
        self,
        *,
        session_id: str,
        entity_type: str,
        raw_val: str,
        use_fpe: bool,
        surrogate_format: Literal["tag", "uuid"],
    ) -> str:
        if use_fpe and entity_type == "CC":
            digits = "".join(c for c in raw_val if c.isdigit())
            if len(digits) == 16:
                fpe_pan = self._fpe.mask_credit_card_luhn_preserving(digits, session_id=session_id)
                self._vault.register_fpe_token(
                    session_id=session_id, fpe_token=fpe_pan, raw_value=raw_val
                )
                self._sli.inc_counter("aegis_pii_fpe_operations_total", 1.0)
                return fpe_pan
        if use_fpe and entity_type == "SSN":
            ssn_digits = "".join(c for c in raw_val if c.isdigit())
            if len(ssn_digits) == 9:
                fpe_ssn = self._fpe.mask_ssn_format_preserving(ssn_digits, session_id=session_id)
                self._vault.register_fpe_token(
                    session_id=session_id, fpe_token=fpe_ssn, raw_value=raw_val
                )
                self._sli.inc_counter("aegis_pii_fpe_operations_total", 1.0)
                return fpe_ssn
        if surrogate_format == "uuid":
            syn_uuid = self._uuid_swapper.derive_uuid(
                session_id=session_id, entity_type=entity_type, raw_value=raw_val
            )
            self._vault.register_fpe_token(
                session_id=session_id, fpe_token=syn_uuid, raw_value=raw_val
            )
            return syn_uuid
        return self._vault.mask_entity(
            session_id=session_id, entity_type=entity_type, raw_value=raw_val
        )

    def _mask_single_text(
        self,
        text: str,
        *,
        session_id: str,
        use_fpe: bool,
        surrogate_format: Literal["tag", "uuid"] = "tag",
    ) -> tuple[str, list[str]]:
        tags: list[str] = []
        # 1. Single-pass O(L + Z) Aho-Corasick scan for 10,000+ custom deal/client codenames
        ac_hits = self._automaton.find_non_overlapping(text)
        if ac_hits:
            pieces: list[str] = []
            cur = 0
            for start, end, etype in ac_hits:
                pieces.append(text[cur:start])
                tag = self._allocate_surrogate(
                    session_id=session_id,
                    entity_type=etype,
                    raw_val=text[start:end],
                    use_fpe=use_fpe,
                    surrogate_format=surrogate_format,
                )
                tags.append(tag)
                pieces.append(tag)
                cur = end
            pieces.append(text[cur:])
            text = "".join(pieces)

        # 2. Optional pluggable local NER / HIPAA PHI token classifier
        if self._ner is not None:
            ner_hits = self._ner.detect_entities(text)
            if ner_hits:
                ner_pieces: list[str] = []
                cur = 0
                for ent in ner_hits:
                    ner_pieces.append(text[cur : ent.start])
                    tag = self._allocate_surrogate(
                        session_id=session_id,
                        entity_type=ent.entity_type,
                        raw_val=ent.raw_text,
                        use_fpe=use_fpe,
                        surrogate_format=surrogate_format,
                    )
                    tags.append(tag)
                    ner_pieces.append(tag)
                    cur = ent.end
                ner_pieces.append(text[cur:])
                text = "".join(ner_pieces)

        # 3. Single-pass O(L) regex + Luhn/IRS check with optional Feistel FPE / UUID
        def _mask_cb(etype: str, raw_val: str) -> str:
            return self._allocate_surrogate(
                session_id=session_id,
                entity_type=etype,
                raw_val=raw_val,
                use_fpe=use_fpe,
                surrogate_format=surrogate_format,
            )

        masked, regex_tags = mask_text_entities(text, _mask_cb)
        tags.extend(regex_tags)
        return masked, tags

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
                msg.content,
                session_id=session_id,
                use_fpe=use_fpe,
                surrogate_format=surrogate_format,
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
        self,
        *,
        session_id: str,
        tool_call: ToolCallFunctionSpec,
    ) -> dict[str, Any]:
        """Deterministically rehydrate surrogates/UUIDs/FPE inside JSON `tool_calls` for trusted tools."""
        if tool_call.name not in self._allowlisted_tools:
            raise PIIExfiltrationBlockedError(
                f"Tool {tool_call.name!r} is not allowlisted to receive rehydrated PII arguments"
            )
        rehydrator = StreamingSurrogateRehydrator(
            lambda tag: self._vault.unmask_tag(session_id=session_id, surrogate_tag=tag)
        )
        rehydrated_json = rehydrator.feed(tool_call.arguments_json) + rehydrator.flush()
        rehydrated_json, _ = self._restore_fpe_tokens_in_text(
            session_id=session_id, text=rehydrated_json
        )
        parsed: dict[str, Any] = json.loads(rehydrated_json)
        return parsed

    def _restore_fpe_tokens_in_text(self, *, session_id: str, text: str) -> tuple[str, list[str]]:
        restored_fpe: list[str] = []
        for fpe_tok in self._vault.active_fpe_tokens(session_id=session_id):
            if fpe_tok in text:
                raw_val = self._vault.unmask_fpe_token(session_id=session_id, fpe_token=fpe_tok)
                if raw_val is not None:
                    text = text.replace(fpe_tok, raw_val)
                    restored_fpe.append(fpe_tok)
            else:
                compact = fpe_tok.replace("-", "")
                if compact in text and compact.isdigit():
                    if len(compact) == 16:
                        dec_pan = self._fpe.unmask_credit_card_luhn_preserving(
                            fpe_tok, session_id=session_id
                        )
                        text = text.replace(compact, dec_pan)
                        restored_fpe.append(fpe_tok)
                    elif len(compact) == 9:
                        dec_ssn = self._fpe.unmask_ssn_format_preserving(
                            fpe_tok, session_id=session_id
                        )
                        text = text.replace(compact, dec_ssn)
                        restored_fpe.append(fpe_tok)
        return text, restored_fpe

    def complete_sync(
        self,
        *,
        bearer_token: str,
        req: ChatCompletionRequest,
    ) -> dict[str, Any]:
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

        rehydrator = StreamingSurrogateRehydrator(
            lambda tag: self._vault.unmask_tag(session_id=req.session_id, surrogate_tag=tag)
        )
        restored_output = rehydrator.feed(raw_llm_output) + rehydrator.flush()
        restored_fpe: list[str] = []
        if req.format_preserving_fpe or req.surrogate_format == "uuid":
            restored_output, restored_fpe = self._restore_fpe_tokens_in_text(
                session_id=req.session_id, text=restored_output
            )

        rehydrated_tools = [
            {
                "name": tc.name,
                "arguments": self.rehydrate_tool_call_arguments(
                    session_id=req.session_id, tool_call=tc
                ),
            }
            for tc in req.tool_calls_to_rehydrate
        ]

        all_restored = sorted(set(rehydrator.unmasked_tags) | set(restored_fpe))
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
        resp: dict[str, Any] = {
            "id": f"chatcmpl-{claims.jti[:12]}",
            "object": "chat.completion",
            "model": req.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": restored_output},
                    "finish_reason": "stop",
                }
            ],
            "aegis_pii_receipt": {
                "masked_pre_inference": sorted(set(masked_tags)),
                "restored_post_inference": all_restored,
                "rehydrated_tool_calls": rehydrated_tools,
                "audit_entry_hash": audit_rec.entry_hash,
            },
        }
        return resp

    def stream_sse(
        self,
        *,
        bearer_token: str,
        req: ChatCompletionRequest,
    ) -> Iterator[str]:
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
        rehydrator = StreamingSurrogateRehydrator(
            lambda tag: self._vault.unmask_tag(session_id=req.session_id, surrogate_tag=tag)
        )
        fpe_tokens = (
            self._vault.active_fpe_tokens(session_id=req.session_id)
            if (req.format_preserving_fpe or req.surrogate_format == "uuid")
            else []
        )
        fpe_carry = ""
        restored_fpe_all: list[str] = []
        rolling_window = ""

        for token_delta in self._llm.stream_complete(masked_msgs, req.model):
            rolling_window = (rolling_window + token_delta)[-256:]
            assert_no_surrogate_exfiltration(rolling_window, masked_tags)
            ready_text = rehydrator.feed(token_delta)
            if fpe_tokens:
                combined = fpe_carry + ready_text
                combined, hit_fpe = self._restore_fpe_tokens_in_text(
                    session_id=req.session_id, text=combined
                )
                restored_fpe_all.extend(hit_fpe)
                # Hold <=36 trailing chars only if they match a prefix of an active FPE/UUID token
                hold = 0
                for k in range(min(36, len(combined)), 0, -1):
                    suffix = combined[-k:]
                    if any(
                        ft.startswith(suffix) or ft.replace("-", "").startswith(suffix)
                        for ft in fpe_tokens
                    ):
                        hold = k
                        break
                if hold > 0:
                    fpe_carry = combined[-hold:]
                    ready_text = combined[:-hold]
                else:
                    fpe_carry = ""
                    ready_text = combined
            if ready_text:
                frame = {
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": ready_text}}],
                }
                yield f"data: {json.dumps(frame)}\n\n"

        tail = fpe_carry + rehydrator.flush()
        if fpe_tokens and tail:
            tail, hit_tail = self._restore_fpe_tokens_in_text(
                session_id=req.session_id, text=tail
            )
            restored_fpe_all.extend(hit_tail)
        if tail:
            frame = {
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"content": tail}}],
            }
            yield f"data: {json.dumps(frame)}\n\n"

        all_sse_restored = sorted(set(rehydrator.unmasked_tags) | set(restored_fpe_all))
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
                status_code=422,
                content={"error": "pii_exfiltration_blocked", "detail": str(exc)},
            )

    return app
