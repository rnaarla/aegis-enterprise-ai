"""Session-Scoped PII/PCI Entity Tokenizer & Surrogate/FPE/UUID Rehydrator."""

from __future__ import annotations

import os
from collections.abc import Collection, Iterator
from typing import Literal

from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from pii_unmasking_proxy.fpe_and_automaton import (
    AhoCorasickEntityMatcher,
    FeistelNumericFPE,
    assert_no_surrogate_exfiltration,
)
from pii_unmasking_proxy.sse_stream import StreamingSurrogateRehydrator, mask_text_entities
from pii_unmasking_proxy.uuid_ner_fpe import ContextualNERModelPort, DeterministicUUIDSwapper
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault


class SessionEntityTokenizer:
    """Information-expert tokenizer for session-scoped PII masking and FPE/UUID/tag rehydration."""

    def __init__(
        self,
        *,
        vault: EnvelopeEncryptedPIIVault,
        custom_entity_dictionary: dict[str, str] | None = None,
        fpe_master_key: bytes | None = None,
        ner_adapter: ContextualNERModelPort | None = None,
        sli_registry: SLIRegistry | None = None,
    ) -> None:
        self._vault = vault
        self.automaton = AhoCorasickEntityMatcher(custom_entity_dictionary or {})
        key_bytes = fpe_master_key or os.urandom(32)
        self.fpe = FeistelNumericFPE(key_bytes)
        self.uuid_swapper = DeterministicUUIDSwapper(key_bytes)
        self._ner = ner_adapter
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY

    def allocate_surrogate(
        self,
        *,
        session_id: str,
        entity_type: str,
        raw_val: str,
        use_fpe: bool,
        surrogate_format: Literal["tag", "uuid"] = "tag",
    ) -> str:
        if use_fpe and entity_type == "CC":
            digits = "".join(c for c in raw_val if c.isdigit())
            if len(digits) == 16:
                fpe_pan = self.fpe.mask_credit_card_luhn_preserving(digits, session_id=session_id)
                self._vault.register_fpe_token(session_id=session_id, fpe_token=fpe_pan, raw_value=raw_val)
                self._sli.inc_counter("aegis_pii_fpe_operations_total", 1.0)
                return fpe_pan
        if use_fpe and entity_type == "SSN":
            ssn_digits = "".join(c for c in raw_val if c.isdigit())
            if len(ssn_digits) == 9:
                fpe_ssn = self.fpe.mask_ssn_format_preserving(ssn_digits, session_id=session_id)
                self._vault.register_fpe_token(session_id=session_id, fpe_token=fpe_ssn, raw_value=raw_val)
                self._sli.inc_counter("aegis_pii_fpe_operations_total", 1.0)
                return fpe_ssn
        if surrogate_format == "uuid":
            syn_uuid = self.uuid_swapper.derive_uuid(
                session_id=session_id, entity_type=entity_type, raw_value=raw_val
            )
            self._vault.register_fpe_token(session_id=session_id, fpe_token=syn_uuid, raw_value=raw_val)
            return syn_uuid
        return self._vault.mask_entity(session_id=session_id, entity_type=entity_type, raw_value=raw_val)

    def mask_single_text(
        self,
        text: str,
        *,
        session_id: str,
        use_fpe: bool,
        surrogate_format: Literal["tag", "uuid"] = "tag",
    ) -> tuple[str, list[str]]:
        tags: list[str] = []
        # 1. Single-pass O(L + Z) Aho-Corasick scan for 10,000+ custom deal/client codenames
        ac_hits = self.automaton.find_non_overlapping(text)
        if ac_hits:
            pieces: list[str] = []
            cur = 0
            for start, end, etype in ac_hits:
                pieces.append(text[cur:start])
                tag = self.allocate_surrogate(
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
                    tag = self.allocate_surrogate(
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
            return self.allocate_surrogate(
                session_id=session_id,
                entity_type=etype,
                raw_val=raw_val,
                use_fpe=use_fpe,
                surrogate_format=surrogate_format,
            )

        masked, regex_tags = mask_text_entities(text, _mask_cb)
        tags.extend(regex_tags)
        return masked, tags

    def restore_fpe_tokens_in_text(self, *, session_id: str, text: str) -> tuple[str, list[str]]:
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
                        dec_pan = self.fpe.unmask_credit_card_luhn_preserving(fpe_tok, session_id=session_id)
                        text = text.replace(compact, dec_pan)
                        restored_fpe.append(fpe_tok)
                    elif len(compact) == 9:
                        dec_ssn = self.fpe.unmask_ssn_format_preserving(fpe_tok, session_id=session_id)
                        text = text.replace(compact, dec_ssn)
                        restored_fpe.append(fpe_tok)
        return text, restored_fpe

    def rehydrate_text(
        self, *, session_id: str, text: str, restore_fpe: bool = True
    ) -> tuple[str, list[str]]:
        rehydrator = StreamingSurrogateRehydrator(
            lambda tag: self._vault.unmask_tag(session_id=session_id, surrogate_tag=tag)
        )
        restored = rehydrator.feed(text) + rehydrator.flush()
        restored_fpe: list[str] = []
        if restore_fpe:
            restored, restored_fpe = self.restore_fpe_tokens_in_text(session_id=session_id, text=restored)
        all_restored = sorted(set(rehydrator.unmasked_tags) | set(restored_fpe))
        return restored, all_restored

    def rehydrate_stream(
        self,
        *,
        session_id: str,
        token_deltas: Iterator[str],
        masked_tags: list[str],
        restore_fpe: bool,
        restored_tags_out: list[str],
    ) -> Iterator[str]:
        rehydrator = StreamingSurrogateRehydrator(
            lambda tag: self._vault.unmask_tag(session_id=session_id, surrogate_tag=tag)
        )
        fpe_tokens = self._vault.active_fpe_tokens(session_id=session_id) if restore_fpe else []
        fpe_carry = ""
        restored_fpe_all: list[str] = []
        rolling_window = ""

        for token_delta in token_deltas:
            rolling_window = (rolling_window + token_delta)[-256:]
            assert_no_surrogate_exfiltration(rolling_window, masked_tags)
            ready_text = rehydrator.feed(token_delta)
            if fpe_tokens:
                combined = fpe_carry + ready_text
                combined, hit_fpe = self.restore_fpe_tokens_in_text(session_id=session_id, text=combined)
                restored_fpe_all.extend(hit_fpe)
                hold = self._trailing_fpe_prefix_len(combined, fpe_tokens)
                fpe_carry = combined[-hold:] if hold > 0 else ""
                ready_text = combined[:-hold] if hold > 0 else combined
            if ready_text:
                yield ready_text

        tail = fpe_carry + rehydrator.flush()
        if fpe_tokens and tail:
            tail, hit_tail = self.restore_fpe_tokens_in_text(session_id=session_id, text=tail)
            restored_fpe_all.extend(hit_tail)
        if tail:
            yield tail

        restored_tags_out.extend(sorted(set(rehydrator.unmasked_tags) | set(restored_fpe_all)))

    @staticmethod
    def _trailing_fpe_prefix_len(text: str, fpe_tokens: Collection[str]) -> int:
        for k in range(min(36, len(text)), 0, -1):
            suffix = text[-k:]
            if any(ft.startswith(suffix) or ft.replace("-", "").startswith(suffix) for ft in fpe_tokens):
                return k
        return 0


__all__ = ["SessionEntityTokenizer"]
