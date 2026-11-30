"""Stage 6: RFC 4122 Deterministic UUID Swapping & Contextual NER / HIPAA PHI Adapter Port.

Provides:
1. `DeterministicUUIDSwapper`: Keyed HMAC-SHA256 -> RFC 4122 v4 synthetic UUIDs (`8-4-4-4-12`)
   preserving UUID schema compatibility in SQL/JSON tools while remaining unlinkable across sessions.
2. `ContextualNERModelPort` & `EnhancedHeuristicPHIAndNERAdapter`: Pluggable local NER/PHI interface
   (Presidio / ONNX GLiNER / BERT) with a zero-network default adapter catching hyphenated/apostrophe
   names (`Sarah O'Connor`), short East Asian / international names (`Patient: Li Wei`), US/E.164
   phone numbers, HIPAA Medical Record Numbers (`MRN-...`), and Dates of Birth (`DOB: ...`).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

UUID_V4_FIND_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)

_MRN_RE = re.compile(r"\bMRN[-:\s#]?(\d{6,10})\b", re.IGNORECASE)
_DOB_RE = re.compile(
    r"\b(?:DOB|Date of Birth)\s*[:=-]?\s*(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})\b",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)
_CONTEXT_NAME_RE = re.compile(
    r"(?:(?<=\bPatient:\s)|(?<=\bClient:\s)|(?<=\bContact:\s)|(?<=\bBeneficiary:\s)|"
    r"(?<=\bAttn:\s)|(?<=\bfor\s))"
    r"([A-Z][a-zA-Z'\u2019-]{1,24}(?:\s+[A-Z][a-zA-Z'\u2019-]{1,24}){1,2})\b"
)
_APOSTROPHE_OR_HYPHEN_NAME_RE = re.compile(
    r"\b([A-Z][a-z]{1,20}\s+(?:O['\u2019][A-Z][a-z]{2,20}|[A-Z][a-z]{1,20}-[A-Z][a-z]{1,20})|"
    r"[A-Z][a-z]{1,20}-[A-Z][a-z]{1,20}\s+[A-Z][a-z]{2,20})\b"
)


class DeterministicUUIDSwapper:
    """Derives deterministic, reversible RFC 4122 v4 synthetic UUIDs per `(session_id, entity)`."""

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) < 16:
            raise ValueError("UUID swapper master_key must be >= 16 bytes")
        self._key = master_key

    def derive_uuid(self, *, session_id: str, entity_type: str, raw_value: str) -> str:
        digest = bytearray(
            hmac.new(
                self._key,
                f"aegis-uuid-v1|{session_id}|{entity_type}|{raw_value.strip()}".encode(),
                hashlib.sha256,
            ).digest()[:16]
        )
        # Set RFC 4122 version 4 (0100xxxx) and variant 1 (10xxxxxx) bits
        digest[6] = (digest[6] & 0x0F) | 0x40
        digest[8] = (digest[8] & 0x3F) | 0x80
        return str(uuid.UUID(bytes=bytes(digest)))


@dataclass(frozen=True)
class DetectedNEREntity:
    start: int
    end: int
    entity_type: str
    raw_text: str


@runtime_checkable
class ContextualNERModelPort(Protocol):
    """Port for local CPU/GPU NER & HIPAA PHI token classification (ONNX / Presidio / GLiNER)."""

    def detect_entities(self, text: str) -> list[DetectedNEREntity]:
        ...


class EnhancedHeuristicPHIAndNERAdapter:
    """Zero-network contextual NER + HIPAA PHI detector complementing `aegis_core.pii_scanner`."""

    _STOPWORDS = frozenset(
        {
            "Purchase Order",
            "Project Chronos",
            "Project Titan",
            "Meridian Financial",
            "United States",
            "Approval Gate",
            "Wire Transfer",
        }
    )

    def detect_entities(self, text: str) -> list[DetectedNEREntity]:
        candidates: list[DetectedNEREntity] = []
        for m in _MRN_RE.finditer(text):
            candidates.append(DetectedNEREntity(m.start(), m.end(), "MRN", m.group(0)))
        for m in _DOB_RE.finditer(text):
            candidates.append(DetectedNEREntity(m.start(1), m.end(1), "DOB", m.group(1)))
        for m in _PHONE_RE.finditer(text):
            candidates.append(DetectedNEREntity(m.start(), m.end(), "PHONE", m.group(0)))
        for m in _APOSTROPHE_OR_HYPHEN_NAME_RE.finditer(text):
            val = m.group(1)
            if val not in self._STOPWORDS:
                candidates.append(DetectedNEREntity(m.start(1), m.end(1), "PERSON", val))
        for m in _CONTEXT_NAME_RE.finditer(text):
            val = m.group(1)
            if val not in self._STOPWORDS:
                candidates.append(DetectedNEREntity(m.start(1), m.end(1), "PERSON", val))

        candidates.sort(key=lambda e: (e.start, -(e.end - e.start)))
        non_overlapping: list[DetectedNEREntity] = []
        cursor = 0
        for ent in candidates:
            if ent.start >= cursor:
                non_overlapping.append(ent)
                cursor = ent.end
        return non_overlapping
