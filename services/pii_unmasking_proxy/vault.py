"""HKDF-SHA256 + AES-256-GCM envelope-encrypted deterministic PII vault ($O(S_{\\max})$ space)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aegis_core.dsa import BoundedLRUTTLCache


@dataclass(frozen=True)
class EncryptedVaultEntry:
    surrogate_tag: str
    entity_type: str
    nonce: bytes
    ciphertext: bytes


@dataclass
class _SessionVaultBucket:
    dek: bytes
    counters: dict[str, int] = field(default_factory=dict)
    hmac_to_tag: dict[str, str] = field(default_factory=dict)
    tag_to_entry: dict[str, EncryptedVaultEntry] = field(default_factory=dict)
    surname_to_tag: dict[str, str] = field(default_factory=dict)
    fpe_token_to_entry: dict[str, EncryptedVaultEntry] = field(default_factory=dict)


class EnvelopeEncryptedPIIVault:
    """Bounded-memory AES-256-GCM session vault with optional L2 encrypted Redis write-through."""

    def __init__(
        self,
        master_kek: bytes | None = None,
        *,
        max_sessions: int = 10_000,
        session_ttl_seconds: float = 3_600.0,
        shared_kv_client: Any = None,
    ) -> None:
        self._kek = master_kek if master_kek is not None else os.urandom(32)
        if len(self._kek) != 32:
            raise ValueError("Master KEK must be 256 bits (32 bytes)")
        self._lock = threading.RLock()
        self._ttl_sec = max(60, int(session_ttl_seconds))
        self._kv = shared_kv_client
        self._sessions: BoundedLRUTTLCache[str, _SessionVaultBucket] = BoundedLRUTTLCache(
            max_size=max_sessions,
            default_ttl_seconds=session_ttl_seconds,
        )

    @staticmethod
    def _decode_kv(raw: Any) -> str | None:
        if raw is None:
            return None
        return raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)

    def _get_or_create_bucket_locked(self, session_id: str) -> _SessionVaultBucket:
        bucket = self._sessions.get(session_id)
        if bucket is not None:
            return bucket
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"aegis-pii-vault-v1",
            info=f"session:{session_id}".encode(),
        )
        bucket = _SessionVaultBucket(dek=hkdf.derive(self._kek))
        self._sessions.put(session_id, bucket)
        return bucket

    def _next_entity_index_locked(
        self, bucket: _SessionVaultBucket, session_id: str, entity_type: str
    ) -> int:
        if self._kv is not None:
            cnt_key = f"pii:cnt:{session_id}:{entity_type}"
            if hasattr(self._kv, "incr"):
                idx = int(self._kv.incr(cnt_key))
                if hasattr(self._kv, "expire"):
                    self._kv.expire(cnt_key, self._ttl_sec)
            else:
                prev = self._decode_kv(self._kv.get(cnt_key))
                idx = (int(prev) if prev is not None else bucket.counters.get(entity_type, 0)) + 1
                self._kv.setex(cnt_key, self._ttl_sec, str(idx))
            bucket.counters[entity_type] = max(bucket.counters.get(entity_type, 0), idx)
            return idx
        idx = bucket.counters.get(entity_type, 0) + 1
        bucket.counters[entity_type] = idx
        return idx

    def _write_tag_entry_locked(
        self, bucket: _SessionVaultBucket, session_id: str, entry: EncryptedVaultEntry
    ) -> None:
        bucket.tag_to_entry[entry.surrogate_tag] = entry
        if self._kv is not None:
            payload = json.dumps(
                {
                    "entity_type": entry.entity_type,
                    "nonce": base64.b64encode(entry.nonce).decode("ascii"),
                    "ct": base64.b64encode(entry.ciphertext).decode("ascii"),
                }
            )
            self._kv.setex(f"pii:tag:{session_id}:{entry.surrogate_tag}", self._ttl_sec, payload)

    def _load_tag_entry_locked(
        self, session_id: str, surrogate_tag: str
    ) -> tuple[_SessionVaultBucket, EncryptedVaultEntry] | None:
        bucket = self._sessions.get(session_id)
        if bucket is not None and surrogate_tag in bucket.tag_to_entry:
            return bucket, bucket.tag_to_entry[surrogate_tag]
        if self._kv is None:
            return None
        raw = self._decode_kv(self._kv.get(f"pii:tag:{session_id}:{surrogate_tag}"))
        if raw is None:
            return None
        doc = json.loads(raw)
        bucket = self._get_or_create_bucket_locked(session_id)
        entry = EncryptedVaultEntry(
            surrogate_tag=surrogate_tag,
            entity_type=str(doc["entity_type"]),
            nonce=base64.b64decode(str(doc["nonce"])),
            ciphertext=base64.b64decode(str(doc["ct"])),
        )
        bucket.tag_to_entry[surrogate_tag] = entry
        return bucket, entry

    def mask_entity(self, *, session_id: str, entity_type: str, raw_value: str) -> str:
        """Allocate or reuse `<TYPE_NNN>` in $O(1)$ time with AES-256-GCM AAD encryption."""
        normalized = raw_value.strip()
        with self._lock:
            bucket = self._get_or_create_bucket_locked(session_id)

            if entity_type == "PERSON":
                parts = normalized.replace(".", "").split()
                if len(parts) == 2 and parts[0].lower() in ("mr", "ms", "mrs", "dr"):
                    surname = parts[1].lower()
                    if surname in bucket.surname_to_tag:
                        return bucket.surname_to_tag[surname]
                    if self._kv is not None:
                        s_tag = self._decode_kv(self._kv.get(f"pii:sur:{session_id}:{surname}"))
                        if s_tag is not None:
                            bucket.surname_to_tag[surname] = s_tag
                            return s_tag

            lookup_mac = hmac.new(
                bucket.dek,
                f"{entity_type}:{normalized}".encode(),
                hashlib.sha256,
            ).hexdigest()
            existing = bucket.hmac_to_tag.get(lookup_mac)
            if existing is None and self._kv is not None:
                existing = self._decode_kv(self._kv.get(f"pii:hmac:{session_id}:{lookup_mac}"))
                if existing is not None:
                    bucket.hmac_to_tag[lookup_mac] = existing
            if existing is not None:
                return existing

            idx = self._next_entity_index_locked(bucket, session_id, entity_type)
            tag = f"<{entity_type}_{idx:03d}>"

            nonce = os.urandom(12)
            aad = f"{session_id}|{tag}|{entity_type}".encode()
            ciphertext = AESGCM(bucket.dek).encrypt(nonce, normalized.encode("utf-8"), aad)

            bucket.hmac_to_tag[lookup_mac] = tag
            if self._kv is not None:
                self._kv.setex(f"pii:hmac:{session_id}:{lookup_mac}", self._ttl_sec, tag)

            self._write_tag_entry_locked(
                bucket,
                session_id,
                EncryptedVaultEntry(
                    surrogate_tag=tag,
                    entity_type=entity_type,
                    nonce=nonce,
                    ciphertext=ciphertext,
                ),
            )

            if entity_type == "PERSON":
                words = normalized.split()
                if len(words) >= 2 and words[0].rstrip(".").lower() not in (
                    "mr",
                    "ms",
                    "mrs",
                    "dr",
                ):
                    surname = words[-1].lower()
                    bucket.surname_to_tag[surname] = tag
                    if self._kv is not None:
                        self._kv.setex(f"pii:sur:{session_id}:{surname}", self._ttl_sec, tag)

            return tag

    def register_custom_surrogate(
        self, *, session_id: str, surrogate_tag: str, entity_type: str, raw_value: str
    ) -> None:
        """Encrypt and persist a custom surrogate (e.g. RFC 4122 deterministic UUID) in L1+L2."""
        normalized = raw_value.strip()
        with self._lock:
            bucket = self._get_or_create_bucket_locked(session_id)
            if surrogate_tag in bucket.tag_to_entry:
                return
            nonce = os.urandom(12)
            aad = f"{session_id}|{surrogate_tag}|{entity_type}".encode()
            ciphertext = AESGCM(bucket.dek).encrypt(nonce, normalized.encode("utf-8"), aad)
            self._write_tag_entry_locked(
                bucket,
                session_id,
                EncryptedVaultEntry(
                    surrogate_tag=surrogate_tag,
                    entity_type=entity_type,
                    nonce=nonce,
                    ciphertext=ciphertext,
                ),
            )

    def unmask_tag(self, *, session_id: str, surrogate_tag: str) -> str | None:
        """Decrypt `<TYPE_NNN>` or custom UUID surrogate in $O(1)$ time via L1 or L2 Redis."""
        with self._lock:
            loaded = self._load_tag_entry_locked(session_id, surrogate_tag)
            if loaded is None:
                return None
            bucket, entry = loaded
            dek = bucket.dek

        aad = f"{session_id}|{entry.surrogate_tag}|{entry.entity_type}".encode()
        plaintext = AESGCM(dek).decrypt(entry.nonce, entry.ciphertext, aad)
        return plaintext.decode("utf-8")

    def inspect_raw_ciphertext(self, *, session_id: str, surrogate_tag: str) -> bytes | None:
        with self._lock:
            loaded = self._load_tag_entry_locked(session_id, surrogate_tag)
            return loaded[1].ciphertext if loaded is not None else None

    def register_fpe_token(self, *, session_id: str, fpe_token: str, raw_value: str) -> None:
        """Store AES-256-GCM encrypted original PAN/SSN formatting keyed by synthetic FPE token."""
        normalized = raw_value.strip()
        with self._lock:
            bucket = self._get_or_create_bucket_locked(session_id)
            if fpe_token in bucket.fpe_token_to_entry:
                return
            nonce = os.urandom(12)
            aad = f"{session_id}|{fpe_token}|FPE_CC".encode()
            ciphertext = AESGCM(bucket.dek).encrypt(nonce, normalized.encode("utf-8"), aad)
            entry = EncryptedVaultEntry(
                surrogate_tag=fpe_token,
                entity_type="FPE_CC",
                nonce=nonce,
                ciphertext=ciphertext,
            )
            bucket.fpe_token_to_entry[fpe_token] = entry
            if self._kv is not None:
                payload = json.dumps(
                    {
                        "nonce": base64.b64encode(nonce).decode("ascii"),
                        "ct": base64.b64encode(ciphertext).decode("ascii"),
                    }
                )
                self._kv.setex(f"pii:fpe:{session_id}:{fpe_token}", self._ttl_sec, payload)
                idx_key = f"pii:fpe_index:{session_id}"
                existing_raw = self._decode_kv(self._kv.get(idx_key))
                tok_list: list[str] = json.loads(existing_raw) if existing_raw else []
                if fpe_token not in tok_list:
                    tok_list.append(fpe_token)
                    self._kv.setex(idx_key, self._ttl_sec, json.dumps(tok_list))

    def active_fpe_tokens(self, *, session_id: str) -> list[str]:
        with self._lock:
            bucket = self._sessions.get(session_id)
            local_tokens = list(bucket.fpe_token_to_entry.keys()) if bucket is not None else []
            if self._kv is not None:
                raw = self._decode_kv(self._kv.get(f"pii:fpe_index:{session_id}"))
                if raw:
                    for tok in json.loads(raw):
                        if tok not in local_tokens:
                            local_tokens.append(str(tok))
            return local_tokens

    def unmask_fpe_token(self, *, session_id: str, fpe_token: str) -> str | None:
        """Decrypt an FPE synthetic PAN/SSN back to its exact original caller representation."""
        with self._lock:
            bucket = self._sessions.get(session_id)
            entry = bucket.fpe_token_to_entry.get(fpe_token) if bucket is not None else None
            if entry is None and self._kv is not None:
                raw = self._decode_kv(self._kv.get(f"pii:fpe:{session_id}:{fpe_token}"))
                if raw is not None:
                    doc = json.loads(raw)
                    bucket = self._get_or_create_bucket_locked(session_id)
                    entry = EncryptedVaultEntry(
                        surrogate_tag=fpe_token,
                        entity_type="FPE_CC",
                        nonce=base64.b64decode(str(doc["nonce"])),
                        ciphertext=base64.b64decode(str(doc["ct"])),
                    )
                    bucket.fpe_token_to_entry[fpe_token] = entry
            if bucket is None or entry is None:
                return None
            dek = bucket.dek
        aad = f"{session_id}|{entry.surrogate_tag}|FPE_CC".encode()
        return AESGCM(dek).decrypt(entry.nonce, entry.ciphertext, aad).decode("utf-8")
