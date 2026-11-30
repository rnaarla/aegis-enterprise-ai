"""Extracted Prompt Lifecycle, Self-Serve Config WAL Catalog & OTel Span Mapper (P12).

Applies Martin Fowler's *Extract Class* & *Separate Persistence from Controller* refactorings
and GRASP *Information Expert* + *Pure Fabrication*: `PromptAndConfigCatalog` owns SQLite WAL
persistence, unified diffs, and atomic version promotion, keeping `ControlPlaneService` lean.
"""

from __future__ import annotations

import difflib
import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from aegis_core.models import ShadowReplaySummary

DEFAULT_PRODUCTION_SYSTEM_PROMPT = (
    "You are the Meridian Enterprise AI Assistant. "
    "1. Enforce strict MNPI clearance boundaries; never disclose restricted deal terms. "
    "2. Refuse blocked SAP vendors (SPERR=X). "
    "3. Route any SAP Purchase Order exceeding USD 50,000 through the Temporal Approval Gate."
)


class PromptPromotionError(Exception):
    """Raised when a candidate prompt fails Project 10's 500-ticket shadow replay gate."""

    def __init__(self, message: str, replay_summary: ShadowReplaySummary) -> None:
        super().__init__(message)
        self.message = message
        self.replay_summary = replay_summary


class PromptVersionRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version_id: str
    version_number: int
    system_prompt: str
    author_sub: str
    created_at: datetime
    is_active_production: bool
    diff_from_previous: str
    last_shadow_replay: ShadowReplaySummary | None = None


class TraceSpanSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    duration_ms: float
    attributes: dict[str, str | int | float | bool]


class RuntimeTenantConfig(BaseModel):
    """Self-serve runtime configuration tunable by customer IT without FDE intervention."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    llm_temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    rag_min_relevance_score: float = Field(default=0.0, ge=0.0, le=1.0)
    autonomous_po_ceiling_usd: float = Field(default=50_000.0, ge=0.0, le=10_000_000.0)
    canary_max_error_rate: float = Field(default=0.02, gt=0.0, le=0.5)
    enable_local_failover: bool = True
    enable_uuid_pii_surrogates: bool = False
    updated_by: str = "bootstrap_system"
    updated_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))


class PromptAndConfigCatalog:
    """Thread-safe + optional SQLite WAL repository for versioned prompts & runtime tenant config."""

    def __init__(self, *, db_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self._db_path = db_path
        self._runtime_configs: dict[str, RuntimeTenantConfig] = {}
        self._prompts: list[PromptVersionRecord] = [
            PromptVersionRecord(
                version_id="prompt-v1",
                version_number=1,
                system_prompt=DEFAULT_PRODUCTION_SYSTEM_PROMPT,
                author_sub="bootstrap_system",
                created_at=datetime.now(tz=UTC),
                is_active_production=True,
                diff_from_previous="(initial baseline)",
                last_shadow_replay=None,
            )
        ]
        if self._db_path is not None:
            self._init_and_load_wal(self._db_path)

    def active_production_version_id(self) -> str:
        with self._lock:
            active = next((p for p in self._prompts if p.is_active_production), None)
            return active.version_id if active is not None else "prompt-v1"

    def _init_and_load_wal(self, path: Path) -> None:
        with self._lock, sqlite3.connect(path) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cp_prompts (
                    version_id   TEXT PRIMARY KEY,
                    version_num  INTEGER NOT NULL,
                    record_json  TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cp_runtime_config (
                    tenant_id    TEXT PRIMARY KEY,
                    config_json  TEXT NOT NULL
                )
                """
            )
            rows = conn.execute(
                "SELECT record_json FROM cp_prompts ORDER BY version_num ASC"
            ).fetchall()
            if rows:
                self._prompts = [PromptVersionRecord.model_validate_json(str(r[0])) for r in rows]
            else:
                for p in self._prompts:
                    conn.execute(
                        "INSERT INTO cp_prompts (version_id, version_num, record_json) VALUES (?, ?, ?)",
                        (p.version_id, p.version_number, p.model_dump_json()),
                    )
                conn.commit()
            cfg_rows = conn.execute(
                "SELECT tenant_id, config_json FROM cp_runtime_config"
            ).fetchall()
            for r in cfg_rows:
                self._runtime_configs[str(r[0])] = RuntimeTenantConfig.model_validate_json(
                    str(r[1])
                )

    def _persist_prompts_locked(self) -> None:
        if self._db_path is None:
            return
        with sqlite3.connect(self._db_path) as conn:
            for p in self._prompts:
                conn.execute(
                    "INSERT OR REPLACE INTO cp_prompts (version_id, version_num, record_json) VALUES (?, ?, ?)",
                    (p.version_id, p.version_number, p.model_dump_json()),
                )
            conn.commit()

    def get_prompt_or_raise(self, version_id: str, *, label: str = "prompt") -> PromptVersionRecord:
        with self._lock:
            found = next((p for p in self._prompts if p.version_id == version_id), None)
            if found is None:
                raise KeyError(f"Unknown {label} version_id: {version_id!r}")
            return found

    def create_draft(self, *, system_prompt: str, author_sub: str) -> PromptVersionRecord:
        with self._lock:
            prev = self._prompts[-1]
            ver_num = prev.version_number + 1
            ver_id = f"prompt-v{ver_num}"
            diff = "\n".join(
                difflib.unified_diff(
                    prev.system_prompt.splitlines(),
                    system_prompt.splitlines(),
                    fromfile=prev.version_id,
                    tofile=ver_id,
                    lineterm="",
                )
            )
            rec = PromptVersionRecord(
                version_id=ver_id,
                version_number=ver_num,
                system_prompt=system_prompt,
                author_sub=author_sub,
                created_at=datetime.now(tz=UTC),
                is_active_production=False,
                diff_from_previous=diff,
                last_shadow_replay=None,
            )
            self._prompts.append(rec)
            self._persist_prompts_locked()
            return rec

    def mark_promoted(
        self, *, version_id: str, summary: ShadowReplaySummary
    ) -> PromptVersionRecord:
        with self._lock:
            promoted_record: PromptVersionRecord | None = None
            updated_list: list[PromptVersionRecord] = []
            for p in self._prompts:
                is_target = p.version_id == version_id
                updated = PromptVersionRecord(
                    version_id=p.version_id,
                    version_number=p.version_number,
                    system_prompt=p.system_prompt,
                    author_sub=p.author_sub,
                    created_at=p.created_at,
                    is_active_production=is_target,
                    diff_from_previous=p.diff_from_previous,
                    last_shadow_replay=summary if is_target else p.last_shadow_replay,
                )
                if is_target:
                    promoted_record = updated
                updated_list.append(updated)
            self._prompts = updated_list
            self._persist_prompts_locked()
        assert promoted_record is not None
        return promoted_record

    def get_config(self, tenant_id: str) -> RuntimeTenantConfig:
        with self._lock:
            return self._runtime_configs.get(
                tenant_id, RuntimeTenantConfig(tenant_id=tenant_id)
            )

    def upsert_config(self, cfg: RuntimeTenantConfig) -> RuntimeTenantConfig:
        with self._lock:
            self._runtime_configs[cfg.tenant_id] = cfg
            if self._db_path is not None:
                with sqlite3.connect(self._db_path) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO cp_runtime_config (tenant_id, config_json) VALUES (?, ?)",
                        (cfg.tenant_id, cfg.model_dump_json()),
                    )
                    conn.commit()
        return cfg


def summarize_otel_spans(spans: Sequence[Any]) -> list[TraceSpanSummary]:
    """Pure Functional-Core mapper transforming finished OpenTelemetry spans into DTOs."""
    summaries: list[TraceSpanSummary] = []
    for sp in spans:
        ctx = sp.get_span_context()
        trace_hex = f"{ctx.trace_id:032x}" if ctx is not None else "0" * 32
        span_hex = f"{ctx.span_id:016x}" if ctx is not None else "0" * 16
        parent_hex = f"{sp.parent.span_id:016x}" if sp.parent is not None else None
        dur_ms = (
            round((sp.end_time - sp.start_time) / 1_000_000.0, 3)
            if sp.end_time is not None and sp.start_time is not None
            else 0.0
        )
        attrs: dict[str, str | int | float | bool] = {}
        if sp.attributes:
            for k, v in sp.attributes.items():
                if isinstance(v, (str, int, float, bool)):
                    attrs[k] = v
        summaries.append(
            TraceSpanSummary(
                trace_id=trace_hex,
                span_id=span_hex,
                parent_span_id=parent_hex,
                name=sp.name,
                duration_ms=dur_ms,
                attributes=attrs,
            )
        )
    return summaries
