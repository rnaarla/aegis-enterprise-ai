"""Stage 9: Silent-Failure Semantic Health Alerting & Usage-Based Billing Meters.

Closes all remaining Stage 9 customer health & commercial monetization capabilities:
1. `SilentFailureHealthMonitor`: Detects semantic AI degradation that returns `HTTP 200 OK`
   (empty/abstained RAG spikes, ungrounded citation spikes, `<30s` user frustration re-prompt
   churn, and human-escalation surges) before customer executive sponsors churn.
2. `UsageBasedBillingMeter`: Idempotent usage metering (`meter_event_id` dedup), hourly watermarked
   tenant/department rollups, pre-paid enterprise commit drawdown + overage invoice calculation,
   and HMAC-SHA256 signed billing webhooks (Stripe Billing / Orb / Metronome compatible).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from collections import deque
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry


class QualitySignalSample(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    rag_empty_or_abstained: bool = False
    citation_ungrounded: bool = False
    user_reprompted_under_30s: bool = False
    human_escalated: bool = False


class SilentFailureAlert(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    signal_type: Literal[
        "EMPTY_OR_ABSTAINED_RAG_SPIKE",
        "UNGROUNDED_CITATION_SPIKE",
        "RAPID_REPROMPT_FRUSTRATION_CHURN",
        "HUMAN_ESCALATION_SURGE",
    ]
    severity: Literal["WARNING", "PAGE_CSM_AND_SRE"]
    observed_rate: float
    threshold_rate: float
    sample_count: int
    runbook_ref: str


class SilentFailureHealthMonitor:
    """Sliding-window detector for `HTTP 200 OK` semantic AI degradation & customer health risk."""

    def __init__(
        self,
        *,
        window_size: int = 50,
        min_samples: int = 5,
        max_empty_rag_rate: float = 0.25,
        max_ungrounded_rate: float = 0.05,
        max_reprompt_churn_rate: float = 0.20,
        max_escalation_rate: float = 0.30,
        sli_registry: SLIRegistry | None = None,
    ) -> None:
        self._win = max(5, window_size)
        self._min_n = max(1, min_samples)
        self._max_empty = max_empty_rag_rate
        self._max_ungrounded = max_ungrounded_rate
        self._max_reprompt = max_reprompt_churn_rate
        self._max_escalation = max_escalation_rate
        self._lock = threading.Lock()
        self._samples: dict[str, deque[QualitySignalSample]] = {}
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY

    def record_signal(self, sample: QualitySignalSample) -> list[SilentFailureAlert]:
        with self._lock:
            buf = self._samples.setdefault(sample.tenant_id, deque(maxlen=self._win))
            buf.append(sample)
        return self.evaluate_alerts(sample.tenant_id)

    def evaluate_alerts(self, tenant_id: str) -> list[SilentFailureAlert]:
        with self._lock:
            items = list(self._samples.get(tenant_id, ()))
        n = len(items)
        if n < self._min_n:
            return []

        checks: list[
            tuple[
                Literal[
                    "EMPTY_OR_ABSTAINED_RAG_SPIKE",
                    "UNGROUNDED_CITATION_SPIKE",
                    "RAPID_REPROMPT_FRUSTRATION_CHURN",
                    "HUMAN_ESCALATION_SURGE",
                ],
                float,
                float,
                Literal["WARNING", "PAGE_CSM_AND_SRE"],
                str,
            ]
        ] = [
            (
                "EMPTY_OR_ABSTAINED_RAG_SPIKE",
                sum(1 for x in items if x.rag_empty_or_abstained) / n,
                self._max_empty,
                "WARNING",
                "https://runbooks.aegis.internal/silent-health#rag-empty-spike",
            ),
            (
                "UNGROUNDED_CITATION_SPIKE",
                sum(1 for x in items if x.citation_ungrounded) / n,
                self._max_ungrounded,
                "PAGE_CSM_AND_SRE",
                "https://runbooks.aegis.internal/silent-health#citation-hallucination",
            ),
            (
                "RAPID_REPROMPT_FRUSTRATION_CHURN",
                sum(1 for x in items if x.user_reprompted_under_30s) / n,
                self._max_reprompt,
                "WARNING",
                "https://runbooks.aegis.internal/silent-health#user-reprompt-churn",
            ),
            (
                "HUMAN_ESCALATION_SURGE",
                sum(1 for x in items if x.human_escalated) / n,
                self._max_escalation,
                "PAGE_CSM_AND_SRE",
                "https://runbooks.aegis.internal/silent-health#escalation-surge",
            ),
        ]
        alerts: list[SilentFailureAlert] = []
        for sig_type, obs, thresh, sev, rb in checks:
            if obs > thresh:
                self._sli.inc_counter(
                    "aegis_silent_failure_alerts_total",
                    1.0,
                    {"tenant": tenant_id, "signal": sig_type},
                )
                alerts.append(
                    SilentFailureAlert(
                        tenant_id=tenant_id,
                        signal_type=sig_type,
                        severity=sev,
                        observed_rate=round(obs, 4),
                        threshold_rate=thresh,
                        sample_count=n,
                        runbook_ref=rb,
                    )
                )
        return alerts


class BillingLineItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    hour_bucket_utc: str
    cost_center: str
    billable_tokens: int
    verified_resolutions: int
    gross_usage_usd: float


class TenantBillingInvoice(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    generated_at: datetime
    prepaid_commit_usd: float = Field(ge=0.0)
    gross_usage_usd: float = Field(ge=0.0)
    prepaid_drawdown_usd: float = Field(ge=0.0)
    overage_due_usd: float = Field(ge=0.0)
    remaining_prepaid_balance_usd: float = Field(ge=0.0)
    line_items: list[BillingLineItem]
    webhook_hmac_sha256: str


class UsageBasedBillingMeter:
    """Idempotent usage meter with hourly rollups, pre-paid commit drawdown & signed webhooks."""

    def __init__(self, *, webhook_signing_key: bytes = b"aegis-billing-meter-hmac-v1") -> None:
        self._hmac_key = webhook_signing_key
        self._lock = threading.Lock()
        self._seen_event_ids: set[str] = set()
        self._prepaid_commits: dict[str, float] = {}
        # `(tenant_id, hour_bucket, cost_center) -> [tokens, verified_count, gross_usd]`
        self._rollups: dict[tuple[str, str, str], list[float]] = {}

    def configure_prepaid_commit(self, tenant_id: str, commit_usd: float) -> None:
        if commit_usd < 0.0:
            raise ValueError("commit_usd must be >= 0")
        with self._lock:
            self._prepaid_commits[tenant_id] = round(commit_usd, 4)

    def record_billable_usage(
        self,
        *,
        event_id: str,
        tenant_id: str,
        cost_center: str,
        total_tokens: int,
        computed_cost_usd: float,
        verified_resolved: bool,
        occurred_at: datetime | None = None,
    ) -> bool:
        """Record usage idempotently (`False` on duplicate `event_id`)."""
        ts = (occurred_at or datetime.now(tz=UTC)).astimezone(UTC)
        hour_bucket = ts.strftime("%Y-%m-%dT%H:00:00Z")
        with self._lock:
            if event_id in self._seen_event_ids:
                return False
            self._seen_event_ids.add(event_id)
            key = (tenant_id, hour_bucket, cost_center)
            agg = self._rollups.setdefault(key, [0.0, 0.0, 0.0])
            agg[0] += float(total_tokens)
            agg[1] += 1.0 if verified_resolved else 0.0
            agg[2] += float(computed_cost_usd)
            return True

    def generate_invoice(self, tenant_id: str) -> TenantBillingInvoice:
        with self._lock:
            commit = self._prepaid_commits.get(tenant_id, 0.0)
            items: list[BillingLineItem] = []
            gross = 0.0
            for (t_id, hr, cc), agg in sorted(self._rollups.items()):
                if t_id != tenant_id:
                    continue
                amt = round(agg[2], 6)
                gross += amt
                items.append(
                    BillingLineItem(
                        hour_bucket_utc=hr,
                        cost_center=cc,
                        billable_tokens=int(agg[0]),
                        verified_resolutions=int(agg[1]),
                        gross_usage_usd=amt,
                    )
                )

        gross_r = round(gross, 4)
        drawdown = round(min(commit, gross_r), 4)
        overage = round(max(0.0, gross_r - drawdown), 4)
        rem_balance = round(max(0.0, commit - drawdown), 4)

        canonical = json.dumps(
            {
                "tenant_id": tenant_id,
                "gross_usage_usd": gross_r,
                "prepaid_drawdown_usd": drawdown,
                "overage_due_usd": overage,
                "line_count": len(items),
            },
            sort_keys=True,
        ).encode("utf-8")
        sig = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

        return TenantBillingInvoice(
            tenant_id=tenant_id,
            generated_at=datetime.now(tz=UTC),
            prepaid_commit_usd=commit,
            gross_usage_usd=gross_r,
            prepaid_drawdown_usd=drawdown,
            overage_due_usd=overage,
            remaining_prepaid_balance_usd=rem_balance,
            line_items=items,
            webhook_hmac_sha256=sig,
        )

    def build_signed_billing_webhook_payload(self, tenant_id: str) -> dict[str, Any]:
        inv = self.generate_invoice(tenant_id)
        return {
            "provider_schema": "aegis.billing.meter.v1",
            "invoice": inv.model_dump(mode="json"),
            "signature_header": f"sha256={inv.webhook_hmac_sha256}",
        }
