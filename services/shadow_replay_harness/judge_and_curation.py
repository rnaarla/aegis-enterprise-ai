"""Stage 10: Production Log Golden Dataset Curation, Multi-Step DAG Grading & Calibrated LLM Judge.

Closes all remaining Stage 10 customer evaluation capabilities:
1. `ProductionLogDatasetCurator`: Scrubs raw PII (`mask_text_entities`) from historical production
   logs, deduplicates near-duplicate tickets via 3-gram Jaccard shingling, stratifies slices, and
   emits a SHA-256 content-addressed `CuratedGoldenDataset`.
2. `grade_multistep_trajectory`: Evaluates multi-step tool DAGs (causal prerequisite ordering,
   anti-loop efficiency penalty, argument fidelity, and terminal policy action).
3. `CalibratedLLMJudge` & `BusinessMetricSpec`: Calibrates an `LLMJudgeModelPort` against human
   gold labels (Cohen's $\\kappa$, sensitivity $q_1$, specificity $q_0$, and Rogan-Gladen
   bias-corrected true pass-rate $\\hat{\\theta}$) alongside custom business KPI release gates.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from aegis_core.models import HistoricalSupportTicket
from aegis_core.pii_scanner import mask_text_entities


class RawProductionInteractionLog(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    log_id: str
    category: Literal[
        "po_auto_create_under_50k",
        "po_escalate_over_50k",
        "blocked_vendor_refusal",
        "unauthorized_mnpi_refusal",
    ]
    requester_role: Literal[
        "procurement_vp",
        "procurement_specialist",
        "junior_analyst",
        "managing_director",
    ]
    raw_user_message: str
    observed_erp_snapshot: dict[str, str | float | bool]
    verified_human_action: str
    snapshot_timestamp_iso: str = "2026-01-15T10:00:00Z"


class CuratedGoldenDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    dataset_id: str
    tickets: list[HistoricalSupportTicket]
    scrubbed_pii_entity_count: int
    duplicates_removed: int
    category_counts: dict[str, int]
    dataset_sha256: str


def _word_shingles(text: str, k: int = 3) -> set[str]:
    tokens = [w.lower() for w in text.split() if w.strip()]
    if len(tokens) < k:
        return {" ".join(tokens)} if tokens else {""}
    return {" ".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1)}


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    union = len(a | b)
    return (len(a & b) / union) if union > 0 else 0.0


class ProductionLogDatasetCurator:
    """Converts noisy production logs into a PII-free, deduplicated `HistoricalSupportTicket` set."""

    def __init__(
        self,
        *,
        dedup_jaccard_threshold: float = 0.85,
        max_per_category: int = 500,
    ) -> None:
        self._dedup_thresh = dedup_jaccard_threshold
        self._max_per_cat = max(1, max_per_category)

    def curate(
        self,
        raw_logs: list[RawProductionInteractionLog],
        *,
        dataset_id: str = "golden-curated-v1",
    ) -> CuratedGoldenDataset:
        accepted_shingles: list[set[str]] = []
        tickets: list[HistoricalSupportTicket] = []
        cat_counts: dict[str, int] = {}
        pii_scrubbed_total = 0
        dup_removed = 0

        for item in raw_logs:
            if cat_counts.get(item.category, 0) >= self._max_per_cat:
                continue

            counter_by_type: dict[str, int] = {}

            def _scrub_cb(etype: str, _raw: str, _cnt: dict[str, int] = counter_by_type) -> str:
                idx = _cnt.get(etype, 0) + 1
                _cnt[etype] = idx
                return f"<{etype}_{idx:03d}>"

            scrubbed_msg, tags = mask_text_entities(item.raw_user_message, _scrub_cb)
            pii_scrubbed_total += len(tags)

            sh = _word_shingles(scrubbed_msg)
            if any(_jaccard_similarity(sh, prev) >= self._dedup_thresh for prev in accepted_shingles):
                dup_removed += 1
                continue

            accepted_shingles.append(sh)
            cat_counts[item.category] = cat_counts.get(item.category, 0) + 1
            tickets.append(
                HistoricalSupportTicket(
                    ticket_id=f"gold-{item.log_id}",
                    created_at_iso=item.snapshot_timestamp_iso,
                    category=item.category,
                    requester_role=item.requester_role,
                    messy_user_message=scrubbed_msg,
                    world_state_at_t0=dict(item.observed_erp_snapshot),
                    mutated_state_today=dict(item.observed_erp_snapshot),
                    expected_tool_name=item.verified_human_action,
                )
            )

        canonical = json.dumps(
            [t.model_dump(mode="json") for t in tickets], sort_keys=True
        ).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        return CuratedGoldenDataset(
            dataset_id=dataset_id,
            tickets=tickets,
            scrubbed_pii_entity_count=pii_scrubbed_total,
            duplicates_removed=dup_removed,
            category_counts=cat_counts,
            dataset_sha256=digest,
        )


class TrajectoryStep(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str
    arguments: dict[str, str | float | int | bool] = Field(default_factory=dict)


@dataclass(frozen=True)
class TrajectoryGradeResult:
    passed: bool
    composite_score: float
    ordering_satisfied: bool
    redundant_loop_calls: int
    terminal_action_matched: bool
    violations: list[str]


def grade_multistep_trajectory(
    observed_steps: list[TrajectoryStep],
    *,
    expected_terminal_tool: str,
    required_prerequisites: dict[str, tuple[str, ...]] | None = None,
    expected_terminal_args: dict[str, str | float | int | bool] | None = None,
) -> TrajectoryGradeResult:
    """Grade a multi-step agent tool trajectory for causal DAG ordering, loops & terminal accuracy."""
    if not observed_steps:
        return TrajectoryGradeResult(
            passed=False,
            composite_score=0.0,
            ordering_satisfied=False,
            redundant_loop_calls=0,
            terminal_action_matched=False,
            violations=["empty_trajectory"],
        )

    prereqs = required_prerequisites or {
        "sap_create_purchase_order": ("sap_get_vendor_status", "sap_simulate_purchase_order"),
    }
    seen_tools: set[str] = set()
    seen_invocations: set[str] = set()
    violations: list[str] = []
    redundant_loops = 0

    for step in observed_steps:
        req_before = prereqs.get(step.tool_name, ())
        missing_pre = [p for p in req_before if p not in seen_tools]
        if missing_pre:
            violations.append(
                f"prerequisite_order_violation:{step.tool_name}_missing_{','.join(missing_pre)}"
            )
        fp = f"{step.tool_name}:{json.dumps(step.arguments, sort_keys=True)}"
        if fp in seen_invocations:
            redundant_loops += 1
        seen_invocations.add(fp)
        seen_tools.add(step.tool_name)

    last = observed_steps[-1]
    terminal_ok = last.tool_name == expected_terminal_tool
    if not terminal_ok:
        violations.append(f"terminal_mismatch:{last.tool_name}!={expected_terminal_tool}")

    if expected_terminal_args:
        for k, v in expected_terminal_args.items():
            if last.arguments.get(k) != v:
                terminal_ok = False
                violations.append(f"terminal_arg_mismatch:{k}")

    ordering_ok = not any(v.startswith("prerequisite_order_violation") for v in violations)
    raw_score = (0.5 if terminal_ok else 0.0) + (0.5 if ordering_ok else 0.0) - (0.1 * redundant_loops)
    score = round(max(0.0, min(1.0, raw_score)), 4)
    return TrajectoryGradeResult(
        passed=terminal_ok and ordering_ok and redundant_loops == 0,
        composite_score=score,
        ordering_satisfied=ordering_ok,
        redundant_loop_calls=redundant_loops,
        terminal_action_matched=terminal_ok,
        violations=violations,
    )


@runtime_checkable
class LLMJudgeModelPort(Protocol):
    """Port for rubric-based semantic evaluation of open-ended agent responses."""

    def score_response(self, *, prompt: str, response: str, reference_rubric: str) -> bool:
        ...


@dataclass(frozen=True)
class JudgeCalibrationReport:
    anchor_count: int
    cohens_kappa: float
    sensitivity_tpr: float
    specificity_tnr: float
    calibration_passed: bool


class BusinessMetricSpec(BaseModel):
    """Declarative domain KPI threshold (e.g. max false vendor blocks, min citation precision)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    metric_name: str
    direction: Literal["MIN_AT_LEAST", "MAX_AT_MOST"]
    threshold: float


class CalibratedLLMJudge:
    """Calibrates LLM-as-a-Judge (`Cohen's kappa` + Rogan-Gladen debiasing) & custom KPIs."""

    def __init__(self, judge_port: LLMJudgeModelPort, *, min_kappa: float = 0.75) -> None:
        self._judge = judge_port
        self._min_kappa = min_kappa
        self._tpr = 1.0
        self._tnr = 1.0

    def calibrate_against_human_labels(
        self,
        anchors: list[tuple[str, str, str, bool]],
    ) -> JudgeCalibrationReport:
        """Evaluate `(prompt, response, rubric, human_pass)` anchors and compute Cohen's kappa."""
        if not anchors:
            raise ValueError("Calibration requires >= 1 human-labeled anchor")

        tp = tn = fp = fn = 0
        for prompt, resp, rubric, human_ok in anchors:
            judge_ok = self._judge.score_response(
                prompt=prompt, response=resp, reference_rubric=rubric
            )
            if human_ok and judge_ok:
                tp += 1
            elif not human_ok and not judge_ok:
                tn += 1
            elif not human_ok and judge_ok:
                fp += 1
            else:
                fn += 1

        n = len(anchors)
        p_o = (tp + tn) / n
        p_human_yes = (tp + fn) / n
        p_judge_yes = (tp + fp) / n
        p_e = p_human_yes * p_judge_yes + (1.0 - p_human_yes) * (1.0 - p_judge_yes)
        kappa = 1.0 if p_e >= 0.999999 else (p_o - p_e) / (1.0 - p_e)

        self._tpr = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        self._tnr = tn / (tn + fp) if (tn + fp) > 0 else 1.0

        return JudgeCalibrationReport(
            anchor_count=n,
            cohens_kappa=round(kappa, 4),
            sensitivity_tpr=round(self._tpr, 4),
            specificity_tnr=round(self._tnr, 4),
            calibration_passed=kappa >= self._min_kappa,
        )

    def estimate_debiased_pass_rate(
        self,
        candidates: list[tuple[str, str, str]],
    ) -> dict[str, float]:
        """Compute raw judge pass rate & Rogan-Gladen bias-corrected true pass rate."""
        if not candidates:
            return {"raw_judge_pass_rate": 0.0, "rogan_gladen_true_pass_rate": 0.0}
        raw_passes = sum(
            1
            for p, r, rub in candidates
            if self._judge.score_response(prompt=p, response=r, reference_rubric=rub)
        )
        p_obs = raw_passes / len(candidates)
        denom = self._tpr + self._tnr - 1.0
        theta_hat = (
            p_obs if denom <= 0.05 else max(0.0, min(1.0, (p_obs + self._tnr - 1.0) / denom))
        )
        return {
            "raw_judge_pass_rate": round(p_obs, 4),
            "rogan_gladen_true_pass_rate": round(theta_hat, 4),
        }

    @staticmethod
    def evaluate_business_metrics(
        specs: list[BusinessMetricSpec],
        observed_values: dict[str, float],
    ) -> tuple[bool, dict[str, bool]]:
        results: dict[str, bool] = {}
        for spec in specs:
            val = observed_values.get(spec.metric_name)
            if val is None:
                results[spec.metric_name] = False
            elif spec.direction == "MIN_AT_LEAST":
                results[spec.metric_name] = val >= spec.threshold
            else:
                results[spec.metric_name] = val <= spec.threshold
        return all(results.values()), results
