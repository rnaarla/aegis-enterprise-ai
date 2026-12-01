# Aegis Enterprise AI — SLO, SLI & Error-Budget Governance Catalog

> **Diligence Cross-Reference:** Directly addresses **PE Technical Due Diligence Assessment Section 7** (*"Observability and SRE: SLO catalog, error-budget policy, alert ownership, cardinality limits, log/trace retention, MTTA/MTTR, customer notification SLAs"*) and **Section 12** (*"No on-call/SLO evidence"*).
>
> **Scope & Honesty Qualification (`RULE[user_global]`):**
> - **Design Targets Enforced In-Repo — Production Historical Uptime Not Yet Established:** Every availability (`99.95%`), latency (`p95`/`p99`), and burn-rate threshold below is **codified and tested in-repo** via `SLIRegistry` (`packages/aegis_core/sli_metrics.py`), `install_aegis_http_layer` (`packages/aegis_core/http_middleware.py`), and Kubernetes `PrometheusRule` (`deploy/helm/aegis/templates/sre-operability.yaml`).
> - Because Aegis currently has **`0` live commercial customer production enclaves**, historical multi-month production uptime logs, PagerDuty rotation records, historical MTTA/MTTR medians, and live DORA incident histories do not yet exist and are classified as **`Off-Repo VDR / Post-Cutover Operational Deliverables`**.

---

## 1. Formal Service Level Indicator (SLI) Specifications

Every online Aegis FastAPI service exposes Prometheus `0.0.4` OpenMetrics at `GET /metrics` (scraped every `15s` by `ServiceMonitor` `{{ .Release.Name }}-runtime-metrics`) and live JSON SLO burn state at `GET /v1/sli/summary` (`packages/aegis_core/http_middleware.py`). Health/scrape probes (`/healthz`, `/readyz`, `/metrics`) are excluded from SLI request denominators so readiness polling never dilutes error rates.

### 1.1 Core Golden-Signal & Security SLIs

| SLI Category | Metric Identifier(s) | Exact Mathematical Definition | Code / Manifest Enforcement |
| :--- | :--- | :--- | :--- |
| **1. Request Availability (In-Process Fault SLI)** | `aegis_http_requests_total{service,method,route,status}` | `(Total Requests - Unhandled 5xx Faults [status >= 500 and status != 503]) / Total Valid Requests` | `SLIRegistry.record_sli_request` (`packages/aegis_core/sli_metrics.py`) separates unhandled `5xx` bugs from intentional fail-closed `503` backpressure (`gpu_overload` / `sap_backpressure`). |
| **2. Enclave End-to-End Availability (Prometheus Burn SLI)** | `aegis_http_requests_total{status=~"5.."}` | `1 - (sum(rate(aegis_http_requests_total{status=~"5.."}[W])) / sum(rate(aegis_http_requests_total[W])))` | `PrometheusRule` `{{ .Release.Name }}-sre-multi-burn-slo` (`deploy/helm/aegis/templates/sre-operability.yaml`) pages on **all** `5xx` including sustained `503` saturation. |
| **3. Request Latency Distribution** | `aegis_http_request_duration_seconds_{bucket,sum,count}` | Cumulative histogram across `11` fixed buckets (`1ms` to `2.5s`) + `2,048`-sample sliding ring for exact `p50`/`p95`/`p99` | `DEFAULT_LATENCY_BUCKETS_SECONDS` & `_HistogramSeries` (`packages/aegis_core/sli_metrics.py`). |
| **4. PII Exfiltration Firewall Integrity** | `aegis_pii_exfiltration_blocks_total` | Monotonic count of blocked prompt-injection attempts embedding surrogates inside Markdown URLs, spaced tokens, or Base64 | `DeterministicPIIProxy.complete_sync` (`services/pii_unmasking_proxy/proxy.py`); target unhandled bypass rate = **`0`**. |
| **5. Canary Progressive Auto-Rollback** | `aegis_canary_auto_rollbacks_total{tenant}` | Count of candidate prompt/config rollouts automatically aborted upon breaching `max_error_rate_slo` (`5%`) or `2,000ms` latency ceiling | `CanaryRolloutController` & `ControlPlaneService` (`services/admin_control_plane/canary_and_governance.py`, `portal_api.py`). |
| **6. Silent Semantic Failure Rate** | `aegis_silent_failure_alerts_total{tenant,signal}` | Detects `HTTP 200` quality regressions (`empty_rag_recall`, `ungrounded_citation`, `user_reprompt_loop`, `human_escalation_spike`) | `SilentFailureHealthMonitor` (`services/finops_telemetry/billing_and_health.py`). |

### 1.2 Complete Registered OpenMetrics Inventory (30 In-Repo Metrics)

| Metric Name | Type | Bounded Labels | Emitting Module | Operational Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `aegis_http_requests_total` | `counter` | `service`, `method`, `route`, `status` | `aegis_core/sli_metrics.py` | Golden Signal: Traffic & HTTP error rate |
| `aegis_http_request_duration_seconds` | `histogram` | `service`, `method`, `route`, `le` | `aegis_core/sli_metrics.py` | Golden Signal: Request latency (`1ms..2.5s`) |
| `aegis_http_in_flight_requests` | `gauge` | `service` | `aegis_core/http_middleware.py` | Golden Signal: Pod concurrency saturation & drain |
| `aegis_tokens_minted_total` | `counter` | `grant`, `token_type` | `sso_delegation_broker/broker.py` | RFC 8693 `at+jwt` token issuance volume |
| `aegis_dpop_verifications_total` | `counter` | `outcome` | `sso_delegation_broker/dpop_ssf.py` | RFC 9449 DPoP proof checks (`verified`, `replayed`, `bad_sig`, `stale_iat`, etc.) |
| `aegis_ssf_events_processed_total` | `counter` | `matched` | `sso_delegation_broker/dpop_ssf.py` | OpenID SSF/CAEP push revocations processed |
| `aegis_keyring_rotations_total` | `counter` | *(none)* | `sso_delegation_broker/broker.py` | Dual-key ES256 JWKS signing rotations |
| `aegis_rag_retrievals_total` | `counter` | `rls_forced` | `secure_rag_engine/engine.py` | Authorized RAG queries verifying `rls_forced="true"` |
| `aegis_rag_abstentions_total` | `counter` | *(none)* | `secure_rag_engine/engine.py` | Calibrated low-evidence RAG abstentions |
| `aegis_rag_citation_checks_total` | `counter` | `grounded` | `secure_rag_engine/engine.py` | Lexical provenance entailment checks |
| `aegis_pii_exfiltration_blocks_total` | `counter` | *(none)* | `pii_unmasking_proxy/proxy.py` | Blocked URL/Base64/spaced PII exfiltration attempts |
| `aegis_pii_fpe_operations_total` | `counter` | *(none)* | `pii_unmasking_proxy/token_rehydrator.py` | Feistel Luhn PAN & IRS SSN FPE operations |
| `aegis_mcp_aimd_concurrency_limit` | `gauge` | *(none)* | `mcp_erp_bridge/bridge.py` | Current AIMD congestion window toward ERP |
| `aegis_mcp_aimd_shed_total` | `counter` | *(none)* | `mcp_erp_bridge/bridge.py` | Fast-shed MCP calls protecting SAP/Oracle |
| `aegis_mcp_rate_limited_total` | `counter` | `connector` | `mcp_erp_bridge/rest_oracle_browser.py` | Per-connector `429 Retry-After` token-bucket hits |
| `aegis_mcp_saga_compensations_total` | `counter` | *(none)* | `mcp_erp_bridge/bridge.py` | Multi-ERP reverse-order Saga rollbacks executed |
| `aegis_webauthn_stepup_verifications_total` | `counter` | *(none)* | `temporal_approval_gate/gate.py` | Verified W3C FIDO2 (`UV=1`) hardware step-ups |
| `aegis_quorum_partial_votes_total` | `counter` | *(none)* | `temporal_approval_gate/gate.py` | M-of-N approval votes recorded |
| `aegis_quorum_completed_workflows_total` | `counter` | *(none)* | `temporal_approval_gate/gate.py` | Approved & committed ERP quorum workflows |
| `aegis_edge_kv_shed_total` | `counter` | `priority` | `edge_triage_router/router.py` | Fail-closed `503` WFQ sheds under GPU KV saturation |
| `aegis_conformal_local_offloads_total` | `counter` | *(none)* | `edge_triage_router/router.py` | Prompts resolved locally via conformal cascade |
| `aegis_cloud_failover_total` | `counter` | `requested_model`, `fallback_model` | `edge_triage_router/local_runtimes.py` | Automatic cloud-LLM -> local-GPU failovers |
| `aegis_finops_budget_decisions_total` | `counter` | `decision` | `finops_telemetry/engine.py` | `ALLOW`, `STEP_DOWN_LOCAL_MODEL` (80%), `HARD_STOP` (100%) |
| `aegis_finops_token_anomalies_total` | `counter` | `tenant` | `finops_telemetry/engine.py` | Welford `Z >= 3.0` runaway agent loop detections |
| `aegis_silent_failure_alerts_total` | `counter` | `tenant`, `signal` | `finops_telemetry/billing_and_health.py` | Semantic quality degradation alerts |
| `aegis_canary_traffic_weight_pct` | `gauge` | `tenant` | `admin_control_plane/portal_api.py` | Active canary traffic percentage (`0..100`) |
| `aegis_canary_auto_rollbacks_total` | `counter` | `tenant` | `admin_control_plane/portal_api.py` | Automatic SLO-breach canary rollbacks |
| `aegis_ingestor_chunks_total` | `counter` | `action` | `legacy_ingestor/pipeline.py` | Merkle delta chunks (`inserted`, `skipped_unchanged`) |
| `aegis_etl_reconciled_batches_total` | `counter` | *(none)* | `legacy_ingestor/csv_reconcile_db2.py` | Batches passing `Decimal('0.00')` control-total gate |
| `aegis_etl_reconciliation_failures_total` | `counter` | *(none)* | `legacy_ingestor/csv_reconcile_db2.py` | Quarantined batches failing financial penny balance |

---

## 2. Per-Plane Availability, Latency & Saturation Design SLO Targets

> **Note:** Latency targets below govern **Aegis Enclave Control-Plane Overhead** (token exchange, Redis nonce/revocation pipeline, PostgreSQL `FORCE RLS` hybrid query, Aho-Corasick/Feistel PII tokenization, and policy evaluation), anchored with safety headroom above empirical single-host measurements in `benchmarks/latest_benchmark_report.md`. Upstream frontier LLM token generation (`1–15s`) and customer SAP/Oracle WAN round-trips are metered on separate child spans (`gen_ai.chat`, `mcp.soap_call`).

| Plane & Service | Rolling 30-Day Availability Design Target | Monthly Error Budget (`30d`) | Control-Plane `p95` Latency Target | Control-Plane `p99` Latency Target | Saturation / Capacity Ceiling |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Plane A — `sso-delegation-broker` (`:8081`)** | **`99.95%`** | `21.6 min` (`0.05%`) | `<= 25 ms` *(bench: `0.97 ms` local)* | `<= 60 ms` *(bench: `1.08 ms` local)* | HPA scale-out at `70%` CPU (`3..12` pods); Redis `maxmemory < 80%` (`noeviction`) |
| **Plane A — `edge-triage-router` (`:8088`)** | **`99.95%`** *(CPU router)* / **`99.90%`** *(with GPU `vLLM`)* | `21.6 min` / `43.2 min` | `<= 30 ms` *(CPU)* / `<= 250 ms` *(L4 AWQ 8B `<48` tok)* | `<= 75 ms` *(CPU)* / `<= 500 ms` *(L4 AWQ 8B)* | GPU KV-cache `>= 90%` sheds `BATCH_LOW` lane first, failing closed (`503`) before spilling MNPI |
| **Plane B — `secure-rag-engine` (`:8084`)** | **`99.95%`** | `21.6 min` (`0.05%`) | `<= 120 ms` *(bench: `20.9 ms` 8-worker PG RLS)* | `<= 250 ms` *(bench: `24.7 ms` 8-worker PG RLS)* | `BoundedPostgresPool(max_connections=16)` per pod; PG `statement_timeout = 2000ms` |
| **Plane B — `pii-unmasking-proxy` (`:8086`)** | **`99.95%`** | `21.6 min` (`0.05%`) | `<= 15 ms` proxy overhead *(bench: `0.59 ms` local)* | `<= 35 ms` proxy overhead *(bench: `0.70 ms` local)* | `BoundedLRUTTLCache(max_sessions=10,000)` L1 + Redis L2 (`3,600s` TTL) |
| **Plane C — `mcp-erp-bridge` (`:8085`)** | **`99.90%`** *(excluding upstream SAP maintenance)* | `43.2 min` (`0.10%`) | `<= 40 ms` bridge overhead *(excl. SAP BAPI)* | `<= 100 ms` bridge overhead | AIMD window auto-halves on upstream `5xx` / timeout (`aegis_mcp_aimd_concurrency_limit`) |
| **Plane C — `temporal-approval-gate` (`:8087`)** | **`99.95%`** | `21.6 min` (`0.05%`) | `<= 50 ms` webhook/signal ingestion | `<= 120 ms` webhook/signal ingestion | Durable `72h` human approval wait window; SQLite WAL `PRAGMA synchronous=FULL` |
| **Plane C — `finops-telemetry` (`:8089`)** | **`99.95%`** *(budget admission API)* | `21.6 min` (`0.05%`) | `<= 20 ms` atomic budget reservation | `<= 50 ms` atomic budget reservation | Bounded `4,096`-span OTel ring (`PA/EL`: never blocks user requests on OTLP sink outage) |
| **Plane C — `admin-control-plane` (`:8092`)** | **`99.90%`** *(control plane decoupled from data plane)* | `43.2 min` (`0.10%`) | `<= 150 ms` admin/SCIM/Explain API | `<= 400 ms` WORM bundle signing | Planes A & B continue serving autonomously if Admin pod undergoes maintenance |

---

## 3. Multi-Window Burn-Rate Alerts & Alert Ownership

Implemented following Chapter 5 of the *Google SRE Workbook* inside both `deploy/helm/aegis/templates/sre-operability.yaml` (`PrometheusRule`) and `packages/aegis_core/sli_metrics.py` (`SLIRegistry.evaluate_slo`, guarded by a `>= 20` request minimum traffic floor to suppress low-QPS false-positive paging):

| Alert Name | Short Window | Long Window | Burn Multiplier (`99.95%` SLO) | Error-Rate Threshold | `for` Hold | Budget Consumed | Delivery Channel & Accountable Owner |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`AegisFastErrorBudgetBurn14x`** | `5m` | `1h` | **`14.4x`** | `> 0.72%` `5xx` in **both** windows | `2m` | `2%` of 30d budget in `1h` | **Pager (`SEV-1` / `SEV-2`)** -> Primary On-Call Platform SRE + Service Lead |
| **`AegisSlowErrorBudgetBurn6x`** | `30m` | `6h` | **`6.0x`** | `> 0.30%` `5xx` in **both** windows | `15m` | `5%` of 30d budget in `6h` | **Ticket (`SEV-3`)** -> Next-Business-Hour Triage Queue |
| **`AegisTargetDown`** | `2m` | — | `up == 0` | Scrape target unreachable | `2m` | Immediate pod/mesh fault | **Pager (`SEV-2`)** -> Primary On-Call Platform SRE |
| **`AegisPrometheusWatchdog`** | Continuous | — | `vector(1)` | Dead-man's switch heartbeat missing | `5m` | Telemetry pipeline blind spot | **Pager (`SEV-2`)** -> Dead-Man's Snitch / Alertmanager Watchdog |
| **`*-sev1-break-glass-assume-role`** | `1m` | — | `>= 1` STS event | Emergency `break_glass_emergency_admin` assumed | `0m` | Security / Control-Plane Lockout | **Immediate SIEM + SecOps Page (`< 60s`)** (`deploy/terraform/*/main.tf`) |

---

## 4. Error-Budget Release Freeze & Automated Canary Policy

1. **Automated Progressive Canary Gate (`1% -> 10% -> 25% -> 50% -> 100%`):**
   - No system prompt or tenant policy promotes directly to `100%` without passing `ShadowReplayHarness` (`500`-ticket Paired Bootstrap `CI99` non-regression gate).
   - During live rollout (`CanaryRolloutController`), if `observed_samples >= 10` and `observed_error_rate > max_error_rate_slo` (or `latency_ms > 2000.0`), traffic resets atomically to `0%` in `< 1ms` and increments `aegis_canary_auto_rollbacks_total`.
2. **Yellow Zone (`< 25%` Monthly Error Budget Remaining):**
   - Discretionary configuration rollouts require co-signature by the Platform SRE Lead.
   - Weekly VPC Chaos GameDay (`chaosGameday.schedule`) runs strictly in read-only synthetic probe mode.
3. **Red Zone — Mandatory Error-Budget Release Freeze (`0%` Remaining / `error_budget_remaining_ratio == 0.0`):**
   - **All feature deployments and non-emergency schema migrations freeze immediately** across the affected enclave.
   - **Permitted Exceptions Only:** (a) Critical/High security CVE patches (`CVSS >= 7.0`), (b) direct reliability fixes remediating the root cause of the budget burn, or (c) dual-custody CISO/VP-Engineering emergency sign-off (`DualControlGovernanceRegistry`).
   - Normal release velocity resumes automatically once the 30-day rolling error budget recovers above `10%` and all SEV-1/SEV-2 postmortem P0 action items are closed.

---

## 5. Cardinality Caps, Bounded OTel Ring & PII-Free Logging Guarantees

### 5.1 Strict Metric Label Cardinality Policy
Unbounded metric labels cause Prometheus TSDB out-of-memory crashes (`SEV-1` monitoring outage). Aegis enforces the following hard invariants across all `SLIRegistry` calls:
- **Forbidden Label Keys (Zero Exceptions):** `user_id`, `sub`, `email`, `jti`, `session_id`, `request_id`, `trace_id`, `document_id`, `chunk_id`, `workflow_id`, `ip_address`, and raw URL query parameters (`?q=...` is stripped via `request.url.path` in `http_middleware.py`).
- **Bounded Label Domain Ceiling:** Every label set in Section 1.2 is bounded (`8` services × `6` HTTP methods × `<= 32` static route templates × `<= 15` HTTP status codes), capping worst-case per-pod OpenMetrics series well below **`1,500` active time series**.

### 5.2 OpenTelemetry Span Ring & Sampling Policy (`packages/aegis_core/telemetry.py`)
- **Zero-Leak `O(1)` Ring Buffer:** `InMemoryTelemetryCollector(max_spans=4_096)` uses a fixed-capacity `collections.deque(maxlen=4_096)` rather than an unbounded list, bounding in-process span RAM to `< 8 MiB` per worker even if an external OTLP collector is unreachable for days (`evicted_span_count` tracks ring wraparound).
- **Non-Blocking `PA/EL` Export:** OTLP HTTP export enforces a strict `2.0s` client timeout and catches `httpx.HTTPError` without failing data-plane requests.
- **Recommended Production Collector Tail-Sampling:** `100%` retention for traces containing `status_code >= 500`, `aegis.failover_triggered = true`, `PII_EXFILTRATION_BLOCKED`, or `DENY`/`REVOKE` audit events; `10%` probabilistic head/tail sample for healthy `HTTP 200` steady-state reads.

### 5.3 PII-Free Operational Logs & Retention Schedule
- **Kernel-Level PII Exclusion from Stdout Logs:** `emit_structured_sre_log` (`packages/aegis_core/http_middleware.py`) serializes **strictly** seven operational keys: `service`, `event`, `request_id`, `traceparent`, `status_code`, `duration_ms`, and optional `runbook_ref`. Request payloads, chat messages, bearer/DPoP tokens, RAG chunk text, and ERP parameters are **never** written to application logs.
- **Retention Schedule by Telemetry Tier:**
  - **Container Operational JSON Logs (`stdout` -> CloudWatch / Log Analytics / Cloud Logging):** `90` days hot search.
  - **Distributed OTel Traces (`gen_ai.*` / `aegis.*`):** `14` days hot trace store; aggregated token/cost rollups retained `365` days in FinOps OLAP (`clickhouse_finops_schema.sql`).
  - **Kubernetes API Audit, VPC Flow Logs & CloudTrail Management Events:** `365` days encrypted with Customer KMS KEK (`deploy/terraform/*/main.tf`).
  - **Cryptographic `audit_ledger` & Signed SIEM Exports (`worm-audit+jwt`):** **`2,555` days (`7` years)** in S3 Object Lock (`COMPLIANCE` mode) / Azure Immutable Blob / GCS Bucket Lock (`SEC Rule 17a-4` / `HIPAA`).

---

## 6. Incident Response, MTTA/MTTR & Customer Notification SLA Framework

*(Contractual SLA schedule template incorporated under Section 6 of `enterprise/LICENSE.ENTERPRISE` upon execution of a Paid Enterprise Order Form.)*

| Severity Tier | Trigger Definition | On-Call Coverage & Escalation | Target MTTA *(Acknowledge)* | Target MTTR *(Mitigate / Workaround)* | Customer Notification & Postmortem SLA |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **SEV-1 (Critical / Security)** | Complete enclave data-plane outage (`14.4x` fast burn across multi-AZ), confirmed RLS/PII/auth bypass, or unauthorized `break_glass` assumption | `24x7x365` Pager -> Primary SRE (`0m`) -> Incident Commander + SecOps Lead (`+15m`) -> Exec/Legal (`+30m`) | **`<= 15 min`** | **`<= 2 hours`** *(hotfix / rollback / key rotation)* | **Outage:** `<= 30 min` initial notice, hourly updates.<br>**Confirmed Data/Security Incident:** `<= 24 hours` preliminary notice (well inside `72h` GDPR Art. 33 ceiling).<br>**Signed RCA + WORM Forensic Audit:** `<= 24–48 hours`. |
| **SEV-2 (High Degradation)** | Single-plane degradation (`6.0x` sustained burn, GPU pool offline forcing CPU/cloud fallback, SAP connector circuit open, or `AegisTargetDown`) | `24x7x365` Pager -> Primary SRE (`0m`) -> Domain Lead (`+30m`) | **`<= 30 min`** | **`<= 4 hours`** | Initial status update within **`<= 1 hour`**; written blameless postmortem within **`5` business days**. |
| **SEV-3 (Medium / Slow Burn)** | Non-critical component fault (`arch_scoper` / batch ETL quarantine / `SilentFailureHealthMonitor` warning) with active workaround | Business Hours (`09:00–18:00` Customer Local) Ticket Queue | **`<= 4 business hours`** | **`<= 2 business days`** | Tracked via customer support portal; resolved in next patch release. |
| **SEV-4 (Low / Advisory)** | Cosmetic Admin UI defect, documentation clarification, or enhancement request | Business Hours Triage | **`<= 1 business day`** | Next scheduled minor release | Release notes (`CHANGELOG.md`). |

### DORA Operational Engineering Targets *(Tracked Post-GA via `.github/workflows/`)*
- **Deployment Frequency:** On-demand tagged releases (`release.yml`) with zero-drop `preStop` HTTP drain (`/v1/ops/drain`).
- **Lead Time for Critical Security Changes:** `< 24 hours` from patch commit to attested container & SBOM artifact.
- **Change Failure Rate Target:** `< 5%` (guarded pre-merge by `>= 95%` 3-tier coverage + `ShadowReplayHarness` + `CanaryRolloutController`).
- **Failed Deployment Recovery Time:** `< 5 minutes` via `helm rollback aegis <PREV_REV> --wait` + backward-compatible Expand/Contract SQL schemas.
