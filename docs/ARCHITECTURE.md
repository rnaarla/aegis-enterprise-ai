# Aegis Enterprise AI — Architecture, Open-Core Rings & Design Principles

## 1. Concentric Hexagonal & Open-Core Dependency Rings

All Python packages enforce strict inward-only dependencies verified statically on every commit by [test_architectural_boundaries.py](file:///Users/rnaarla8/.gemini/antigravity/scratch/aegis-enterprise-ai/tests/unit/test_architectural_boundaries.py):

```mermaid
flowchart TD
    Ent["Commercial Open-Core Ring (enterprise/LICENSE.ENTERPRISE)<br/>enterprise/aegis_enterprise (graph_rag · automated_runbooks)"]
    Outer["Outer Ring — Composition Root, Verification & Digital Twin (Apache-2.0)<br/>services/runtime_host · scripts/ · benchmarks/ · enterprise_twin · apps/admin_portal"]
    Middle["Middle Ring — 12 Bounded-Context Domain Services (Apache-2.0)<br/>sso_delegation_broker · secure_rag_engine · mcp_erp_bridge · pii_unmasking_proxy<br/>temporal_approval_gate · edge_triage_router · finops_telemetry · shadow_replay_harness<br/>legacy_ingestor · airgap_verifier · arch_scoper · admin_control_plane"]
    Inner["Inner Kernel — Pure Domain Value Objects, Ports & Edition Verifier (Apache-2.0)<br/>packages/aegis_core (models · ports · edition · crypto · pii_scanner · aimd · sli_metrics · audit · http_middleware)"]

    Ent --> Inner
    Outer --> Ent
    Outer --> Middle
    Outer --> Inner
    Middle --> Inner
```

- **Inner Kernel (`packages/aegis_core` — Apache-2.0):** Zero imports from `services/*`, `enterprise/*`, or `enterprise_twin/*`. Houses frozen Pydantic Value Objects, `Protocol` ports (`TokenVerifierPort`, `TokenBrokerPort`, `KeyRotatorPort`, `ReplayNonceStorePort`, `MCPToolCallerPort`, `SOAPEnvelopeHandlerPort`, `AuditLedgerPort`), offline `EnterpriseLicenseVerifier` (`edition.py`), pure Functional Core algorithms (`pii_scanner.py`, `crypto.py`, `aimd.py`), bounded `O(1)` ring-buffered OTel telemetry (`telemetry.py`), and shared FastAPI boundary middleware (`http_middleware.py`).
- **Middle Ring (`services/<12_bounded_contexts>` — Apache-2.0):** Zero imports from `enterprise/*`, `enterprise_twin/*`, or `runtime_host/*`. Peer services communicate strictly through `aegis_core.ports`.
- **Commercial Open-Core Ring (`enterprise/aegis_enterprise` — `LICENSE.ENTERPRISE`):** Programs strictly inward against `aegis_core` ports and requires a cryptographically verified offline `aegis-entitlement+jwt` token (`EditionTier.ENTERPRISE`), ensuring zero commercial code leakage into Apache-2.0 modules and zero network phone-home inside air-gapped VPCs.
- **Outer Ring (`services/runtime_host`, `scripts/`, `benchmarks/`, `enterprise_twin`):** Explicit 12-Factor Composition Root (`runtime_host.bootstrap:create_service_app_from_env`) resolving all 8 Kubernetes Deployment service names in either strict production mode (`AEGIS_DEMO_TWIN_ENABLED=false`) or self-contained PoV Twin mode.

---

## 2. Core Zero-Trust & Database-Kernel Invariants

1. **Non-Human Identity Delegation (RFC 8693 + RFC 9449 DPoP + RFC 8705 mTLS):** Every agent token binds `sub` (verified human principal), `act.sub` (SPIFFE ID of the acting agent), `cnf` (`jkt` / `x5t#S256` sender constraint), `jti` (revocable UUID), `clearance = min(human.clearance, agent.max_clearance)`, and `exp - iat <= 300s`. Cross-pod DPoP `jti` replay is prevented via atomic Redis `SET NX EX` (`RedisReplayNonceStore`).
2. **Database-Kernel Isolation (PostgreSQL `FORCE ROW LEVEL SECURITY`):** Retrieval connections execute `SET LOCAL ROLE aegis_app_runtime` (`NOBYPASSRLS`) and bind session context strictly via parameterized `set_config(..., is_local := true)` calls sourced from verified JWT claims.
3. **Defense-in-Depth Dual RLS Policies + GraphRAG Edge Pruning:**
   - `aegis_rebac_positive_grant` (`AS PERMISSIVE`): Evaluates cycle-safe transitive Zanzibar group closure (`aegis_effective_groups`, depth `<= 8`) against `rebac_tuples`.
   - `aegis_mandatory_zero_trust_guard` (`AS RESTRICTIVE`): Enforces hard `tenant_id` equality, MAC clearance ceiling, and `ethical_wall_deny` exclusions.
   - In Enterprise `graph_rag`, knowledge-graph edges are pruned strictly to `provenance_document_id`s returned by the caller's authorized RLS query before BFS traversal, preventing cross-clearance bridge leakage.
4. **Cryptographic & Kernel-Immutable Audit Trail:** Every token exchange, denial, revocation, runbook execution, and retrieval appends a `SHA256(prev_hash || canonical_json)` record to `audit_ledger`, guarded by PostgreSQL `BEFORE UPDATE OR DELETE OR TRUNCATE` triggers (`SQLSTATE 55000`).

---

## 3. Applied Principles & Deliberate YAGNI ADRs

1. **Program to an Interface / Dependency Inversion:** `TokenVerifierPort`, `KeyRotatorPort`, `ReplayNonceStorePort`, `MCPToolCallerPort`, `SOAPEnvelopeHandlerPort`, `IdentityProviderPort`, `RevocationStorePort`, `RetrievalStorePort`, `AuditLedgerPort` (`aegis_core/ports.py`).
2. **DRY & Fail-Fast HTTP Boundaries:** Centralized `Depends(require_bearer_token)`, `GET/POST /v1/ops/drain` (`preStop: httpGet` compatible), and domain exception handlers (`401`/`402`/`403`) in `aegis_core/http_middleware.py`.
3. **Rejected (YAGNI / First Principles):**
   - *Full Event Sourcing for mutable domain rows:* Avoids schema-upcasting complexity; append-only `audit_ledger` + ACID projections satisfy non-repudiation cleanly.
   - *Asynchronous eventual-consistency brokers on Auth/RLS paths:* Revocation, DPoP `jti` checks, budget reservation, and RLS enforce synchronous **PC/EC** fail-closed semantics; telemetry export (`telemetry.py`) follows **PA/EL** bounded ring buffering so collector outages never drop data-plane traffic.
