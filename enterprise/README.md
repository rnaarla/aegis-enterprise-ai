# Aegis Enterprise Edition (`enterprise/`)

This directory houses **commercial V3 Open-Core extensions** governed by [`LICENSE.ENTERPRISE`](LICENSE.ENTERPRISE) and unlocked offline via ES256-signed `aegis-entitlement+jwt` tokens (`packages/aegis_core/edition.py`):

1. **`aegis_enterprise.graph_rag` (`feature="graph_rag"`):** RLS-filtered multi-hop entity-relationship GraphRAG traversal (`<= 4` hops) + calibrated relevance-floor RAG abstention (`abstained=True` on insufficient authorized evidence).
2. **`aegis_enterprise.automated_runbooks` (`feature="automated_runbooks"`):** Cryptographically audited Day-2 SRE runbook automation (zero-downtime key rollover verification, compromised-agent quarantine, and live VPC endpoint GameDay synthetic probes).

**Architectural Invariant:** `packages/aegis_core/` and `services/*` (Apache 2.0) have **zero imports** from `enterprise/`, enforced statically by `tests/unit/test_architectural_boundaries.py`.
