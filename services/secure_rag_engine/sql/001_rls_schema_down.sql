-- =============================================================================
-- Aegis Enterprise AI — Reversible Down-Migration for 001_rls_schema.sql
-- Serialized via PostgreSQL transaction-scoped advisory lock (781920441).
-- =============================================================================

SELECT pg_advisory_xact_lock(781920441);

DROP TRIGGER IF EXISTS trg_audit_ledger_no_truncate ON audit_ledger;
DROP TRIGGER IF EXISTS trg_audit_ledger_no_update_delete ON audit_ledger;
DROP FUNCTION IF EXISTS prevent_audit_ledger_mutation();

DROP POLICY IF EXISTS aegis_mandatory_zero_trust_guard ON rag_chunks;
DROP POLICY IF EXISTS aegis_rebac_positive_grant ON rag_chunks;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app_runtime') THEN
        IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'rag_chunks') THEN
            REVOKE ALL ON TABLE rag_chunks FROM aegis_app_runtime;
        END IF;
        IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'rebac_tuples') THEN
            REVOKE ALL ON TABLE rebac_tuples FROM aegis_app_runtime;
        END IF;
        IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'rebac_group_hierarchy') THEN
            REVOKE ALL ON TABLE rebac_group_hierarchy FROM aegis_app_runtime;
        END IF;
    END IF;
END
$$;

DROP TABLE IF EXISTS audit_ledger;
DROP TABLE IF EXISTS rag_chunks;
DROP TABLE IF EXISTS rebac_group_hierarchy;
DROP TABLE IF EXISTS rebac_tuples;

DROP FUNCTION IF EXISTS aegis_effective_groups(TEXT, TEXT, TEXT[]);
DROP FUNCTION IF EXISTS aegis_cosine_similarity(DOUBLE PRECISION[], DOUBLE PRECISION[]);
