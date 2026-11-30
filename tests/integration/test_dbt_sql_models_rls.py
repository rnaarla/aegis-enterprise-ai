"""PostgreSQL 18 integration tests compiling & executing real `dbt_aegis` SQL models under RLS."""

from __future__ import annotations

import re
from pathlib import Path

import psycopg
import pytest

from aegis_core.db_pool import BoundedPostgresPool
from aegis_core.models import (
    ActorClaim,
    ClearanceLevel,
    DelegatedTokenClaims,
    DocumentChunk,
    DocumentClassification,
    ReBACTuple,
)
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.store import PostgresRLSRetrievalStore

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]
DBT_MODELS_DIR = REPO_ROOT / "deploy" / "etl" / "dbt_aegis" / "models"
STG_COBOL_LEDGER_SQL_PATH = DBT_MODELS_DIR / "staging" / "stg_cobol_ledger.sql"
FCT_RECONCILED_CHUNKS_SQL_PATH = DBT_MODELS_DIR / "marts" / "fct_reconciled_chunks.sql"

EPHEMERAL_DOC_ID = "doc-dbt-ephemeral-test"


def _compile_dbt_model_sql(
    raw_template: str,
    *,
    is_incremental: bool = False,
    this_relation: str = "pg_temp.fct_reconciled_chunks",
) -> str:
    """Compile dbt Jinja macros (`config`, `source`, `ref`, `is_incremental`, `this`) to SQL."""
    compiled = re.sub(r"\{\{\s*config\([^}]*\)\s*\}\}", "", raw_template)
    compiled = re.sub(
        r"\{\{\s*source\(\s*'aegis_raw'\s*,\s*'rag_chunks'\s*\)\s*\}\}",
        "rag_chunks",
        compiled,
    )
    compiled = re.sub(
        r"\{\{\s*ref\(\s*'stg_cobol_ledger'\s*\)\s*\}\}",
        "pg_temp.stg_cobol_ledger",
        compiled,
    )
    compiled = re.sub(r"\{\{\s*this\s*\}\}", this_relation, compiled)
    if is_incremental:
        compiled = re.sub(r"\{%\s*if\s+is_incremental\(\)\s*%\}", "", compiled)
        compiled = re.sub(r"\{%\s*endif\s*%\}", "", compiled)
    else:
        compiled = re.sub(
            r"\{%\s*if\s+is_incremental\(\)\s*%\}.*?\{%\s*endif\s*%\}",
            "",
            compiled,
            flags=re.DOTALL,
        )
    return compiled.strip()


def test_dbt_staging_and_incremental_mart_sql_models_with_rls_cleanup(pg_rls_dsn: str) -> None:
    """Execute real `stg_cobol_ledger.sql` & `fct_reconciled_chunks.sql` templates on PG 18."""
    pool = BoundedPostgresPool(pg_rls_dsn, max_connections=2)
    store = PostgresRLSRetrievalStore(
        dsn=pg_rls_dsn,
        embedder=DeterministicFinancialEmbedder(dim=64),
        pool=pool,
    )
    store.apply_migrations()

    cobol_content = "COBOL ACCTLDGR NOSTRO SETTLEMENT CONTROL TOTAL USD 4200000.00"
    sap_content = "SAP BAPI_PO_CREATE1 TREASURY ESCROW RECONCILIATION BATCH 881"

    chunks = [
        DocumentChunk(
            chunk_id="chk-dbt-ephemeral-cobol-1",
            document_id=EPHEMERAL_DOC_ID,
            tenant_id="meridian-fin",
            title="COBOL Daily Ledger Feed",
            source_uri="mainframe://zos/acctldgr/batch-01",
            source_system="cobol_core_banking",
            page_or_record_ref="rec:0001",
            classification=DocumentClassification.CONFIDENTIAL,
            clearance_required=ClearanceLevel.CONFIDENTIAL,
            content=cobol_content,
            department_owner="  treasury_ops  ",
        ),
        DocumentChunk(
            chunk_id="chk-dbt-ephemeral-sap-2",
            document_id=EPHEMERAL_DOC_ID,
            tenant_id="meridian-fin",
            title="SAP Treasury Procurement Settlement",
            source_uri="sap://ecc/po/4500099100",
            source_system="sap_procurement",
            page_or_record_ref="item:0010",
            classification=DocumentClassification.INTERNAL,
            clearance_required=ClearanceLevel.INTERNAL,
            content=sap_content,
            department_owner="  treasury_ops  ",
        ),
    ]
    rebac = [
        ReBACTuple(
            tenant_id="meridian-fin",
            object_id=EPHEMERAL_DOC_ID,
            relation="viewer",
            subject_type="group",
            subject_id="treasury-analysts",
        )
    ]

    try:
        ingested = store.ingest_chunks(chunks, rebac)
        assert ingested == 2

        # Verify RLS enforcement on the ingested ephemeral chunks before running dbt SQL models
        now = 1_750_000_000
        authorized_claims = DelegatedTokenClaims(
            iss="https://auth.aegis.meridian.fin",
            sub="treasury.auditor",
            aud=("aegis-data-plane",),
            exp=now + 300,
            iat=now,
            nbf=now,
            jti="jti-dbt-rls-check",
            tenant_id="meridian-fin",
            email="treasury.auditor@meridian.fin",
            department="TREASURY_OPS",
            groups=("treasury-analysts",),
            scopes=("rag:read",),
            clearance=ClearanceLevel.CONFIDENTIAL,
            po_approval_limit_usd=50_000,
            act=ActorClaim(
                sub="spiffe://meridian.fin/agent/meridian-rag-auditor",
                client_id="meridian-rag-auditor",
            ),
        )
        rls_hits, active_role, rls_forced = store.retrieve_authorized(
            claims=authorized_claims,
            query="COBOL ACCTLDGR SAP treasury escrow settlement",
            top_k=10,
        )
        assert active_role == "aegis_app_runtime"
        assert rls_forced is True
        ephemeral_hit_ids = {c.chunk_id for c in rls_hits if c.document_id == EPHEMERAL_DOC_ID}
        assert ephemeral_hit_ids == {"chk-dbt-ephemeral-cobol-1", "chk-dbt-ephemeral-sap-2"}

        stg_raw = STG_COBOL_LEDGER_SQL_PATH.read_text(encoding="utf-8")
        fct_raw = FCT_RECONCILED_CHUNKS_SQL_PATH.read_text(encoding="utf-8")

        stg_sql = _compile_dbt_model_sql(stg_raw, is_incremental=False)
        fct_initial_sql = _compile_dbt_model_sql(fct_raw, is_incremental=False)
        fct_incremental_sql = _compile_dbt_model_sql(
            fct_raw,
            is_incremental=True,
            this_relation="pg_temp.fct_reconciled_chunks",
        )
        assert "WHERE s.chunk_id NOT IN (SELECT chunk_id FROM pg_temp.fct_reconciled_chunks)" in (
            fct_incremental_sql
        )

        with psycopg.connect(pg_rls_dsn) as conn, conn.cursor() as cur:
            cur.execute(f"CREATE TEMP VIEW stg_cobol_ledger AS {stg_sql}")
            cur.execute(f"CREATE TEMP TABLE fct_reconciled_chunks AS {fct_initial_sql}")

            # 1. Assert stg_cobol_ledger normalizes `department_owner` to `'TREASURY_OPS'`
            cur.execute(
                """
                SELECT chunk_id, source_system, department_owner
                FROM pg_temp.stg_cobol_ledger
                WHERE document_id = %s
                ORDER BY chunk_id ASC
                """,
                (EPHEMERAL_DOC_ID,),
            )
            stg_rows = cur.fetchall()
            assert stg_rows == [
                ("chk-dbt-ephemeral-cobol-1", "cobol_core_banking", "TREASURY_OPS"),
                ("chk-dbt-ephemeral-sap-2", "sap_procurement", "TREASURY_OPS"),
            ]

            # 2. Assert fct_reconciled_chunks enforces non-null & positive content_char_len
            cur.execute(
                """
                SELECT chunk_id, tenant_id, clearance_required, department_owner, content_char_len
                FROM pg_temp.fct_reconciled_chunks
                WHERE document_id = %s
                ORDER BY chunk_id ASC
                """,
                (EPHEMERAL_DOC_ID,),
            )
            fct_rows = cur.fetchall()
            assert len(fct_rows) == 2
            for chunk_id, tenant_id, clearance_req, dept_owner, char_len in fct_rows:
                assert chunk_id is not None and len(str(chunk_id)) > 0
                assert tenant_id == "meridian-fin"
                assert clearance_req is not None and int(clearance_req) >= 0
                assert dept_owner == "TREASURY_OPS"
                assert int(char_len) > 0

            assert int(fct_rows[0][4]) == len(cobol_content)
            assert int(fct_rows[1][4]) == len(sap_content)

            # 3. Re-run incremental INSERT ... WHERE s.chunk_id NOT IN (...) -> 0 duplicate rows!
            cur.execute(f"INSERT INTO pg_temp.fct_reconciled_chunks {fct_incremental_sql}")
            assert cur.rowcount == 0

            cur.execute(
                """
                SELECT COUNT(*), COUNT(DISTINCT chunk_id)
                FROM pg_temp.fct_reconciled_chunks
                WHERE document_id = %s
                """,
                (EPHEMERAL_DOC_ID,),
            )
            counts_row = cur.fetchone()
            assert counts_row == (2, 2)
            conn.commit()
    finally:
        with psycopg.connect(pg_rls_dsn) as cleanup_conn, cleanup_conn.cursor() as cleanup_cur:
            cleanup_cur.execute(
                "DELETE FROM rag_chunks WHERE document_id = %s",
                (EPHEMERAL_DOC_ID,),
            )
            cleanup_cur.execute(
                "DELETE FROM rebac_tuples WHERE object_id = %s",
                (EPHEMERAL_DOC_ID,),
            )
            cleanup_conn.commit()
        pool.close()

    # Post-cleanup verification: session-scoped `pg_rls_dsn` remains 100% clean for sibling tests
    with psycopg.connect(pg_rls_dsn) as verify_conn, verify_conn.cursor() as verify_cur:
        verify_cur.execute(
            "SELECT COUNT(*) FROM rag_chunks WHERE document_id = %s",
            (EPHEMERAL_DOC_ID,),
        )
        assert verify_cur.fetchone() == (0,)
        verify_cur.execute(
            "SELECT COUNT(*) FROM rebac_tuples WHERE object_id = %s",
            (EPHEMERAL_DOC_ID,),
        )
        assert verify_cur.fetchone() == (0,)
