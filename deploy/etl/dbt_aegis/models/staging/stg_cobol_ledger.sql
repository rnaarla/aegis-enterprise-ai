-- Staging view normalizing ingested COBOL & DB2 ledger chunks prior to control-total audit
WITH raw_chunks AS (
    SELECT
        chunk_id,
        document_id,
        tenant_id,
        source_system,
        classification,
        clearance_required,
        department_owner,
        content
    FROM {{ source('aegis_raw', 'rag_chunks') }}
    WHERE source_system IN ('cobol_core_banking', 'sap_procurement', 'swift_iso20022')
)
SELECT
    chunk_id,
    document_id,
    tenant_id,
    source_system,
    classification,
    clearance_required,
    UPPER(TRIM(department_owner)) AS department_owner,
    content
FROM raw_chunks
