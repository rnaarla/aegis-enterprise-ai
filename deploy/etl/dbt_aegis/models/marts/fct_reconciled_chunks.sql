-- Incremental mart enforcing unique chunk_id & tenant isolation invariants
{{ config(materialized='incremental', unique_key='chunk_id') }}

SELECT
    s.chunk_id,
    s.document_id,
    s.tenant_id,
    s.source_system,
    s.classification,
    s.clearance_required,
    s.department_owner,
    LENGTH(s.content) AS content_char_len
FROM {{ ref('stg_cobol_ledger') }} AS s
{% if is_incremental() %}
WHERE s.chunk_id NOT IN (SELECT chunk_id FROM {{ this }})
{% endif %}
