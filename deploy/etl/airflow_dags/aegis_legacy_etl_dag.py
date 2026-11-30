"""Apache Airflow 2.x Production DAG for Stage 3 Legacy Mainframe, DB2 CDC & CSV Reconciliation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any


def build_aegis_legacy_etl_dag_spec() -> dict[str, Any]:
    """Return declarative Airflow DAG topology & SLA contract for customer Data Platform deployment."""
    return {
        "dag_id": "aegis_legacy_enterprise_etl_v1",
        "schedule": "*/15 * * * *",
        "catchup": False,
        "max_active_runs": 1,
        "default_args": {
            "owner": "aegis-data-engineering",
            "retries": 2,
            "retry_delay_seconds": int(timedelta(minutes=3).total_seconds()),
            "sla_seconds": int(timedelta(minutes=12).total_seconds()),
            "start_date": datetime(2026, 1, 1, tzinfo=UTC).isoformat(),
        },
        "tasks": [
            {
                "task_id": "extract_db2_cdc_watermark",
                "callable": "LegacyIngestionPipeline.ingest_db2_cdc_watermark",
                "downstream": ["dbt_run_staging_models"],
            },
            {
                "task_id": "normalize_messy_erp_csv",
                "callable": "LegacyIngestionPipeline.ingest_messy_csv_with_reconciliation",
                "downstream": ["dbt_run_staging_models"],
            },
            {
                "task_id": "dbt_run_staging_models",
                "command": "dbt run --project-dir deploy/etl/dbt_aegis --select staging",
                "downstream": ["dbt_run_reconciled_marts"],
            },
            {
                "task_id": "dbt_run_reconciled_marts",
                "command": "dbt build --project-dir deploy/etl/dbt_aegis --select marts",
                "downstream": ["verify_monetary_control_totals"],
            },
            {
                "task_id": "verify_monetary_control_totals",
                "callable": "ETLReconciliationVerifier.verify_batch",
                "downstream": [],
            },
        ],
    }
