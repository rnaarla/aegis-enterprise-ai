# Aegis Enterprise AI — Reproducible Single-Host Benchmark Artifact

> **Scope Qualification:** Measurements below were captured deterministically via
> `make benchmark` (`benchmarks/run_benchmarks.py`) on a single developer/CI host
> against an ephemeral local PostgreSQL instance and synthetic reference payloads.
> Network RTT to external IdPs, cloud KMS HSMs, WAN-hosted SAP NetWeaver instances,
> and physical GPU `vLLM` token generation (`TTFT`/`ITL`) are **not** included in
> these microbenchmarks and must be measured inside the target customer VPC.

- **Generated (UTC):** `2026-11-30T17:44:42Z`
- **Host OS / Arch:** `Darwin 25.6.0 (arm64)` | **Logical CPUs:** `14`
- **Python Runtime:** `3.14.6`

| Workload | Iterations | Concurrency | `p50` (ms) | `p95` (ms) | `p99` (ms) | `max` (ms) | Throughput (`ops/s`) | Peak Heap (`KiB`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rfc8693_es256_dpop_token_exchange` | 120 | 1 | 0.706 | 0.965 | 1.079 | 1.343 | 1340.8 | 677.1 |
| `aho_corasick_2500_feistel_fpe_aes_gcm_roundtrip` | 200 | 1 | 0.408 | 0.593 | 0.696 | 0.707 | 2295.4 | 929.1 |
| `postgres_force_rls_zanzibar_hybrid_rrf` | 80 | 8 | 13.225 | 20.901 | 24.714 | 24.714 | 554.6 | 696.1 |
| `aimd_congestion_fast_shed_check` | 500 | 1 | 0.006 | 0.007 | 0.013 | 0.032 | 158591.7 | 15.1 |
| `cobol_cp037_comp3_and_recfm_vb_50rec_batch` | 100 | 1 | 1.905 | 2.034 | 2.083 | 2.086 | 523.8 | 30.7 |
| `shadow_replay_500_tickets_bootstrap_ci99` | 10 | 1 | 2.919 | 3.261 | 3.261 | 3.261 | 333.2 | 7.1 |
