# Aegis Enterprise AI — Reproducible Single-Host Benchmark Artifact

> **Scope Qualification:** Measurements below were captured deterministically via
> `make benchmark` (`benchmarks/run_benchmarks.py`) on a single developer/CI host
> against an ephemeral local PostgreSQL instance and synthetic reference payloads.
> Network RTT to external IdPs, cloud KMS HSMs, WAN-hosted SAP NetWeaver instances,
> and physical GPU `vLLM` token generation (`TTFT`/`ITL`) are **not** included in
> these microbenchmarks and must be measured inside the target customer VPC.

- **Generated (UTC):** `2026-11-30T19:45:16Z`
- **Host OS / Arch:** `Darwin 25.6.0 (arm64)` | **Logical CPUs:** `14`
- **Python Runtime:** `3.14.6`

| Workload | Iterations | Concurrency | `p50` (ms) | `p95` (ms) | `p99` (ms) | `max` (ms) | Throughput (`ops/s`) | Peak Heap (`KiB`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rfc8693_es256_dpop_token_exchange` | 120 | 1 | 0.632 | 0.942 | 1.162 | 1.190 | 1505.1 | 675.1 |
| `aho_corasick_2500_feistel_fpe_aes_gcm_roundtrip` | 200 | 1 | 0.418 | 0.488 | 0.575 | 1.219 | 2294.8 | 930.4 |
| `postgres_force_rls_zanzibar_hybrid_rrf` | 80 | 8 | 11.943 | 16.947 | 19.876 | 19.876 | 628.7 | 697.9 |
| `aimd_congestion_fast_shed_check` | 500 | 1 | 0.005 | 0.007 | 0.007 | 0.009 | 181331.9 | 15.1 |
| `cobol_cp037_comp3_and_recfm_vb_50rec_batch` | 100 | 1 | 1.766 | 2.339 | 2.616 | 2.669 | 541.1 | 30.7 |
| `shadow_replay_500_tickets_bootstrap_ci99` | 10 | 1 | 2.808 | 3.552 | 3.552 | 3.552 | 332.1 | 7.1 |
