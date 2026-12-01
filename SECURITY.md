# Security Policy & Coordinated Disclosure

## 1. Supported Versions

Only the active `0.3.x` release line receives security advisories, CVE backports, and updated CycloneDX 1.5 SBOM attestations:

| Version Line | Supported | Security Patch & SBOM Status |
| :--- | :---: | :--- |
| **`0.3.x`** | **Yes** | Active vulnerability triage, dependency updates, and signed release provenance |
| `< 0.3.0` (`0.2.x`, `0.1.x`) | No | End of support — upgrade to `0.3.x` |

---

## 2. Coordinated Vulnerability Reporting Procedure

**Do NOT open a public GitHub Issue, Pull Request, or Discussion for suspected security vulnerabilities.**

1. **Primary Channel (Encrypted Private Advisory):** Submit a confidential report through **GitHub Private Vulnerability Reporting** at:
   `https://github.com/rnaarla/aegis-enterprise-ai/security/advisories/new`
2. **Required Triage Artifacts:** Include:
   - Affected bounded context or ring (`packages/aegis_core/`, `services/<module>/`, `enterprise/`, `apps/admin_portal/`, or `deploy/`).
   - Deterministic reproduction steps, minimal proof-of-concept (PoC), and exact commit SHA or release tag.
   - Impact assessment against Zero-Trust invariants (PostgreSQL `FORCE RLS` tenant/clearance isolation, RFC 8693 / RFC 9449 DPoP / RFC 8705 mTLS sender-constrained delegation, PII Feistel FPE / AES-256-GCM vaulting, MCP SSRF/RCE boundaries, or WORM `audit_ledger` integrity).
3. **Acknowledgment & Coordinated Disclosure:** Reports are acknowledged within **`<= 24 hours`**. Once a patch and regression test are verified, maintainers publish a coordinated GitHub Security Advisory (GHSA) and updated CycloneDX 1.5 SBOM (`sbom/aegis-cyclonedx-1.5.sbom.json`).

---

## 3. CVSS v3.1 / v4.0 Remediation SLA Targets

Confirmed vulnerabilities in first-party Aegis modules or pinned runtime dependencies (`requirements.lock`, `apps/admin_portal/package-lock.json`, and `deploy/docker/Dockerfile`) are remediated under the following target SLAs from triage confirmation:

| Severity | CVSS Score Range | Remediation SLA Target | Required Release Action |
| :--- | :---: | :---: | :--- |
| **Critical** | `9.0 – 10.0` | **`Critical <= 48h`** (48 hours) | Emergency patch release, GHSA advisory, and rotated signing key guidance |
| **High** | `7.0 – 8.9` | **`High <= 7d`** (7 days) | Priority patch release, lockfile bump, and regenerated SBOM |
| **Medium** | `4.0 – 6.9` | **`Medium <= 30d`** (30 days) | Scheduled minor/patch release and regression test |
| **Low** | `0.1 – 3.9` | **`Low <= 90d`** (90 days) | Tracked hardening improvement in next scheduled release |

---

## 4. Cryptographic Key Compromise, Revocation Amnesia & Break-Glass Playbook

For live operational incidents involving signing key compromise, Redis JTI revocation state loss, SEV-1 private enclave lockouts, or PostgreSQL PITR recovery, follow the step-by-step operational runbook in [`docs/RUNBOOK_BREAK_GLASS_AND_DR.md`](docs/RUNBOOK_BREAK_GLASS_AND_DR.md):

- **Emergency ES256 Signing Keypair Rotation (`KeyRotatorPort`):** Immediately rotate active `at+jwt` signing keys in KMS / Secrets Manager, purge prior grace `kid` entries, restart `aegis-sso-broker`, and flush downstream JWKS caches whenever signing key compromise or un-replicated Redis cold-flush revocation amnesia is suspected (`docs/RUNBOOK_BREAK_GLASS_AND_DR.md` Section 3.2).
- **Two-Person KMS KEK / DEK Rotation:** Rotate PII Unmasking Proxy wrapping keys under dual-custody approval (`services/admin_control_plane/` + `services/pii_unmasking_proxy/`).
- **Hardware-MFA Break-Glass & 24-Hour WORM Audit Review:** Enforce `<= 3600s` STS elevation (`aws:MultiFactorAuthAge < 900`), execute immediate IAM session revocation upon recovery, and verify SHA-256 hash-chain continuity via `PostgresAuditLedger.verify_integrity()` (`docs/RUNBOOK_BREAK_GLASS_AND_DR.md` Section 1).

---

## 5. Scope Honesty: Repository Security Engineering vs. Third-Party Certification

Aegis Enterprise AI maintains strict engineering transparency regarding what is verified inside this repository versus what requires customer-operated organizational auditing:

- **What This Repository Verifies Technically:** Kernel-enforced PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`NOBYPASSRLS` runtime roles), RFC 8693 / RFC 9449 DPoP / RFC 8705 mTLS short-lived (`<= 300s`) token delegation, bijective Feistel FPE + AES-256-GCM PII vaulting, rootless `UID 65532` multi-stage containers, 40-char SHA-pinned CI/release workflows, deterministic CycloneDX 1.5 SBOM + zero-strong-copyleft gates, Bandit `S`-rule static analysis, and automated OSCAL 1.1.2 SSP control-mapping generation.
- **What This Repository Does NOT Claim:** Software engineering controls and OSCAL control mappings in source code **do not constitute an independent third-party SOC 2 Type II attestation report, ISO/IEC 27001 certification, FedRAMP Authority to Operate (ATO), HIPAA compliance certification, or an external third-party penetration test certificate**. Organizations deploying Aegis into production enclaves remain responsible for commissioning independent third-party penetration tests and CPA / accredited assessor audits over their live cloud accounts, identity providers, KMS hierarchies, and human operational procedures.
