# Aegis Enterprise AI — Break-Glass Governance & Disaster Recovery Runbook

> **Audience**: On-Call SRE, Security Operations (SecOps), and Enclave Platform Engineers  
> **Enclaves Covered**: `design_partner_aws_vpc`, `aws_airgap_vpc`, and `azure_gov_enclave`  
> **Compliance Posture**: SOC 2 Type II, HIPAA, SEC Rule 17a-4 (7-Year WORM), FedRAMP High / DoD IL5

---

## 1. Emergency Break-Glass Governance (Hardware-MFA, 1h TTL & WORM Audit Review)

Zero standing human `cluster-admin` credentials exist in Aegis enclaves (`endpoint_public_access = false`, `bootstrap_cluster_creator_admin_permissions = false`). Invoke Break-Glass **only** during a confirmed **SEV-1 control-plane lockout** (e.g., upstream OIDC IdP outage blocking SSO, Kyverno admission webhook deadlock blocking hotfix scheduling, or Istio `STRICT` mTLS control-plane partition).

### 1.1 Preconditions & Automatic SIEM Paging
1. **Dual-Custody Authorization**: Incident Commander + On-Call SecOps Lead record incident ticket ID prior to elevation.
2. **Fresh Hardware FIDO2 / OTP MFA**: `aws_iam_role.break_glass_emergency_admin` enforces:
   - `aws:MultiFactorAuthPresent == "true"`
   - `aws:MultiFactorAuthAge < 900` (authenticated within the last 15 minutes)
   - `MaxSessionDuration = 3600` (hard 1-hour STS ceiling; non-renewable without re-tapping hardware MFA)
3. **Real-Time SEV-1 Detection**: Every `AssumeRole` call immediately triggers both EventBridge rule `*-break-glass-sts-event` and CloudWatch Alarm `*-sev1-break-glass-assume-role` (`BreakGlassAssumeRoleCount >= 1`), paging SecOps/SIEM within 60 seconds.
4. **Immutable Audit Guardrails**: Even while elevated, explicit IAM `Deny` rules block `s3:DeleteObject*`, `s3:PutBucketObjectLockConfiguration`, `s3:BypassGovernanceRetention`, `logs:DeleteLogGroup`, `logs:DeleteLogStream`, `cloudtrail:StopLogging`, and `kms:ScheduleKeyDeletion`.

### 1.2 Step-by-Step Invocation (AWS Private Enclave via SSM PrivateLink)
```bash
# 1. Assume the Break-Glass Emergency Admin role with a fresh Hardware MFA token (<= 1h TTL)
export ENCLAVE_PREFIX="aegis-partner-alpha"
export AWS_REGION="us-east-1"

CREDS=$(aws sts assume-role \
  --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/${ENCLAVE_PREFIX}-break-glass-emergency-admin" \
  --role-session-name "sev1-${INCIDENT_ID}-${USER}" \
  --serial-number "arn:aws:iam::${ACCOUNT_ID}:mfa/${USER}-yubikey" \
  --token-code "${HARDWARE_MFA_CODE}" \
  --duration-seconds 3600 \
  --output json)

export AWS_ACCESS_KEY_ID=$(echo "${CREDS}" | jq -r '.Credentials.AccessKeyId')
export AWS_SECRET_ACCESS_KEY=$(echo "${CREDS}" | jq -r '.Credentials.SecretAccessKey')
export AWS_SESSION_TOKEN=$(echo "${CREDS}" | jq -r '.Credentials.SessionToken')

# 2. Confirm SecOps received the automated Break-Glass SIEM page before mutating cluster state.

# 3. Reach the private-only EKS API via out-of-band SSM Session Manager VPC Endpoints
#    (`ssm`, `ssmmessages`, `ec2messages` — zero public internet or Bastion SSH required)
aws ssm start-session --target "${PRIVATE_ENCLAVE_NODE_OR_BASTION_INSTANCE_ID}" --region "${AWS_REGION}"

# 4. Inside the PrivateLink session, bind kubeconfig via EKS Access Entry (`AmazonEKSClusterAdminPolicy`)
aws eks update-kubeconfig --name "${ENCLAVE_PREFIX}-eks" --region "${AWS_REGION}"
kubectl auth whoami
```

### 1.3 Early Revocation (Before 1-Hour Auto-Expiry) & Mandatory Post-Incident WORM Audit
- **Auto-Revocation**: STS credentials cryptographically expire at `T + 3600s` (`MaxSessionDuration = 3600`). In Azure Government (`azure_gov_enclave`), Entra PIM FIDO2 activation auto-expires at `<= 60` minutes (`break_glass_max_duration_minutes = 60`).
- **Immediate Early Revocation** (execute as soon as control-plane recovery completes):
  ```bash
  NOW_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  aws iam put-role-policy \
    --role-name "${ENCLAVE_PREFIX}-break-glass-emergency-admin" \
    --policy-name "RevokeActiveBreakGlassSessions" \
    --policy-document "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\",\"Condition\":{\"DateLessThan\":{\"aws:TokenIssueTime\":\"${NOW_ISO}\"}}}]}"
  ```
  *(Remove `RevokeActiveBreakGlassSessions` via clean `terraform apply` once `T + 3600s` has elapsed.)*
- **Mandatory 24-Hour Post-Incident WORM Review**:
  1. Export all CloudTrail events for `roleSessionName == sev1-${INCIDENT_ID}-*` from `/aws/cloudtrail/${ENCLAVE_PREFIX}-management-events` and Kubernetes API audit events from `/aws/eks/${ENCLAVE_PREFIX}-eks/cluster`.
  2. Verify hash-chain continuity of `audit_ledger` snapshots archived in `s3://${ENCLAVE_PREFIX}-worm-audit-ledger` (`Object Lock = COMPLIANCE`, 7-year retention) using `PostgresAuditLedger.verify_integrity()`.
  3. Attach signed forensic timeline to the SEV-1 postmortem within 24 hours.

---

## 2. PostgreSQL 17 Recovery: Side-by-Side PITR vs. Forward-Only Schema Migration

> **CRITICAL INVARIANT**: **NEVER** restore a snapshot in-place over the primary RDS instance, and **NEVER** roll back PostgreSQL state over `audit_ledger` after production writes have occurred — doing so destroys regulatory WORM records and breaks cryptographic SHA-256 hash-chain continuity.

### 2.1 Decision Matrix: Migration Regression vs. Data Corruption

| Incident Type | Symptoms | Authorized Recovery Path | Prohibited Action |
| :--- | :--- | :--- | :--- |
| **App Regression During Additive (`Expand`) Migration** | New pod crash/5xx; SQL migration only added nullable columns, tables, or `CONCURRENTLY` indexes | **`helm rollback aegis <PREV_REV> --wait`** (vPrev code remains compatible with expanded schema) | Dropping newly added columns/tables while pods are draining |
| **Stuck / Failed DDL Migration** | `AccessExclusiveLock` contention, `statement_timeout` (`2000ms`), failed index build | **Forward-Only Migration Fix**: cancel stuck backend, `DROP INDEX CONCURRENTLY` invalid index, ship forward patch Job | Rolling back DB snapshot or manually editing RLS policies without migration tracking |
| **Logical Data Corruption / Tenant Purge** | Bad ETL/operator query corrupted `rag_chunks` or tenant state | **Side-by-Side 35-Day RDS PITR** + WORM audit delta reconciliation + DSN cutover | In-place restore or deleting `aegis-*-pg-rls` (`deletion_protection = true`) |

### 2.2 Forward-Only Expand/Contract Migration Recovery
1. Inspect active locks and cancel any wedged DDL session without killing live application pools:
   ```sql
   SELECT pid, state, wait_event_type, query_start, left(query, 120)
   FROM pg_stat_activity
   WHERE datname = 'aegis' AND state <> 'idle';

   SELECT pg_cancel_backend(<STUCK_DDL_PID>);
   ```
2. Verify whether any `CONCURRENTLY` index left an `INVALID` artifact (`SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;`). Clean up strictly via `DROP INDEX CONCURRENTLY <index_name>;`.
3. Deploy a forward-only migration revision following **Expand -> Migrate App -> Contract** (contract phase runs in a subsequent release only after zero pods run the prior image digest).

### 2.3 Side-by-Side 35-Day Point-In-Time Restore (PITR)
RDS is configured with `backup_retention_period = 35`, `multi_az = true`, `storage_encrypted = true`, and `rds.force_ssl = "1"`.
1. **Restore to a Parallel Isolated Instance** at `T_restore` (1 second prior to corruption):
   ```bash
   RESTORE_ID="${ENCLAVE_PREFIX}-pg-pitr-$(date -u +%Y%m%d%H%M)"
   aws rds restore-db-instance-to-point-in-time \
     --source-db-instance-identifier "${ENCLAVE_PREFIX}-pg-rls" \
     --target-db-instance-identifier "${RESTORE_ID}" \
     --restore-time "${TARGET_ISO8601_UTC}" \
     --db-subnet-group-name "${ENCLAVE_PREFIX}-pg-subnets" \
     --vpc-security-group-ids "${DATA_TIER_SG_ID}" \
     --db-parameter-group-name "${ENCLAVE_PREFIX}-pg17-hardened" \
     --multi-az \
     --no-publicly-accessible \
     --copy-tags-to-snapshot
   ```
2. **Verify RLS, Non-Superuser Role & WORM Integrity Before Traffic Cutover**:
   - Confirm `SHOW rds.force_ssl;` returns `on`.
   - Confirm runtime role `aegis_service_user` has `rolsuper = false` and `rolbypassrls = false`, and `relforcerowsecurity = true` holds on `rag_documents` and `rag_chunks`.
   - Reconcile any `audit_ledger` rows written between `T_restore` and cutover from `s3://${ENCLAVE_PREFIX}-worm-audit-ledger` (and/or the quarantined source RDS instance in read-only mode) and run `PostgresAuditLedger.verify_integrity()` so zero audit events are lost.
3. **Cut Over Application DSN**:
   - Update `AEGIS_POSTGRES_DSN` in AWS Secrets Manager / Kubernetes `Secret` to point to `${RESTORE_ID}`, trigger `kubectl rollout restart deployment -n aegis-system -l app.kubernetes.io/part-of=aegis-platform`, and reconcile Terraform state (`terraform import` / identifier update) once verified healthy.

---

## 3. ElastiCache Redis 7 Failover & RFC 8693 JTI Revocation Fail-Closed Behavior

### 3.1 Runtime Fail-Closed Guarantees
ElastiCache `redis_revocation` (`cache.r6g.large`, 3-node Multi-AZ, `automatic_failover_enabled = true`, `transit_encryption_mode = "required"`, `snapshot_retention_limit = 7`) stores **RFC 8693 revoked token `jti` entries** and **RFC 9449 DPoP replay nonces**.
- **Memory Exhaustion Protection (`noeviction`)**: Parameter group `*-redis7-noeviction` enforces `maxmemory-policy = noeviction`. Under memory pressure, Redis rejects new writes rather than silently evicting active JTI revocations (preventing revoked token resurrection).
- **Replica Failover Behavior (<15–30s)**: During an AZ outage or primary promotion, Aegis services **fail closed (`HTTP 503 Service Unavailable`)** whenever Redis revocation/nonce verification times out — never failing open to permit potentially revoked tokens.

### 3.2 Recovery from Primary Failover vs. Cold-Flush Revocation Amnesia
1. **Standard Multi-AZ Failover**:
   - Monitor `EngineCPUUtilization`, `ReplicationLag`, `CurrConnections`, and `503` burn-rate recovery once DNS flips to the promoted replica (`primary_endpoint_address`). No manual action is required if `redis_keyspace_keys` remains intact.
2. **Unreplicated Flush / Cold Restart (Revocation Amnesia Protocol)**:
   - **Detection Signal**: `redis_keyspace_keys` cliff-drops toward `0` OR replication lag was non-zero immediately prior to an unplanned primary crash (meaning recently revoked `jti`s or DPoP nonces may have been lost before async replication).
   - **Mandatory Immediate Action — Emergency Signing Key Rotation**: Because any lost `jti` revocation could allow a compromised `at+jwt` token to be replayed until its natural `exp` TTL, **immediately invalidate all pre-incident JWTs**:
     ```bash
     # 1. Rotate ES256 active signing keypair in Secrets Manager & purge prior grace keys
     #    so every token minted prior to Redis state loss fails signature/kid verification.
     kubectl rollout restart deployment/aegis-sso-broker -n aegis-system
     kubectl rollout status deployment/aegis-sso-broker -n aegis-system --timeout=180s

     # 2. Flush downstream JWKS caches across resource servers
     kubectl rollout restart deployment -n aegis-system -l app.kubernetes.io/part-of=aegis-platform
     ```

---

## 4. Terraform Remote State-Lock Recovery (`use_lockfile = true`)

All AWS enclaves enforce KMS-encrypted S3 remote state with native Terraform S3 `.tflock` locking (`encrypt = true`, `use_lockfile = true`), and `azure_gov_enclave` enforces Azure Storage Blob lease locking (`environment = "usgovernment"`, `use_azuread_auth = true`).

### 4.1 Safe Stale-Lock Triage (Never Blindly Force-Unlock)
A lingering `<state-key>.tflock` occurs **only** if a CI runner or operator session crashed (`SIGKILL` / network drop) mid-operation. Force-unlocking while another `terraform apply` is genuinely running causes **catastrophic split-brain cloud state corruption**.

1. **Verify Zero In-Flight CI/CD or Operator Applies**:
   ```bash
   # Confirm no active GitHub Actions / GitOps Terraform runs exist on any branch
   gh run list --workflow=ci.yml --status=in_progress
   ```
2. **Inspect the `.tflock` Metadata in S3**:
   ```bash
   aws s3 cp "s3://${TFSTATE_BUCKET}/${TFSTATE_KEY}.tflock" - | jq .
   # Inspect: .ID, .Operation, .Who, .Created, .Path
   ```
   Confirm with the engineer or runner listed in `.Who` that the process PID has terminated.
3. **Snapshot Current Remote State Version Before Unlocking**:
   ```bash
   aws s3api list-object-versions --bucket "${TFSTATE_BUCKET}" --prefix "${TFSTATE_KEY}" --max-items 5
   ```
4. **Execute Controlled Force-Unlock & Mandatory Drift Check**:
   ```bash
   terraform -chdir=deploy/terraform/design_partner_aws_vpc force-unlock "${LOCK_ID}"

   # MANDATORY: Immediately run a read-only refresh/plan before any further apply
   # to reconcile resources created right before the interrupted run crashed.
   terraform -chdir=deploy/terraform/design_partner_aws_vpc plan -detailed-exitcode
   ```
   *(For `azure_gov_enclave`: verify zero active pipelines, inspect blob properties via `az storage blob show --cloud-name AzureUSGovernment`, then run `terraform force-unlock <LEASE_ID>` followed by `terraform plan -detailed-exitcode`.)*
