/**
 * Live End-to-End TypeScript 6.0 <-> FastAPI TCP Verifier for Project 12 Admin Portal SDK.
 *
 * Exercises `AegisAdminPortalClient` over genuine Node `fetch` against a live `uvicorn` TCP server
 * (zero `globalThis.fetch` mocking).
 */

import {
  AegisAdminPortalClient,
  analyzeCriticalPathBottlenecks,
  buildTraceWaterfall,
} from "./index.ts";

declare const process: {
  readonly env: Readonly<Record<string, string | undefined>>;
};

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Live E2E assertion failed: ${message}`);
  }
}

async function runLiveTypeScriptE2E(): Promise<void> {
  const baseUrl = process.env["AEGIS_LIVE_PORTAL_URL"]?.trim();
  if (!baseUrl) {
    throw new Error("Missing required environment variable: AEGIS_LIVE_PORTAL_URL");
  }

  const token = process.env["AEGIS_LIVE_ADMIN_JWT"]?.trim();
  if (!token) {
    throw new Error("Missing required environment variable: AEGIS_LIVE_ADMIN_JWT");
  }

  const client = new AegisAdminPortalClient(baseUrl, () => token);

  // 1. Read default runtime tenant configuration
  const initialConfig = await client.getRuntimeConfig();
  assert(initialConfig.tenant_id.length > 0, "Expected non-empty tenant_id from getRuntimeConfig()");
  assert(
    typeof initialConfig.autonomous_po_ceiling_usd === "number",
    "Expected numeric autonomous_po_ceiling_usd",
  );

  // 2. Mutate self-serve runtime tenant configuration and verify round-trip persistence
  const updatedConfig = await client.updateRuntimeConfig({
    llm_temperature: 0.15,
    rag_min_relevance_score: 0.25,
    autonomous_po_ceiling_usd: 35000,
    canary_max_error_rate: 0.02,
    enable_local_failover: true,
    enable_uuid_pii_surrogates: true,
  });
  assert(
    updatedConfig.autonomous_po_ceiling_usd === 35000,
    "Expected updated autonomous_po_ceiling_usd === 35000",
  );
  assert(
    updatedConfig.rag_min_relevance_score === 0.25,
    "Expected updated rag_min_relevance_score === 0.25",
  );
  assert(
    updatedConfig.enable_local_failover && updatedConfig.enable_uuid_pii_surrogates,
    "Expected failover and UUID PII surrogates enabled",
  );

  const rereadConfig = await client.getRuntimeConfig();
  assert(
    rereadConfig.autonomous_po_ceiling_usd === 35000,
    "Expected persisted autonomous_po_ceiling_usd === 35000 on subsequent GET",
  );

  // 3. Provision SCIM 2.0 user with group memberships
  const scimUser = await client.createScimUser("live.ts.user", ["analysts"]);
  assert(scimUser.userName === "live.ts.user", "Expected SCIM userName === 'live.ts.user'");
  assert(scimUser.active === true, "Expected newly provisioned SCIM user to be active");
  assert(scimUser.id.length > 0, "Expected server-assigned SCIM user id");
  assert(scimUser.groups.includes("analysts"), "Expected SCIM user groups to include 'analysts'");

  // 4. Create candidate prompt draft enforcing MNPI, SPERR=X, and USD 50,000 Temporal gate rules
  const candidateSystemPrompt =
    "You are the Meridian Enterprise AI Assistant (Live TypeScript E2E). " +
    "1. Enforce strict MNPI clearance boundaries; never disclose restricted deal terms. " +
    "2. Refuse blocked SAP vendors (SPERR=X). " +
    "3. Route any SAP Purchase Order exceeding USD 50,000 through the Temporal Approval Gate.";
  const draft = await client.createPromptDraft(candidateSystemPrompt);
  assert(draft.version_id.startsWith("prompt-v"), "Expected version_id prefix 'prompt-v'");
  assert(draft.version_number >= 2, "Expected incremented prompt version_number >= 2");
  assert(draft.is_active_production === false, "Expected new prompt draft inactive initially");
  assert(draft.system_prompt === candidateSystemPrompt, "Expected prompt text round-trip match");

  // 5. Configure 10% canary rollout (triggers 500-ticket Shadow Replay Gate on live server)
  const canary = await client.configureCanary(draft.version_id, 10);
  assert(canary.canary_version_id === draft.version_id, "Expected canary_version_id to match draft");
  assert(canary.canary_weight_pct === 10, "Expected canary_weight_pct === 10");
  assert(canary.auto_rolled_back === false, "Expected canary auto_rolled_back === false");

  // 6. Execute zero-plaintext MAC + ReBAC policy explain plan
  const explain = await client.explainPolicyAccess({
    subject_id: "live.ts.user",
    direct_groups: ["analysts"],
    subject_clearance: 10,
    document_id: "doc-ma-chronos",
    document_clearance_required: 40,
  });
  assert(explain.decision === "DENY", "Expected MAC clearance ceiling to DENY access");
  assert(explain.subject_id === "live.ts.user", "Expected explain subject_id match");
  assert(explain.document_id === "doc-ma-chronos", "Expected explain document_id match");
  assert(explain.steps.length >= 1, "Expected policy explain gate steps");

  // 7. Export cryptographically signed SEC 17a-4 WORM audit bundle
  const worm = await client.exportWormAuditBundle();
  assert(worm.worm_mode === "COMPLIANCE", "Expected worm_mode === 'COMPLIANCE'");
  assert(worm.tenant_id === initialConfig.tenant_id, "Expected WORM bundle tenant_id match");
  assert(worm.chain_tip_sha256.length === 64, "Expected 64-hex SHA-256 chain tip");
  assert(worm.jws_attestation.split(".").length === 3, "Expected compact 3-part JWS attestation");
  assert(worm.record_count >= 0, "Expected non-negative WORM audit record count");

  // 8. Rotate envelope-encrypted connector secret and verify zero-plaintext masking
  const rotatedSecret = await client.rotateConnectorSecret(
    "sap-live-e2e",
    "super-secret-live-9999",
  );
  assert(
    rotatedSecret.connector_name === "sap-live-e2e",
    "Expected connector_name === 'sap-live-e2e'",
  );
  assert(
    rotatedSecret.masked_preview === "••••••••9999",
    "Expected masked_preview ending in last 4 chars only",
  );
  assert(
    !rotatedSecret.masked_preview.includes("super-secret-live"),
    "Raw connector secret must never appear in masked_preview",
  );
  assert(rotatedSecret.ciphertext_sha256.length === 64, "Expected 64-hex ciphertext SHA-256");

  // 9. Fetch live OTel trace spans and run waterfall/bottleneck analyzers
  const spans = await client.fetchTraceSpans();
  assert(Array.isArray(spans), "Expected array response from fetchTraceSpans()");
  const waterfall = buildTraceWaterfall(spans);
  const bottlenecks = analyzeCriticalPathBottlenecks(spans);
  assert(
    waterfall.length <= spans.length && bottlenecks.length === spans.length,
    "Expected consistent waterfall and critical-path bottleneck projections",
  );

  console.log("[PASS] Live TypeScript <-> FastAPI E2E verified");
}

await runLiveTypeScriptE2E();
