import {
  AegisAdminPortalClient,
  AegisBuyerDemoClient,
  ControlPlaneHttpError,
  analyzeCriticalPathBottlenecks,
  buildTraceWaterfall,
  formatDiligenceRegisterMarkdown,
  formatOperatingPlanMarkdown,
  summarizeDiligenceChecklist,
  summarizeModuleReadiness,
  summarizeTenantROI,
} from "./index.ts";
import type {
  DemoDiligenceResponse,
  DemoOverviewResponse,
  DemoPlannerResponse,
  DepartmentROICard,
  DiligenceRiskItem,
  OTelSpanRaw,
} from "./types.ts";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

async function runTypeScriptPortalSuite(): Promise<void> {
  // 1. Unit test OTel Waterfall Tree Builder & Critical-Path Flamegraph Bottleneck Analyzer
  assert(buildTraceWaterfall([]).length === 0, "Empty span list returns empty waterfall");
  assert(analyzeCriticalPathBottlenecks([]).length === 0, "Empty bottlenecks on empty spans");

  const sampleSpans: readonly OTelSpanRaw[] = [
    {
      trace_id: "tr-1",
      span_id: "root-span",
      parent_span_id: "missing-external-parent",
      name: "aegis.oauth.token_exchange",
      duration_ms: 50,
      attributes: { "aegis.sub": "elena.vance" },
    },
    {
      trace_id: "tr-1",
      span_id: "child-span",
      parent_span_id: "root-span",
      name: "gen_ai.retrieval",
      duration_ms: 35,
      attributes: { "gen_ai.retrieval.top_k": 5 },
    },
  ];

  const tree = buildTraceWaterfall(sampleSpans);
  assert(tree.length === 1, "Single root node reconstructed");
  assert(tree[0]?.security_principal === "elena.vance", "Extracted principal attribute");
  assert(tree[0]?.children[0]?.width_pct === 70, "Computed child waterfall width percentage");
  assert(tree[0]?.children[0]?.security_principal === "system", "Fallback system principal");

  const bottlenecks = analyzeCriticalPathBottlenecks(sampleSpans);
  assert(bottlenecks[0]?.span_id === "child-span", "Leaf retrieval span has highest self duration (35ms)");
  assert(bottlenecks[1]?.self_duration_ms === 15, "Root exclusive duration subtracts child (50 - 35 = 15ms)");

  // 2. Unit test Tenant FinOps ROI Aggregator
  assert(summarizeTenantROI([]).overallMultiple === 0, "Zero spend handles division safely");

  const cards: readonly DepartmentROICard[] = [
    {
      tenant_id: "meridian-fin",
      cost_center: "CORP_DEV",
      total_events: 10,
      verified_resolutions: 9,
      human_escalations: 1,
      failed_retries: 0,
      total_tokens: 200000,
      retry_waste_usd: 0,
      total_ai_spend_usd: 2.5,
      net_hours_saved: 6.4,
      gross_productivity_value_usd: 1415.0,
      net_roi_usd: 1412.5,
      roi_multiple: 566.0,
    },
  ];
  const summary = summarizeTenantROI(cards);
  assert(summary.totalNetRoiUsd === 1412.5 && summary.overallMultiple === 566, "ROI summary math");

  // 3. Unit test Buyer Demo SDK pure Markdown & checklist aggregators
  const sampleOverview: DemoOverviewResponse = {
    positioning: {
      headline: "Aegis Enterprise AI",
      subheadline: "Zero-Trust Control Plane & Reference Platform",
      standalone_thesis: "Standalone zero-trust runtime",
      strategic_addon_thesis: "Drop-in governance layer",
      services_foundation_thesis: "Repeatable VPC advisory & deployment blueprint",
      honesty_statement: "Synthetic twin data; not an external compliance certification.",
    },
    runtime_state: {
      demo_twin_enabled: true,
      storage_backend: "postgresql_force_rls",
      storage_disclosure: "Ephemeral PostgreSQL FORCE RLS",
      enterprise_license_enabled: false,
      enterprise_tier: "COMMUNITY",
      active_workflows_pending_approval: 0,
      audit_record_count: 12,
      audit_chain_intact: true,
    },
    capability_groups: [
      {
        group_id: "identity-security",
        group_title: "Identity & Zero-Trust",
        modules: [
          {
            module_number: 1,
            module_id: "sso_delegation_broker",
            name: "SSO & RFC 8693 Delegation Broker",
            license_tier: "Apache-2.0",
            status_badge: "WORKING_IN_DEMO",
            capability_tags: ["RFC 8693", "DPoP"],
            repo_path: "services/sso_delegation_broker",
            working_in_demo: "RS256/SAML2 verification & 300s ES256 token issuance",
            simulated_by_twin: "Meridian IdP keys",
            customer_integration_required: "Okta / Entra OIDC JWKS",
            enterprise_extension: "None",
          },
          {
            module_number: 4,
            module_id: "enterprise_graph_rag",
            name: "Enterprise GraphRAG Extension",
            license_tier: "Enterprise V3 (LICENSE.ENTERPRISE)",
            status_badge: "ENTERPRISE_EDITION",
            capability_tags: ["GraphRAG", "HTTP 402 Gate"],
            repo_path: "enterprise/aegis_enterprise/graph_rag.py",
            working_in_demo: "RLS-pruned knowledge graph traversal",
            simulated_by_twin: "Demo offline entitlement toggle",
            customer_integration_required: "Commercial license key",
            enterprise_extension: "Gated by EnterpriseLicenseVerifier",
          },
        ],
      },
    ],
    personas: [
      {
        persona_id: "elena.vance",
        display_name: "Elena Vance",
        role_title: "Managing Director, M&A",
        department: "CORP_DEV",
        clearance_label: "TOP_SECRET_MA",
        po_approval_limit_usd: 250000,
        groups: ["md-ma", "deal-chronos"],
      },
    ],
    scenarios: [
      {
        scenario_id: "authorized_end_to_end",
        title: "Deterministic Authorized Workflow",
        default_persona: "elena.vance",
        outcome_type: "COMPLETED",
        summary: "End-to-end authorized retrieval, masking & PO execution.",
      },
    ],
    buyer_profiles: [
      {
        profile_id: "cybersecurity_identity",
        title: "Cybersecurity / Identity Platform Vendor",
        ideal_acquirer_or_partner: "IAM / Zero-Trust Vendor",
        headline_play: "Extend human IAM to non-human AI agents.",
      },
    ],
  };

  const modSummary = summarizeModuleReadiness(sampleOverview.capability_groups);
  assert(modSummary.totalModules === 2, "Counted 2 modules across capability groups");
  assert(modSummary.apacheCoreCount === 1 && modSummary.enterpriseCount === 1, "Split Apache vs Enterprise tiers");
  assert(modSummary.byStatusBadge["WORKING_IN_DEMO"] === 1, "Tracked WORKING_IN_DEMO badge count");

  const sampleDiligence: DemoDiligenceResponse = {
    sections: [
      {
        section_id: "security",
        title: "Security & Twin-vs-VPC Config Delta",
        items: [
          {
            label: "PostgreSQL FORCE RLS",
            evidence_status: "PROVEN_IN_CODE_AND_TESTS",
            detail: "Verified via NOBYPASSRLS role",
            artifact_ref: "services/secure_rag_engine/sql/001_rls_schema.sql",
          },
          {
            label: "External SOC 2 Type II Audit",
            evidence_status: "NOT_ESTABLISHED_IN_DEMO",
            detail: "Requires independent CPA audit on production org",
            artifact_ref: "N/A (Organizational Audit)",
          },
        ],
      },
    ],
    benchmarks: {
      environment_disclaimer: "Single-host Apple Silicon synthetic benchmark.",
      rows: [
        {
          name: "rfc8693_es256_dpop_token_exchange",
          iterations: 120,
          workers: 1,
          p50_ms: 0.63,
          p95_ms: 0.94,
          p99_ms: 1.16,
          throughput_ops_sec: 1505.1,
        },
      ],
    },
    finops_illustrative: {
      disclaimer: "Illustrative Formula Over Synthetic Telemetry — Not Audited Customer ROI.",
      departments: cards,
    },
    risks_and_questions: [
      {
        risk_id: "RISK-01",
        category: "Integration",
        title: "Validate live SAP S/4HANA BAPI latency under peak AP batch",
        owner: "Solutions Architect",
        priority: "P0",
        evidence_required: "Design-partner staging trace",
        status: "OPEN_DILIGENCE_QUESTION",
      },
      {
        risk_id: "RISK-02",
        category: "Security",
        title: "Verify HSM key ceremony runbook",
        owner: "CISO Office",
        priority: "P1",
        evidence_required: "KMS attestation",
        status: "VALIDATED",
      },
    ],
  };

  const dilSummary = summarizeDiligenceChecklist(sampleDiligence);
  assert(dilSummary.totalItems === 2 && dilSummary.notEstablishedCount === 1, "Highlighted NOT_ESTABLISHED_IN_DEMO");
  assert(dilSummary.p0RisksCount === 1 && dilSummary.openRisksCount === 1 && dilSummary.validatedRisksCount === 1, "Risk counts accurate");

  const dilMd = formatDiligenceRegisterMarkdown(sampleDiligence);
  assert(dilMd.includes("NOT_ESTABLISHED_IN_DEMO") && dilMd.includes("RISK-01"), "Diligence Markdown includes status & risk ID");

  const fallbackPlan: DemoPlannerResponse = {
    disclaimer: "Illustrative planning model only — not financial guidance.",
    buyer_profile: "cybersecurity_identity",
    profile_title: "Cybersecurity / Identity Platform Vendor",
    strategic_fit_rationale: "Extends human SSO to non-human SPIFFE/DPoP agents.",
    relevant_modules: ["sso_delegation_broker", { module_id: "secure_rag_engine", rationale: "Kernel RLS" }],
    implementation_and_integration_work: ["Connect Okta OIDC JWKS"],
    service_packages: [{ package_name: "Assessment", duration_weeks: 2 }],
    required_skills_and_dependencies: ["Python / FastAPI", "PostgreSQL RLS"],
    risks_and_validation_questions: ["Confirm customer IdP token claims"],
    plan_30_60_90: {
      days_1_to_30: ["Deploy reference enclave"],
      days_31_to_60: ["Wire staging IdP & ERP"],
      days_61_to_90: ["Execute GameDay chaos & handoff"],
    },
    illustrative_summary: { target_pilots: 6, illustrative_pilot_fee_usd: 132000 },
    markdown_export: "",
  };
  const fallbackMd = formatOperatingPlanMarkdown(fallbackPlan);
  assert(fallbackMd.includes("Days 1–30") && fallbackMd.includes("secure_rag_engine: Kernel RLS"), "Fallback 30/60/90 Markdown generated");
  const serverMdPlan: DemoPlannerResponse = { ...fallbackPlan, markdown_export: "# Server Exported Plan" };
  assert(formatOperatingPlanMarkdown(serverMdPlan) === "# Server Exported Plan", "Prefers server markdown_export when non-empty");

  // 4. Integration test AegisAdminPortalClient V2 APIs + AegisBuyerDemoClient APIs
  const originalFetch = globalThis.fetch;
  try {
    let simulateStandalone404 = false;

    globalThis.fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const hdrs = new Headers(init?.headers);

      // Handle `/v1/demo/*` Buyer Workbench endpoints (no Bearer header required)
      if (url.includes("/v1/demo/")) {
        if (url.endsWith("/v1/demo/overview")) {
          if (simulateStandalone404) {
            return new Response(JSON.stringify({ error: "not_found" }), {
              status: 404,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(JSON.stringify(sampleOverview), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (url.endsWith("/v1/demo/license-toggle") && init?.method === "POST") {
          const parsed = JSON.parse(String(init.body)) as { enabled: boolean };
          return new Response(
            JSON.stringify({
              runtime_state: {
                ...sampleOverview.runtime_state,
                enterprise_license_enabled: parsed.enabled,
                enterprise_tier: parsed.enabled ? "ENTERPRISE" : "COMMUNITY",
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/workflows/run") && init?.method === "POST") {
          const parsed = JSON.parse(String(init.body)) as { scenario_id: string };
          if (parsed.scenario_id === "unknown_bad") {
            return new Response(JSON.stringify({ error: "unknown_scenario" }), {
              status: 400,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify({
              scenario_id: parsed.scenario_id,
              title: "High-Risk $75,000 PO -> Human Approval & Four-Eyes SoD",
              overall_outcome: "AWAITING_APPROVAL",
              pending_workflow_id: "wf-po-75k-001",
              delegated_token_preview: {
                sub: "priya.nair",
                actor_spiffe_id: "spiffe://meridian.fin/agent/meridian-procurement-agent",
                effective_clearance: "CONFIDENTIAL",
                scopes: ["rag:read", "erp:po:create"],
                jti: "jti-001",
                ttl_seconds: 300,
              },
              steps: [
                {
                  step_number: 1,
                  stage_name: "Temporal Approval Gate",
                  module_ref: "services/temporal_approval_gate",
                  execution_mode: "REAL_DEMO_EXECUTION",
                  status: "AWAITING_APPROVAL",
                  duration_ms: 4.2,
                  summary: "Paused $75,000 PO above $50,000 autonomous ceiling.",
                  evidence: { amount_usd: 75000 },
                },
              ],
              audit_receipt: {
                total_records: 15,
                chain_intact: true,
                chain_tip_sha256: "b".repeat(64),
                worm_jws_preview: "eyJhbGciOiJFUzI1NiJ9...",
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/workflows/approve") && init?.method === "POST") {
          const parsed = JSON.parse(String(init.body)) as {
            workflow_id: string;
            approver_persona: string;
            action: "approve" | "reject";
          };
          if (parsed.approver_persona === "priya.nair") {
            return new Response(
              JSON.stringify({
                decision_applied: false,
                status: "SOD_VIOLATION_DENIED",
                reason: "Four-Eyes Segregation-of-Duties violation: requester priya.nair cannot self-approve.",
                sap_po_number: null,
                audit_chain_intact: true,
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({
              decision_applied: true,
              status: "APPROVED_AND_COMMITTED",
              reason: "Approved by independent Managing Director elena.vance ($250k limit).",
              sap_po_number: "4500075001",
              audit_chain_intact: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/security-evidence")) {
          return new Response(
            JSON.stringify({
              certification_disclaimer: "Repository tests are NOT a SOC 2 / ISO 27001 / FedRAMP certification.",
              runtime_state: sampleOverview.runtime_state,
              controls: [
                {
                  control_id: "CTRL-01",
                  domain: "Identity Delegation",
                  what_it_does: "RFC 8693 + DPoP token exchange",
                  repo_locations: ["services/sso_delegation_broker/broker.py"],
                  proven_in_this_demo: "Live ES256 token exchange & scope narrowing",
                  depends_on_customer_or_audit: "Production IdP federation & mTLS mesh",
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/diligence")) {
          return new Response(JSON.stringify(sampleDiligence), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (url.endsWith("/v1/demo/diligence/risks") && init?.method === "PUT") {
          const parsed = JSON.parse(String(init.body)) as { risks: readonly DiligenceRiskItem[] };
          return new Response(
            JSON.stringify({ risks_and_questions: parsed.risks }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/planner") && init?.method === "POST") {
          return new Response(
            JSON.stringify({ ...fallbackPlan, markdown_export: "# Generated 30/60/90 Plan" }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/architecture")) {
          return new Response(
            JSON.stringify({
              concentric_rings: [{ ring: "Inner Kernel", license: "Apache-2.0", paths: ["packages/aegis_core"] }],
              mermaid_diagram: "flowchart TD\n  Outer --> Inner",
              deployment_realities: [
                {
                  mode_id: "pov_twin",
                  title: "Self-Contained PoV Twin",
                  config_anchor: "deploy/helm/aegis/values-demo.yaml",
                  what_runs_locally: ["FastAPI services", "PostgreSQL RLS"],
                  what_is_simulated: ["Meridian IdP", "SAP SOAP Twin"],
                  external_dependencies: ["None"],
                },
              ],
              airgap_bundle_verification: {
                all_passed: true,
                findings: [{ check_id: "HELM_ZERO_EGRESS_NETWORKPOLICY", passed: true, detail: "Verified" }],
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/admin-token")) {
          return new Response(
            JSON.stringify({
              access_token: "demo-admin-jwt-123",
              subject: "david.kim",
              scopes: ["admin:control_plane", "admin:prompts:write", "admin:traces:read"],
              expires_in: 300,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/v1/demo/reset") && init?.method === "POST") {
          return new Response(
            JSON.stringify({
              reset: true,
              runtime_state: sampleOverview.runtime_state,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
      }

      // Handle `/v1/admin/*` and `/scim/*` Control Plane endpoints (Bearer header required)
      assert(hdrs.get("Authorization") === "Bearer delegated-jwt-xyz", "Bearer header attached");

      if (url.endsWith("/v1/admin/prompts") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            version_id: "prompt-v2",
            version_number: 2,
            system_prompt: "test",
            author_sub: "david.kim",
            created_at: "2026-11-25T00:00:00Z",
            is_active_production: false,
            diff_from_previous: "+test",
            last_shadow_replay: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/canary")) {
        return new Response(
          JSON.stringify({
            baseline_version_id: "prompt-v1",
            canary_version_id: "prompt-v2",
            canary_weight_pct: 10,
            observed_samples: 0,
            observed_errors: 0,
            observed_error_rate: 0,
            auto_rolled_back: false,
            last_rollback_reason: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/policy/explain")) {
        return new Response(
          JSON.stringify({
            decision: "DENY",
            subject_id: "marcus.chen",
            document_id: "doc-ma-chronos",
            effective_groups: ["junior_analysts"],
            steps: [{ gate_name: "RESTRICTIVE_MAC_CLEARANCE_CEILING", passed: false, explanation: "10 < 40" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/audit/worm-export")) {
        return new Response(
          JSON.stringify({
            tenant_id: "meridian-fin",
            worm_mode: "COMPLIANCE",
            worm_retain_until: "2033-11-25T00:00:00Z",
            record_count: 42,
            chain_tip_sha256: "a".repeat(64),
            jws_attestation: "eyJ...",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/prompts/prompt-bad/promote")) {
        return new Response(
          JSON.stringify({ error: "shadow_replay_gate_failed", policy_violations: 125 }),
          { status: 422, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/secrets")) {
        return new Response(
          JSON.stringify({
            connector_name: "sap-prd",
            masked_preview: "••••••••9921",
            ciphertext_sha256: "abc",
            updated_by: "david.kim",
            updated_at: "2026-11-25T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/config")) {
        return new Response(
          JSON.stringify({
            tenant_id: "meridian-fin",
            llm_temperature: 0.15,
            rag_min_relevance_score: 0.25,
            autonomous_po_ceiling_usd: 25000,
            canary_max_error_rate: 0.02,
            enable_local_failover: true,
            enable_uuid_pii_surrogates: true,
            updated_by: "david.kim",
            updated_at: "2026-11-30T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.endsWith("/v1/admin/finops")) {
        return new Response(JSON.stringify(cards), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url.endsWith("/scim/v2/Users") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            id: "scim-u-001",
            userName: "nina.patel",
            displayName: "nina.patel",
            active: true,
            department: "FINANCE",
            groups: ["treasury_ops"],
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }

      return new Response(JSON.stringify(sampleSpans), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    // Existing Admin Portal Client suite
    const client = new AegisAdminPortalClient("https://cp.meridian.fin/", () => "delegated-jwt-xyz");
    const draft = await client.createPromptDraft("New system prompt");
    assert(draft.version_id === "prompt-v2", "Draft created");

    const canary = await client.configureCanary("prompt-v2", 10);
    assert(canary.canary_weight_pct === 10, "Canary stage set to 10%");

    const explain = await client.explainPolicyAccess({
      subject_id: "marcus.chen",
      direct_groups: ["junior_analysts"],
      subject_clearance: 10,
      document_id: "doc-ma-chronos",
      document_clearance_required: 40,
    });
    assert(explain.decision === "DENY", "Zero-plaintext policy explain verified DENY");

    const worm = await client.exportWormAuditBundle();
    assert(worm.worm_mode === "COMPLIANCE" && worm.record_count === 42, "Signed WORM bundle verified");

    const secret = await client.rotateConnectorSecret("sap-prd", "raw-secret-9921");
    assert(secret.masked_preview === "••••••••9921", "Connector secret masked");

    const cfg = await client.updateRuntimeConfig({
      llm_temperature: 0.15,
      rag_min_relevance_score: 0.25,
      autonomous_po_ceiling_usd: 25000,
      canary_max_error_rate: 0.02,
      enable_local_failover: true,
      enable_uuid_pii_surrogates: true,
    });
    assert(cfg.autonomous_po_ceiling_usd === 25000 && cfg.enable_uuid_pii_surrogates, "Self-serve runtime config updated");

    const scimUser = await client.createScimUser("nina.patel", ["treasury_ops"]);
    assert(scimUser.userName === "nina.patel" && scimUser.active, "SCIM /Users provisioned");

    const finopsCards = await client.fetchFinOpsDashboard();
    assert(finopsCards.length === 1 && finopsCards[0]?.cost_center === "CORP_DEV", "Fetched FinOps cards");

    const spans = await client.fetchTraceSpans();
    assert(spans.length === 2, "Fetched OTel spans");

    let caughtGateError = false;
    try {
      await client.promotePromptVersion("prompt-bad");
    } catch (err: unknown) {
      if (err instanceof ControlPlaneHttpError && err.statusCode === 422) {
        caughtGateError = true;
      }
    }
    assert(caughtGateError, "422 Shadow Replay Gate rejection surfaced as ControlPlaneHttpError");

    // New Buyer Diligence & Guided Walkthrough Demo SDK suite
    const demoClient = new AegisBuyerDemoClient("https://demo.meridian.fin/");
    const probeOk = await demoClient.probeWorkbenchMode();
    assert(probeOk.mode === "demo-workbench" && probeOk.overview.personas.length === 1, "Probed demo-workbench mode");

    simulateStandalone404 = true;
    const probeFallback = await demoClient.probeWorkbenchMode();
    assert(probeFallback.mode === "standalone-admin-control-plane", "Graceful 404 fallback to standalone-admin-control-plane");
    simulateStandalone404 = false;

    const overview = await demoClient.getOverview();
    assert(overview.runtime_state.audit_chain_intact === true, "Fetched demo overview");

    const toggled = await demoClient.toggleEnterpriseLicense(true);
    assert(toggled.runtime_state.enterprise_license_enabled === true && toggled.runtime_state.enterprise_tier === "ENTERPRISE", "Toggled Enterprise V3 license on");

    const wfRun = await demoClient.runWorkflowScenario("po_high_risk_sod");
    assert(wfRun.overall_outcome === "AWAITING_APPROVAL" && wfRun.pending_workflow_id === "wf-po-75k-001", "Workflow paused in Temporal Approval Gate");

    const selfApprove = await demoClient.decideWorkflowApproval({
      workflow_id: "wf-po-75k-001",
      approver_persona: "priya.nair",
      action: "approve",
    });
    assert(selfApprove.decision_applied === false && selfApprove.sap_po_number === null, "Self-approval blocked by Four-Eyes SoD");

    const mdApprove = await demoClient.decideWorkflowApproval({
      workflow_id: "wf-po-75k-001",
      approver_persona: "elena.vance",
      action: "approve",
    });
    assert(mdApprove.decision_applied === true && mdApprove.sap_po_number === "4500075001", "Independent MD approval committed SAP PO");

    const secEv = await demoClient.getSecurityEvidence();
    assert(secEv.controls.length === 1 && secEv.certification_disclaimer.includes("NOT a SOC 2"), "Fetched security evidence & non-certification disclaimer");

    const diligence = await demoClient.getDiligenceCockpit();
    assert(diligence.risks_and_questions.length === 2, "Fetched buyer diligence cockpit");

    const savedRisks = await demoClient.updateDiligenceRisks([
      ...diligence.risks_and_questions,
      {
        risk_id: "RISK-03",
        category: "Commercial",
        title: "Confirm Enterprise V3 price book",
        owner: "Deal Desk",
        priority: "P2",
        evidence_required: "Order form template",
        status: "OPEN_DILIGENCE_QUESTION",
      },
    ]);
    assert(savedRisks.risks_and_questions.length === 3, "Saved updated diligence risk register");

    const opPlan = await demoClient.generateOperatingPlan({
      buyer_profile: "cybersecurity_identity",
      target_pilot_clients_yr1: 6,
      avg_pilot_weeks: 6,
      delivery_pod_fte: 3,
      illustrative_day_rate_usd: 2200,
    });
    assert(opPlan.markdown_export.includes("Generated 30/60/90 Plan"), "Generated operating-value 30/60/90 plan");

    const arch = await demoClient.getArchitectureRealities();
    assert(arch.airgap_bundle_verification.all_passed === true && arch.deployment_realities.length === 1, "Fetched architecture & air-gap verification");

    const adminTok = await demoClient.issueDemoAdminToken();
    assert(adminTok.access_token === "demo-admin-jwt-123" && adminTok.subject === "david.kim", "Issued demo admin token");

    const resetRes = await demoClient.resetDemoState();
    assert(resetRes.reset === true, "Reset demo state");

    let caughtDemoErr = false;
    try {
      await demoClient.runWorkflowScenario("unknown_bad");
    } catch (err: unknown) {
      if (err instanceof ControlPlaneHttpError && err.statusCode === 400) {
        caughtDemoErr = true;
      }
    }
    assert(caughtDemoErr, "400 workflow error surfaced as ControlPlaneHttpError");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

await runTypeScriptPortalSuite();
