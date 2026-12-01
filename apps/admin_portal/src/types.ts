/**
 * Project 12 (V2): Strictly-typed contracts for the Self-Serve Customer IT Admin Portal.
 * Mirrors `services/admin_control_plane/` and `services/finops_telemetry/`.
 */

export interface ShadowReplayGateSummary {
  readonly prompt_version_id: string;
  readonly total_tickets: number;
  readonly passed_tickets: number;
  readonly trajectory_accuracy: number;
  readonly accuracy_ci99_lower?: number;
  readonly slice_accuracies?: Readonly<Record<string, number>>;
  readonly policy_violations: number;
  readonly temporal_leakage_detected: boolean;
  readonly live_erp_writes_attempted: number;
  readonly release_gate_passed: boolean;
}

export interface PromptVersionView {
  readonly version_id: string;
  readonly version_number: number;
  readonly system_prompt: string;
  readonly author_sub: string;
  readonly created_at: string;
  readonly is_active_production: boolean;
  readonly diff_from_previous: string;
  readonly last_shadow_replay: ShadowReplayGateSummary | null;
}

export interface CanaryStatusView {
  readonly baseline_version_id: string;
  readonly canary_version_id: string | null;
  readonly canary_weight_pct: number;
  readonly observed_samples: number;
  readonly observed_errors: number;
  readonly observed_error_rate: number;
  readonly auto_rolled_back: boolean;
  readonly last_rollback_reason: string | null;
}

export interface PolicyExplainStepView {
  readonly gate_name: string;
  readonly passed: boolean;
  readonly explanation: string;
}

export interface PolicyExplainPlanView {
  readonly decision: "ALLOW" | "DENY";
  readonly subject_id: string;
  readonly document_id: string;
  readonly effective_groups: readonly string[];
  readonly steps: readonly PolicyExplainStepView[];
}

export interface PolicyExplainInput {
  readonly subject_id: string;
  readonly direct_groups: readonly string[];
  readonly subject_clearance: number;
  readonly document_id: string;
  readonly document_clearance_required: number;
}

export interface WormAuditBundleView {
  readonly tenant_id: string;
  readonly worm_mode: "COMPLIANCE";
  readonly worm_retain_until: string;
  readonly record_count: number;
  readonly chain_tip_sha256: string;
  readonly jws_attestation: string;
}

export interface MaskedConnectorSecretView {
  readonly connector_name: string;
  readonly masked_preview: string;
  readonly ciphertext_sha256: string;
  readonly updated_by: string;
  readonly updated_at: string;
}

export interface OTelSpanRaw {
  readonly trace_id: string;
  readonly span_id: string;
  readonly parent_span_id: string | null;
  readonly name: string;
  readonly duration_ms: number;
  readonly attributes: Readonly<Record<string, string | number | boolean>>;
}

export interface TraceWaterfallNode {
  readonly span_id: string;
  readonly name: string;
  readonly depth: number;
  readonly duration_ms: number;
  readonly width_pct: number;
  readonly security_principal: string;
  readonly children: readonly TraceWaterfallNode[];
}

export interface CriticalPathBottleneck {
  readonly span_id: string;
  readonly name: string;
  readonly self_duration_ms: number;
  readonly share_of_trace_pct: number;
}

export interface DepartmentROICard {
  readonly tenant_id: string;
  readonly cost_center: string;
  readonly total_events: number;
  readonly verified_resolutions: number;
  readonly human_escalations: number;
  readonly failed_retries: number;
  readonly total_tokens: number;
  readonly retry_waste_usd: number;
  readonly total_ai_spend_usd: number;
  readonly net_hours_saved: number;
  readonly gross_productivity_value_usd: number;
  readonly net_roi_usd: number;
  readonly roi_multiple: number;
}

export interface RuntimeTenantConfigView {
  readonly tenant_id: string;
  readonly llm_temperature: number;
  readonly rag_min_relevance_score: number;
  readonly autonomous_po_ceiling_usd: number;
  readonly canary_max_error_rate: number;
  readonly enable_local_failover: boolean;
  readonly enable_uuid_pii_surrogates: boolean;
  readonly updated_by: string;
  readonly updated_at: string;
}

export interface RuntimeTenantConfigUpdateInput {
  readonly llm_temperature: number;
  readonly rag_min_relevance_score: number;
  readonly autonomous_po_ceiling_usd: number;
  readonly canary_max_error_rate: number;
  readonly enable_local_failover: boolean;
  readonly enable_uuid_pii_surrogates: boolean;
}

export interface SCIMUserView {
  readonly schemas: readonly string[];
  readonly id: string;
  readonly userName: string;
  readonly displayName: string;
  readonly active: boolean;
  readonly department: string;
  readonly groups: readonly string[];
}

/**
 * Buyer Diligence, Guided Walkthrough & Operating-Value Workbench Contracts (`/v1/demo/*`).
 */

export interface DemoPositioningView {
  readonly headline: string;
  readonly subheadline: string;
  readonly standalone_thesis: string;
  readonly strategic_addon_thesis: string;
  readonly services_foundation_thesis: string;
  readonly honesty_statement: string;
}

export interface DemoRuntimeStateView {
  readonly demo_twin_enabled: boolean;
  readonly storage_backend: string;
  readonly storage_disclosure: string;
  readonly enterprise_license_enabled: boolean;
  readonly enterprise_tier: string;
  readonly active_workflows_pending_approval: number;
  readonly audit_record_count: number;
  readonly audit_chain_intact: boolean;
}

export type DemoModuleStatusBadge =
  | "WORKING_IN_DEMO"
  | "SIMULATED_BY_TWIN"
  | "REQUIRES_CUSTOMER_INTEGRATION"
  | "ENTERPRISE_EDITION"
  | (string & {});

export interface DemoModuleCardView {
  readonly module_number: number;
  readonly module_id: string;
  readonly name: string;
  readonly license_tier: string;
  readonly status_badge: DemoModuleStatusBadge;
  readonly capability_tags: readonly string[];
  readonly repo_path: string;
  readonly working_in_demo: string;
  readonly simulated_by_twin: string;
  readonly customer_integration_required: string;
  readonly enterprise_extension: string | null;
}

export interface DemoCapabilityGroupView {
  readonly group_id: string;
  readonly title?: string;
  readonly group_title?: string;
  readonly summary?: string;
  readonly modules: readonly DemoModuleCardView[];
}

export interface DemoPersonaView {
  readonly persona_id: string;
  readonly display_name: string;
  readonly role_title: string;
  readonly department: string;
  readonly clearance_label: string;
  readonly po_approval_limit_usd: number;
  readonly groups: readonly string[];
}

export interface DemoScenarioSummaryView {
  readonly scenario_id: string;
  readonly title: string;
  readonly default_persona: string;
  readonly outcome_type: string;
  readonly summary: string;
}

export interface DemoBuyerProfileSummaryView {
  readonly profile_id: string;
  readonly title: string;
  readonly ideal_acquirer_or_partner: string;
  readonly headline_play: string;
}

export interface DemoOverviewResponse {
  readonly positioning: DemoPositioningView;
  readonly runtime_state: DemoRuntimeStateView;
  readonly capability_groups: readonly DemoCapabilityGroupView[];
  readonly personas: readonly DemoPersonaView[];
  readonly scenarios: readonly DemoScenarioSummaryView[];
  readonly buyer_profiles: readonly DemoBuyerProfileSummaryView[];
}

export interface DemoLicenseToggleResponse {
  readonly runtime_state: DemoRuntimeStateView;
}

export interface DelegatedTokenPreviewView {
  readonly sub: string;
  readonly actor_spiffe_id: string;
  readonly effective_clearance: string | number;
  readonly scopes: readonly string[];
  readonly jti: string;
  readonly ttl_seconds: number;
}

export type DemoStepExecutionMode =
  | "REAL_DEMO_EXECUTION"
  | "SIMULATED_BY_TWIN"
  | "ENTERPRISE_EDITION_GATED"
  | (string & {});

export interface DemoWorkflowStepView {
  readonly step_number: number;
  readonly stage_name: string;
  readonly module_ref: string;
  readonly execution_mode: DemoStepExecutionMode;
  readonly status: string;
  readonly duration_ms: number;
  readonly summary: string;
  readonly evidence: Readonly<Record<string, unknown>>;
}

export interface DemoAuditReceiptView {
  readonly total_records: number;
  readonly chain_intact: boolean;
  readonly chain_tip_sha256: string;
  readonly worm_jws_preview: string;
}

export interface DemoWorkflowRunResponse {
  readonly scenario_id: string;
  readonly title: string;
  readonly overall_outcome: string;
  readonly pending_workflow_id: string | null;
  readonly delegated_token_preview: DelegatedTokenPreviewView | null;
  readonly steps: readonly DemoWorkflowStepView[];
  readonly audit_receipt: DemoAuditReceiptView;
}

export interface DemoWorkflowApprovalInput {
  readonly workflow_id: string;
  readonly approver_persona: string;
  readonly action: "approve" | "reject";
}

export interface DemoWorkflowApprovalResponse {
  readonly decision_applied: boolean;
  readonly workflow_id?: string;
  readonly approver_persona?: string;
  readonly status: string;
  readonly reason: string;
  readonly sap_po_number: string | null;
  readonly audit_chain_intact: boolean;
}

export interface DemoSecurityControlView {
  readonly control_id: string;
  readonly domain: string;
  readonly what_it_does: string;
  readonly repo_locations: readonly string[];
  readonly proven_in_this_demo: string | readonly string[];
  readonly depends_on_customer_or_audit: string | readonly string[];
}

export interface DemoSecurityEvidenceResponse {
  readonly certification_disclaimer: string;
  readonly runtime_state: DemoRuntimeStateView;
  readonly controls: readonly DemoSecurityControlView[];
}

export type DiligenceEvidenceStatus =
  | "PROVEN_IN_CODE_AND_TESTS"
  | "PROVEN_IN_DEMO"
  | "SIMULATED_IN_TWIN"
  | "CONFIGURATION_DEPENDENT"
  | "NOT_ESTABLISHED_IN_DEMO"
  | (string & {});

export interface DemoDiligenceItemView {
  readonly label: string;
  readonly evidence_status: DiligenceEvidenceStatus;
  readonly detail: string;
  readonly artifact_ref: string;
}

export interface DemoDiligenceSectionView {
  readonly section_id: string;
  readonly title: string;
  readonly items: readonly DemoDiligenceItemView[];
}

export interface DemoBenchmarkRowView {
  readonly workload?: string;
  readonly name?: string;
  readonly iterations: number;
  readonly concurrency?: number;
  readonly workers?: number;
  readonly p50_ms: number;
  readonly p95_ms: number;
  readonly p99_ms: number;
  readonly max_ms?: number;
  readonly ops_per_sec?: number;
  readonly throughput_ops_sec?: number;
  readonly peak_heap_kib?: number;
}

export interface DemoBenchmarksView {
  readonly environment_disclaimer: string;
  readonly rows: readonly DemoBenchmarkRowView[];
}

export interface DemoFinOpsIllustrativeView {
  readonly disclaimer: string;
  readonly departments: readonly (DepartmentROICard | Readonly<Record<string, unknown>>)[];
}

export type DiligenceRiskPriority = "P0" | "P1" | "P2";

export type DiligenceRiskStatus =
  | "NOT_ESTABLISHED_IN_DEMO"
  | "OPEN_DILIGENCE_QUESTION"
  | "MITIGATED_IN_DESIGN"
  | "VALIDATED";

export interface DiligenceRiskItem {
  readonly risk_id: string;
  readonly category: string;
  readonly title: string;
  readonly owner: string;
  readonly priority: DiligenceRiskPriority;
  readonly evidence_required: string;
  readonly status: DiligenceRiskStatus;
}

export interface DemoDiligenceResponse {
  readonly sections: readonly DemoDiligenceSectionView[];
  readonly benchmarks: DemoBenchmarksView;
  readonly finops_illustrative: DemoFinOpsIllustrativeView;
  readonly risks_and_questions: readonly DiligenceRiskItem[];
}

export interface DiligenceRisksUpdateResponse {
  readonly risks_and_questions: readonly DiligenceRiskItem[];
}

export interface DemoPlannerInput {
  readonly buyer_profile: string;
  readonly target_pilot_clients_yr1: number;
  readonly avg_pilot_weeks: number;
  readonly delivery_pod_fte: number;
  readonly illustrative_day_rate_usd: number;
}

export interface DemoServicePackageView {
  readonly stage?: string;
  readonly package_name?: string;
  readonly name?: string;
  readonly title?: string;
  readonly scope_summary?: string;
  readonly formula_basis?: string;
  readonly illustrative_effort_person_days?: number;
  readonly illustrative_service_fee_usd?: number;
  readonly duration_weeks?: number | string;
  readonly duration?: string;
  readonly deliverables?: readonly string[] | string;
  readonly scope?: string;
  readonly summary?: string;
  readonly illustrative_fee_usd?: number;
  readonly pricing_note?: string;
}

export interface DemoPlan306090View {
  readonly days_1_to_30: readonly string[];
  readonly days_31_to_60: readonly string[];
  readonly days_61_to_90: readonly string[];
}

export interface DemoPlannerResponse {
  readonly disclaimer: string;
  readonly buyer_profile: string;
  readonly profile_title: string;
  readonly strategic_fit_rationale: string;
  readonly relevant_modules: readonly (string | Readonly<Record<string, unknown>>)[];
  readonly implementation_and_integration_work: readonly (
    | string
    | Readonly<Record<string, unknown>>
  )[];
  readonly service_packages: readonly (
    | DemoServicePackageView
    | Readonly<Record<string, unknown>>
  )[];
  readonly required_skills_and_dependencies: readonly (
    | string
    | Readonly<Record<string, unknown>>
  )[];
  readonly risks_and_validation_questions: readonly (
    | string
    | Readonly<Record<string, unknown>>
  )[];
  readonly plan_30_60_90: DemoPlan306090View;
  readonly illustrative_summary: Readonly<Record<string, string | number | boolean>>;
  readonly markdown_export: string;
}

export interface DemoConcentricRingView {
  readonly ring_order?: number;
  readonly ring_id?: string;
  readonly ring?: string;
  readonly name?: string;
  readonly layer?: string;
  readonly license?: string;
  readonly license_tier?: string;
  readonly paths?: readonly string[] | string;
  readonly import_invariant?: string;
  readonly responsibility?: string;
  readonly dependency_rule?: string;
  readonly summary?: string;
  readonly description?: string;
}

export interface DemoDeploymentRealityView {
  readonly mode_id: string;
  readonly title: string;
  readonly config_anchor: string;
  readonly what_runs_locally: readonly string[] | string;
  readonly what_is_simulated: readonly string[] | string;
  readonly external_dependencies: readonly string[] | string;
}

export interface DemoAirGapFindingView {
  readonly check_id: string;
  readonly passed: boolean;
  readonly detail: string;
}

export interface DemoAirGapVerificationView {
  readonly all_passed: boolean;
  readonly findings: readonly DemoAirGapFindingView[];
}

export interface DemoArchitectureResponse {
  readonly concentric_rings: readonly (
    | DemoConcentricRingView
    | Readonly<Record<string, unknown>>
  )[];
  readonly mermaid_diagram: string;
  readonly deployment_realities: readonly DemoDeploymentRealityView[];
  readonly airgap_bundle_verification: DemoAirGapVerificationView;
}

export interface DemoResetResponse {
  readonly reset: boolean;
  readonly runtime_state: DemoRuntimeStateView;
}

export interface DemoAdminTokenResponse {
  readonly access_token: string;
  readonly subject: string;
  readonly scopes: readonly string[];
  readonly expires_in: number;
}
