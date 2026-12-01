/**
 * Buyer Diligence, Guided Walkthrough & Operating-Value Workbench Client SDK (`/v1/demo/*`)
 * + Pure Markdown & Diligence Checklist Aggregators.
 */

import { ControlPlaneHttpError } from "./portal_sdk.ts";
import type {
  DemoAdminTokenResponse,
  DemoArchitectureResponse,
  DemoCapabilityGroupView,
  DemoDiligenceResponse,
  DemoLicenseToggleResponse,
  DemoOverviewResponse,
  DemoPlannerInput,
  DemoPlannerResponse,
  DemoResetResponse,
  DemoSecurityEvidenceResponse,
  DemoWorkflowApprovalInput,
  DemoWorkflowApprovalResponse,
  DemoWorkflowRunResponse,
  DiligenceRiskItem,
  DiligenceRisksUpdateResponse,
} from "./types.ts";

export type WorkbenchRuntimeProbeResult =
  | {
      readonly mode: "demo-workbench";
      readonly overview: DemoOverviewResponse;
    }
  | {
      readonly mode: "standalone-admin-control-plane";
    };

export class AegisBuyerDemoClient {
  private readonly baseUrl: string;

  public constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  /**
   * Probes `/v1/demo/overview` to distinguish full `demo-workbench` mode (`200`)
   * from standalone `admin-control-plane` mode (`404`).
   */
  public async probeWorkbenchMode(): Promise<WorkbenchRuntimeProbeResult> {
    const resp = await fetch(`${this.baseUrl}/v1/demo/overview`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (resp.status === 404) {
      return { mode: "standalone-admin-control-plane" };
    }
    const body: unknown = await resp.json();
    if (!resp.ok) {
      throw new ControlPlaneHttpError(
        resp.status,
        `Demo workbench request to /v1/demo/overview failed with HTTP ${resp.status}`,
        body,
      );
    }
    return {
      mode: "demo-workbench",
      overview: body as DemoOverviewResponse,
    };
  }

  public async getOverview(): Promise<DemoOverviewResponse> {
    return this.requestJson<DemoOverviewResponse>("/v1/demo/overview", {
      method: "GET",
    });
  }

  public async toggleEnterpriseLicense(enabled: boolean): Promise<DemoLicenseToggleResponse> {
    return this.requestJson<DemoLicenseToggleResponse>("/v1/demo/license-toggle", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    });
  }

  public async runWorkflowScenario(scenarioId: string): Promise<DemoWorkflowRunResponse> {
    return this.requestJson<DemoWorkflowRunResponse>("/v1/demo/workflows/run", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
  }

  public async decideWorkflowApproval(
    input: DemoWorkflowApprovalInput,
  ): Promise<DemoWorkflowApprovalResponse> {
    return this.requestJson<DemoWorkflowApprovalResponse>("/v1/demo/workflows/approve", {
      method: "POST",
      body: JSON.stringify(input),
    });
  }

  public async getSecurityEvidence(): Promise<DemoSecurityEvidenceResponse> {
    return this.requestJson<DemoSecurityEvidenceResponse>("/v1/demo/security-evidence", {
      method: "GET",
    });
  }

  public async getDiligenceCockpit(): Promise<DemoDiligenceResponse> {
    return this.requestJson<DemoDiligenceResponse>("/v1/demo/diligence", {
      method: "GET",
    });
  }

  public async updateDiligenceRisks(
    risks: readonly DiligenceRiskItem[],
  ): Promise<DiligenceRisksUpdateResponse> {
    return this.requestJson<DiligenceRisksUpdateResponse>("/v1/demo/diligence/risks", {
      method: "PUT",
      body: JSON.stringify({ risks }),
    });
  }

  public async generateOperatingPlan(input: DemoPlannerInput): Promise<DemoPlannerResponse> {
    return this.requestJson<DemoPlannerResponse>("/v1/demo/planner", {
      method: "POST",
      body: JSON.stringify(input),
    });
  }

  public async getArchitectureRealities(): Promise<DemoArchitectureResponse> {
    return this.requestJson<DemoArchitectureResponse>("/v1/demo/architecture", {
      method: "GET",
    });
  }

  public async resetDemoState(): Promise<DemoResetResponse> {
    return this.requestJson<DemoResetResponse>("/v1/demo/reset", {
      method: "POST",
    });
  }

  public async issueDemoAdminToken(): Promise<DemoAdminTokenResponse> {
    return this.requestJson<DemoAdminTokenResponse>("/v1/demo/admin-token", {
      method: "GET",
    });
  }

  private async requestJson<T>(path: string, init: RequestInit): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    if (init.body !== undefined) {
      headers.set("Content-Type", "application/json");
    }

    const resp = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    const body: unknown = await resp.json();
    if (!resp.ok) {
      throw new ControlPlaneHttpError(
        resp.status,
        `Demo workbench request to ${path} failed with HTTP ${resp.status}`,
        body,
      );
    }
    return body as T;
  }
}

/**
 * Aggregates module readiness counts across capability groups by license tier & status badge.
 */
export function summarizeModuleReadiness(groups: readonly DemoCapabilityGroupView[]): {
  readonly totalModules: number;
  readonly apacheCoreCount: number;
  readonly enterpriseCount: number;
  readonly byStatusBadge: Readonly<Record<string, number>>;
} {
  let totalModules = 0;
  let apacheCoreCount = 0;
  let enterpriseCount = 0;
  const byStatusBadge: Record<string, number> = {};

  for (const group of groups) {
    for (const mod of group.modules) {
      totalModules += 1;
      if (mod.license_tier.toUpperCase().includes("ENTERPRISE")) {
        enterpriseCount += 1;
      } else {
        apacheCoreCount += 1;
      }
      byStatusBadge[mod.status_badge] = (byStatusBadge[mod.status_badge] ?? 0) + 1;
    }
  }

  return {
    totalModules,
    apacheCoreCount,
    enterpriseCount,
    byStatusBadge,
  };
}

/**
 * Computes diligence checklist & risk register summary metrics, highlighting unestablished items.
 */
export function summarizeDiligenceChecklist(diligence: DemoDiligenceResponse): {
  readonly totalItems: number;
  readonly notEstablishedCount: number;
  readonly openRisksCount: number;
  readonly p0RisksCount: number;
  readonly validatedRisksCount: number;
} {
  let totalItems = 0;
  let notEstablishedCount = 0;
  for (const section of diligence.sections) {
    for (const item of section.items) {
      totalItems += 1;
      if (item.evidence_status === "NOT_ESTABLISHED_IN_DEMO") {
        notEstablishedCount += 1;
      }
    }
  }

  let openRisksCount = 0;
  let p0RisksCount = 0;
  let validatedRisksCount = 0;
  for (const risk of diligence.risks_and_questions) {
    if (risk.priority === "P0") {
      p0RisksCount += 1;
    }
    if (risk.status === "VALIDATED") {
      validatedRisksCount += 1;
    } else if (
      risk.status === "OPEN_DILIGENCE_QUESTION" ||
      risk.status === "NOT_ESTABLISHED_IN_DEMO"
    ) {
      openRisksCount += 1;
    }
  }

  return {
    totalItems,
    notEstablishedCount,
    openRisksCount,
    p0RisksCount,
    validatedRisksCount,
  };
}

function escapeMarkdownCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

/**
 * Formats the Buyer Diligence Cockpit sections, single-host benchmarks, and editable Risk Register
 * into a standalone Markdown brief suitable for PE / M&A / Technical Diligence workstreams.
 */
export function formatDiligenceRegisterMarkdown(diligence: DemoDiligenceResponse): string {
  const summary = summarizeDiligenceChecklist(diligence);
  const lines: string[] = [
    "# Aegis Enterprise AI — Technical & Commercial Buyer Diligence Register",
    "",
    `> **Summary:** ${summary.totalItems} evidence items (${summary.notEstablishedCount} NOT_ESTABLISHED_IN_DEMO) | ${diligence.risks_and_questions.length} tracked diligence questions (${summary.p0RisksCount} P0, ${summary.openRisksCount} open).`,
    "",
    "## 1. Evidence Assessment by Diligence Workstream",
    "",
  ];

  for (const section of diligence.sections) {
    lines.push(`### ${section.title}`);
    lines.push("");
    lines.push("| Item | Status | Detail | Artifact Reference |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const item of section.items) {
      lines.push(
        `| ${escapeMarkdownCell(item.label)} | \`${escapeMarkdownCell(item.evidence_status)}\` | ${escapeMarkdownCell(item.detail)} | \`${escapeMarkdownCell(item.artifact_ref)}\` |`,
      );
    }
    lines.push("");
  }

  lines.push("## 2. Empirical Single-Host Benchmarks");
  lines.push("");
  lines.push(`> ${diligence.benchmarks.environment_disclaimer}`);
  lines.push("");
  lines.push("| Workload | Iterations | Workers | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) |");
  lines.push("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const row of diligence.benchmarks.rows) {
    const rowName = row.workload ?? row.name ?? "workload";
    const rowWorkers = row.concurrency ?? row.workers ?? 1;
    const rowOps = row.ops_per_sec ?? row.throughput_ops_sec ?? 0;
    lines.push(
      `| \`${escapeMarkdownCell(rowName)}\` | ${row.iterations} | ${rowWorkers} | ${row.p50_ms} | ${row.p95_ms} | ${row.p99_ms} | ${rowOps} |`,
    );
  }
  lines.push("");

  lines.push("## 3. Illustrative FinOps Telemetry Note");
  lines.push("");
  lines.push(`> ${diligence.finops_illustrative.disclaimer}`);
  lines.push("");

  lines.push("## 4. Editable Risks & Open Diligence Questions Register");
  lines.push("");
  lines.push("| ID | Priority | Category | Question / Risk | Owner | Status | Required Evidence |");
  lines.push("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
  for (const risk of diligence.risks_and_questions) {
    lines.push(
      `| \`${escapeMarkdownCell(risk.risk_id)}\` | **${risk.priority}** | ${escapeMarkdownCell(risk.category)} | ${escapeMarkdownCell(risk.title)} | ${escapeMarkdownCell(risk.owner)} | \`${risk.status}\` | ${escapeMarkdownCell(risk.evidence_required)} |`,
    );
  }

  return lines.join("\n");
}

function stringifyPlanEntry(entry: string | Readonly<Record<string, unknown>>): string {
  if (typeof entry === "string") {
    return entry;
  }
  const primary =
    entry["title"] ?? entry["name"] ?? entry["package_name"] ?? entry["module_id"] ?? "";
  const detail =
    entry["role_in_offering"] ??
    entry["scope_summary"] ??
    entry["summary"] ??
    entry["scope"] ??
    entry["rationale"] ??
    entry["detail"] ??
    "";
  if (typeof primary === "string" && primary.length > 0) {
    return typeof detail === "string" && detail.length > 0 ? `${primary}: ${detail}` : primary;
  }
  return JSON.stringify(entry);
}

/**
 * Returns the server-rendered 30/60/90-day Markdown export or deterministically constructs one
 * with explicit non-financial-fact disclaimers.
 */
export function formatOperatingPlanMarkdown(plan: DemoPlannerResponse): string {
  if (plan.markdown_export.trim().length > 0) {
    return plan.markdown_export;
  }

  const lines: string[] = [
    `# Aegis Operating-Value & 30/60/90-Day Plan — ${plan.profile_title}`,
    "",
    `> **Disclaimer:** ${plan.disclaimer}`,
    "",
    "## Strategic Fit Rationale",
    plan.strategic_fit_rationale,
    "",
    "## Relevant Aegis Modules",
    ...plan.relevant_modules.map((m) => `- ${stringifyPlanEntry(m)}`),
    "",
    "## 30 / 60 / 90-Day Execution Plan",
    "### Days 1–30",
    ...plan.plan_30_60_90.days_1_to_30.map((item) => `- ${item}`),
    "",
    "### Days 31–60",
    ...plan.plan_30_60_90.days_31_to_60.map((item) => `- ${item}`),
    "",
    "### Days 61–90",
    ...plan.plan_30_60_90.days_61_to_90.map((item) => `- ${item}`),
  ];

  return lines.join("\n");
}
