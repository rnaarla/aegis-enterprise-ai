/**
 * Aegis Enterprise AI — Buyer Diligence, Guided Walkthrough & Operating-Value Workbench UI
 * 100% Air-Gap / Offline Ready | Zero External Dependencies | Strict HTML Escaping (Zero XSS)
 */
(function () {
  "use strict";

  const WALKTHROUGH_CUES = {
    1: {
      pace: "Target Pace: Min 0:00 – 1:30",
      note: "Frame the 3 buyer theses (Standalone Platform, Strategic Add-On, Services Foundation), call out the non-certification honesty banner, and expand any of the 12 modules to show live code vs. twin vs. customer VPC work.",
    },
    2: {
      pace: "Target Pace: Min 1:30 – 4:15",
      note: "Run Scenario 1 (Authorized M&A + COBOL + Cloud-503 Failover), Scenario 2 (RLS Zero-Row + SPERR=X Block + Open-Core HTTP 402), and Scenario 3 ($75k PO -> test blocked Priya self-approval vs. Elena MD approval). Toggle Enterprise V3 in the header to compare!",
    },
    3: {
      pace: "Target Pace: Min 4:15 – 5:30",
      note: "Highlight the mandatory non-certification notice (NOT SOC 2 / ISO 27001 / FedRAMP), then inspect the 6 control cards mapping exact repo paths against customer VPC & external audit dependencies.",
    },
    4: {
      pace: "Target Pace: Min 5:30 – 7:00",
      note: "Review the 5 technical/commercial diligence workstreams (amber = NOT_ESTABLISHED_IN_DEMO), single-host benchmark disclaimers, illustrative synthetic FinOps math, and edit/save the live Diligence Risk Register.",
    },
    5: {
      pace: "Target Pace: Min 7:00 – 8:30",
      note: "Switch across the 5 acquirer/partner archetypes, adjust pod FTEs and pilot velocity, and export the 5-stage service packages + 30/60/90-day execution plan.",
    },
    6: {
      pace: "Target Pace: Min 8:30 – 9:45",
      note: "Compare the 4 concentric Hexagonal/Open-Core rings, the 3 Deployment Realities (PoV Twin vs. Customer VPC vs. Offline Air-Gap), live audit_airgap checks, and the auto-authenticated IT Admin Control Plane.",
    },
  };

  const state = {
    currentStep: 1,
    walkthroughActive: false,
    standaloneMode: false,
    overview: null,
    runtimeState: null,
    lastWorkflowRun: null,
    securityEvidence: null,
    diligence: null,
    editableRisks: [],
    activeDiligenceSection: "ALL",
    selectedBuyerProfile: "cybersecurity_identity",
    currentPlan: null,
    architecture: null,
  };

  /* -------------------------------------------------------------------------- */
  /* Security Hygiene: Strict HTML Entity Escaping & Formatting Helpers         */
  /* -------------------------------------------------------------------------- */

  function escapeHtml(value) {
    if (value === null || value === undefined) {
      return "";
    }
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatUsd(amount) {
    const num = Number(amount);
    if (!Number.isFinite(num)) {
      return "$0";
    }
    return "$" + num.toLocaleString("en-US", { maximumFractionDigits: 2 });
  }

  function formatNumber(amount) {
    const num = Number(amount);
    if (!Number.isFinite(num)) {
      return "0";
    }
    return num.toLocaleString("en-US", { maximumFractionDigits: 3 });
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function showToast(message, variant) {
    const container = byId("toast-container");
    if (!container) {
      return;
    }
    const toast = document.createElement("div");
    const cls =
      variant === "ok"
        ? "toast toast-ok"
        : variant === "warn"
          ? "toast toast-warn"
          : variant === "err"
            ? "toast toast-err"
            : "toast";
    toast.className = cls;
    toast.textContent = message;
    container.appendChild(toast);
    window.setTimeout(function () {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 4400);
  }

  async function copyTextWithFallback(text, label) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        showToast("Copied " + label + " to clipboard.", "ok");
        return;
      } catch (_err) {
        // Fall through to offline air-gap modal
      }
    }
    const modal = byId("copy-modal");
    const area = byId("copy-modal-textarea");
    const title = byId("copy-modal-title");
    if (modal && area && title) {
      title.textContent = label;
      area.value = text;
      modal.hidden = false;
      area.focus();
      area.select();
    }
  }

  function triggerBlobDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
    showToast("Downloaded " + filename, "ok");
  }

  async function fetchJson(url, options) {
    const init = Object.assign({ method: "GET" }, options || {});
    const headers = Object.assign({ Accept: "application/json" }, init.headers || {});
    if (init.body !== undefined && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    init.headers = headers;

    const resp = await fetch(url, init);
    let data = null;
    try {
      data = await resp.json();
    } catch (_e) {
      data = { error: "non_json_response", status: resp.status };
    }
    return { ok: resp.ok, status: resp.status, data: data };
  }

  /* -------------------------------------------------------------------------- */
  /* Persistent Top Disclosure & Control Header                                 */
  /* -------------------------------------------------------------------------- */

  function setPillClass(el, variant) {
    if (!el) {
      return;
    }
    const isInteractive = el.classList.contains("pill-interactive");
    el.className = "status-pill " + (isInteractive ? "pill-interactive " : "") + variant;
  }

  function updateHeaderFromRuntimeState(rt) {
    if (!rt) {
      return;
    }
    state.runtimeState = rt;

    const envPill = byId("pill-environment");
    const envText = byId("pill-environment-text");
    if (envPill && envText) {
      if (rt.demo_twin_enabled) {
        setPillClass(envPill, "pill-sky");
        envText.textContent = "Environment: Meridian Synthetic Twin";
      } else {
        setPillClass(envPill, "pill-emerald");
        envText.textContent = "Environment: Customer VPC / Production Mode";
      }
    }

    const storagePill = byId("pill-storage");
    const storageText = byId("pill-storage-text");
    if (storagePill && storageText) {
      const backendRaw = String(rt.storage_backend || "").toLowerCase();
      storagePill.title = String(rt.storage_disclosure || rt.storage_backend || "");
      if (backendRaw.includes("postgres") || backendRaw.includes("rls")) {
        setPillClass(storagePill, "pill-emerald");
        storageText.textContent = "Data Plane: PostgreSQL FORCE RLS";
      } else {
        setPillClass(storagePill, "pill-amber");
        storageText.textContent = "Data Plane: In-Memory Demo Fallback";
      }
    }

    const licBtn = byId("btn-license-toggle");
    const licText = byId("btn-license-toggle-text");
    const wfLicBtn = byId("btn-workflow-license-shortcut");
    const wfHint = byId("workflow-edition-hint");
    if (licBtn && licText) {
      if (rt.enterprise_license_enabled) {
        setPillClass(licBtn, "pill-violet");
        licText.textContent =
          "Edition: Enterprise V3 License Active · Click to Revert to Apache-2.0 Core";
        if (wfLicBtn) {
          wfLicBtn.textContent = "Switch Back to Apache-2.0 Core (Test HTTP 402)";
        }
        if (wfHint) {
          wfHint.textContent =
            "Enterprise V3 Demo License is ACTIVE: Scenario 1 unlocks RLS-pruned multi-hop GraphRAG & V3 runbooks; Scenario 2 still blocks Marcus via RLS provenance pruning!";
        }
      } else {
        setPillClass(licBtn, "pill-sky");
        licText.textContent =
          "Edition: Apache-2.0 Community Core · Enable Demo Enterprise V3 License";
        if (wfLicBtn) {
          wfLicBtn.textContent = "Enable Demo Enterprise V3 License";
        }
        if (wfHint) {
          wfHint.textContent =
            "Currently running Apache-2.0 Community Core: Enterprise V3 extensions fail closed with HTTP 402. Toggle Enterprise V3 to unlock live GraphRAG & Automated Runbooks!";
        }
      }
    }

    const auditPill = byId("pill-audit-chain");
    const auditText = byId("pill-audit-chain-text");
    if (auditPill && auditText) {
      const count = Number(rt.audit_record_count || 0);
      const pending = Number(rt.active_workflows_pending_approval || 0);
      const pendingNote = pending > 0 ? " · " + pending + " Awaiting Approval" : "";
      if (rt.audit_chain_intact) {
        setPillClass(auditPill, "pill-emerald");
        auditText.textContent = "Audit Chain: Intact (" + count + " records)" + pendingNote;
      } else {
        setPillClass(auditPill, "pill-crimson");
        auditText.textContent = "Audit Chain: Integrity Alert (" + count + " records)";
      }
    }
  }

  function enterStandaloneFallbackMode() {
    state.standaloneMode = true;
    const banner = byId("standalone-fallback-banner");
    if (banner) {
      banner.hidden = false;
    }

    const envPill = byId("pill-environment");
    const envText = byId("pill-environment-text");
    if (envPill && envText) {
      setPillClass(envPill, "pill-amber");
      envText.textContent = "Environment: Standalone Admin Control Plane";
    }

    const storagePill = byId("pill-storage");
    const storageText = byId("pill-storage-text");
    if (storagePill && storageText) {
      setPillClass(storagePill, "pill-slate");
      storageText.textContent = "Data Plane: Direct Control-Plane Service";
    }

    const licBtn = byId("btn-license-toggle");
    const licText = byId("btn-license-toggle-text");
    if (licBtn && licText) {
      licBtn.disabled = true;
      setPillClass(licBtn, "pill-slate");
      licText.textContent = "Edition Toggle: Demo Workbench Only";
    }

    const resetBtn = byId("btn-reset-demo");
    if (resetBtn) {
      resetBtn.disabled = true;
    }

    const auditPill = byId("pill-audit-chain");
    const auditText = byId("pill-audit-chain-text");
    if (auditPill && auditText) {
      setPillClass(auditPill, "pill-sky");
      auditText.textContent = "Admin API: Ready (Authenticate in Step 6)";
    }

    ["arch-rings-container", "arch-realities-container", "arch-airgap-container"].forEach(
      function (id) {
        const el = byId(id);
        if (el) {
          el.hidden = true;
        }
      },
    );

    gotoStep(6);
    const drawer = byId("admin-control-plane-drawer");
    if (drawer) {
      drawer.open = true;
      drawer.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    showToast(
      "Standalone admin-control-plane mode detected (/v1/demo/overview 404). Opened Live IT Admin Control Plane.",
      "warn",
    );
  }

  /* -------------------------------------------------------------------------- */
  /* Navigation & Guided Walkthrough                                            */
  /* -------------------------------------------------------------------------- */

  function updateWalkthroughCueBar() {
    const bar = byId("walkthrough-cue-bar");
    if (!bar) {
      return;
    }
    bar.hidden = !state.walkthroughActive;
    if (!state.walkthroughActive) {
      return;
    }
    const cue = WALKTHROUGH_CUES[state.currentStep] || WALKTHROUGH_CUES[1];
    const stepCounter = byId("cue-step-counter");
    const budget = byId("cue-time-budget");
    const script = byId("cue-talking-point");
    if (stepCounter) {
      stepCounter.textContent =
        "8-MIN GUIDED WALKTHROUGH · STEP " + state.currentStep + " OF 6";
    }
    if (budget) {
      budget.textContent = cue.pace;
    }
    if (script) {
      script.textContent = cue.note;
    }
  }

  function gotoStep(stepNum) {
    const target = Math.max(1, Math.min(6, Number(stepNum) || 1));
    state.currentStep = target;

    for (let i = 1; i <= 6; i += 1) {
      const tab = byId("step-tab-" + i);
      const panel = byId("step-panel-" + i);
      if (tab) {
        tab.classList.toggle("is-active", i === target);
      }
      if (panel) {
        panel.hidden = i !== target;
      }
    }

    updateWalkthroughCueBar();

    if (!state.standaloneMode) {
      if (target === 3 && !state.securityEvidence) {
        void loadSecurityEvidence();
      } else if (target === 4 && !state.diligence) {
        void loadDiligenceCockpit();
      } else if (target === 5 && !state.currentPlan) {
        void recalculateOperatingPlan();
      } else if (target === 6 && !state.architecture) {
        void loadArchitectureView();
      }
    }
  }

  /* -------------------------------------------------------------------------- */
  /* Step 1: Deal & Platform Overview                                           */
  /* -------------------------------------------------------------------------- */

  function renderStatusBadge(status) {
    const norm = String(status || "").toUpperCase();
    if (norm === "WORKING_IN_DEMO") {
      return '<span class="badge badge-emerald">Working in this demo</span>';
    }
    if (norm === "SIMULATED_BY_TWIN") {
      return '<span class="badge badge-amber">Simulated by the twin</span>';
    }
    if (norm === "REQUIRES_CUSTOMER_INTEGRATION") {
      return '<span class="badge badge-sky">Requires customer integration</span>';
    }
    if (norm === "ENTERPRISE_EDITION") {
      return '<span class="badge badge-violet">Enterprise Edition</span>';
    }
    return '<span class="badge badge-slate">' + escapeHtml(status) + "</span>";
  }

  function renderOverview(overview) {
    state.overview = overview;
    updateHeaderFromRuntimeState(overview.runtime_state);

    const pos = overview.positioning || {};
    const headlineEl = byId("overview-headline");
    const subheadlineEl = byId("overview-subheadline");
    const honestyEl = byId("overview-honesty-text");
    if (headlineEl && pos.headline) {
      headlineEl.textContent = pos.headline;
    }
    if (subheadlineEl && pos.subheadline) {
      subheadlineEl.textContent = pos.subheadline;
    }
    if (honestyEl) {
      const storageNote =
        overview.runtime_state && overview.runtime_state.storage_disclosure
          ? " Active Data Plane: " + overview.runtime_state.storage_disclosure
          : "";
      honestyEl.textContent = String(pos.honesty_statement || "") + storageNote;
    }

    const t1 = byId("thesis-standalone");
    const t2 = byId("thesis-addon");
    const t3 = byId("thesis-services");
    if (t1) t1.textContent = String(pos.standalone_thesis || "");
    if (t2) t2.textContent = String(pos.strategic_addon_thesis || "");
    if (t3) t3.textContent = String(pos.services_foundation_thesis || "");

    const quadEl = byId("overview-quadrant-grid");
    if (quadEl) {
      const groups = Array.isArray(overview.capability_groups) ? overview.capability_groups : [];
      quadEl.innerHTML = groups
        .map(function (grp, idx) {
          const gTitle = grp.title || grp.group_title || grp.group_id || "Capability Quadrant";
          const gSummary = grp.summary ? '<p class="card-copy">' + escapeHtml(grp.summary) + "</p>" : "";
          const mods = Array.isArray(grp.modules) ? grp.modules : [];
          const modsHtml = mods
            .map(function (m) {
              const numLabel = "M" + String(m.module_number || "").padStart(2, "0");
              const isEnt = String(m.license_tier || "").toUpperCase().includes("ENTERPRISE");
              const licClass = isEnt ? "badge-violet" : "badge-slate";
              const tags = Array.isArray(m.capability_tags) ? m.capability_tags : [];
              const extraBadges = tags
                .filter(function (t) {
                  return t !== m.status_badge;
                })
                .map(function (t) {
                  return renderStatusBadge(t);
                })
                .join(" ");

              const entNote = m.enterprise_extension
                ? escapeHtml(m.enterprise_extension)
                : "100% Apache-2.0 Community Core (no commercial license gate)";

              return (
                '<div class="module-item">' +
                '<div class="module-top">' +
                '<div class="module-title-line">' +
                '<span class="module-num">' +
                escapeHtml(numLabel) +
                "</span>" +
                '<span class="module-name">' +
                escapeHtml(m.name) +
                "</span>" +
                "</div>" +
                renderStatusBadge(m.status_badge) +
                "</div>" +
                '<div class="module-meta-row">' +
                '<span class="badge ' +
                licClass +
                '">' +
                escapeHtml(m.license_tier) +
                "</span>" +
                "<code>" +
                escapeHtml(m.repo_path) +
                "</code>" +
                extraBadges +
                "</div>" +
                '<details class="module-details">' +
                "<summary>Inspect Live Demo vs. Twin Simulation vs. Customer VPC Scope</summary>" +
                '<div class="module-truth-grid">' +
                '<div class="truth-box"><strong style="color:var(--emerald)">Working in This Demo</strong>' +
                escapeHtml(m.working_in_demo) +
                "</div>" +
                '<div class="truth-box"><strong style="color:var(--amber)">Simulated by the Twin</strong>' +
                escapeHtml(m.simulated_by_twin) +
                "</div>" +
                '<div class="truth-box"><strong style="color:var(--sky)">Requires Customer Integration</strong>' +
                escapeHtml(m.customer_integration_required) +
                "</div>" +
                '<div class="truth-box"><strong style="color:var(--violet)">Enterprise V3 Boundary</strong>' +
                entNote +
                "</div>" +
                "</div>" +
                "</details>" +
                "</div>"
              );
            })
            .join("");

          return (
            '<section class="card quadrant-card">' +
            '<div class="quadrant-header">' +
            "<div>" +
            '<div class="card-kicker">QUADRANT 0' +
            (idx + 1) +
            "</div>" +
            '<h4 class="card-title" style="margin-bottom:2px">' +
            escapeHtml(gTitle) +
            "</h4>" +
            "</div>" +
            '<span class="badge badge-slate">' +
            mods.length +
            " Modules</span>" +
            "</div>" +
            gSummary +
            modsHtml +
            "</section>"
          );
        })
        .join("");
    }

    renderWorkflowPersonasAndScenarios(overview);
    renderPlannerProfileSelectors(overview.buyer_profiles || []);
  }

  /* -------------------------------------------------------------------------- */
  /* Step 2: Simulated Enterprise Workflow & Four-Eyes SoD Approval             */
  /* -------------------------------------------------------------------------- */

  function renderWorkflowPersonasAndScenarios(overview) {
    const personasEl = byId("workflow-personas-grid");
    if (personasEl) {
      const personas = Array.isArray(overview.personas) ? overview.personas : [];
      personasEl.innerHTML = personas
        .map(function (p) {
          const groups = Array.isArray(p.groups) ? p.groups : [];
          const clrUpper = String(p.clearance_label || "").toUpperCase();
          const clrClass = clrUpper.includes("TOP_SECRET")
            ? "badge-violet"
            : clrUpper.includes("CONFIDENTIAL")
              ? "badge-sky"
              : "badge-slate";
          return (
            '<div class="persona-card">' +
            '<div class="persona-header">' +
            "<div>" +
            '<div class="persona-name">' +
            escapeHtml(p.display_name) +
            "</div>" +
            '<div class="persona-role">' +
            escapeHtml(p.role_title) +
            " &middot; " +
            escapeHtml(p.department) +
            "</div>" +
            "</div>" +
            '<span class="badge ' +
            clrClass +
            '">' +
            escapeHtml(p.clearance_label) +
            "</span>" +
            "</div>" +
            '<div class="module-meta-row">' +
            '<span class="tag-chip">PO Ceiling: <strong>' +
            escapeHtml(formatUsd(p.po_approval_limit_usd)) +
            "</strong></span>" +
            groups
              .map(function (g) {
                return '<span class="tag-chip">' + escapeHtml(g) + "</span>";
              })
              .join("") +
            "</div>" +
            "</div>"
          );
        })
        .join("");
    }

    const scenariosEl = byId("workflow-scenarios-grid");
    if (scenariosEl) {
      const scenarios = Array.isArray(overview.scenarios) ? overview.scenarios : [];
      scenariosEl.innerHTML = scenarios
        .map(function (sc) {
          const outcomeUpper = String(sc.outcome_type || "").toUpperCase();
          const outClass = outcomeUpper.includes("SUCCESS")
            ? "badge-emerald"
            : outcomeUpper.includes("APPROVAL")
              ? "badge-amber"
              : "badge-crimson";
          const isSelected =
            state.lastWorkflowRun && state.lastWorkflowRun.scenario_id === sc.scenario_id;
          return (
            '<article class="card scenario-card' +
            (isSelected ? " is-selected" : "") +
            '">' +
            "<div>" +
            '<div class="module-top" style="margin-bottom:8px">' +
            '<span class="badge ' +
            outClass +
            '">' +
            escapeHtml(sc.outcome_type) +
            "</span>" +
            "<code>" +
            escapeHtml(sc.default_persona) +
            "</code>" +
            "</div>" +
            '<h4 class="card-title">' +
            escapeHtml(sc.title) +
            "</h4>" +
            '<p class="card-copy">' +
            escapeHtml(sc.summary) +
            "</p>" +
            "</div>" +
            '<button type="button" class="btn btn-primary" data-action="run-scenario" data-scenario-id="' +
            escapeHtml(sc.scenario_id) +
            '">' +
            "&#9654; Run Live Scenario" +
            "</button>" +
            "</article>"
          );
        })
        .join("");
    }
  }

  function renderExecutionModeBadge(mode) {
    const m = String(mode || "").toUpperCase();
    if (m === "REAL_DEMO_EXECUTION") {
      return '<span class="badge badge-emerald">REAL_DEMO_EXECUTION</span>';
    }
    if (m === "SIMULATED_BY_TWIN") {
      return '<span class="badge badge-amber">SIMULATED_BY_TWIN</span>';
    }
    if (m === "ENTERPRISE_EDITION_GATED") {
      return '<span class="badge badge-violet">ENTERPRISE_EDITION_GATED</span>';
    }
    return '<span class="badge badge-slate">' + escapeHtml(mode) + "</span>";
  }

  function renderStepStatusBadge(status) {
    const s = String(status || "").toUpperCase();
    if (s === "ALLOW" || s === "FALLBACK_RECOVERED" || s === "COMPLETED") {
      return { badge: '<span class="badge badge-emerald">' + escapeHtml(status) + "</span>", cls: "step-ok" };
    }
    if (s === "ESCALATED" || s.includes("AWAITING")) {
      return { badge: '<span class="badge badge-amber">' + escapeHtml(status) + "</span>", cls: "step-warn" };
    }
    if (s === "DENY" || s.includes("BLOCK")) {
      return { badge: '<span class="badge badge-crimson">' + escapeHtml(status) + "</span>", cls: "step-deny" };
    }
    return { badge: '<span class="badge badge-sky">' + escapeHtml(status) + "</span>", cls: "" };
  }

  function renderWorkflowRunResult(runData) {
    state.lastWorkflowRun = runData;
    if (state.overview) {
      renderWorkflowPersonasAndScenarios(state.overview);
    }

    const outEl = byId("workflow-execution-output");
    if (!outEl) {
      return;
    }

    const steps = Array.isArray(runData.steps) ? runData.steps : [];
    const totalMs = steps.reduce(function (acc, st) {
      return acc + (Number(st.duration_ms) || 0);
    }, 0);

    const outcome = String(runData.overall_outcome || "");
    const outcomeBadge = outcome.includes("APPROVAL")
      ? '<span class="badge badge-amber">' + escapeHtml(outcome) + "</span>"
      : outcome.includes("BLOCK") || outcome.includes("DENIED")
        ? '<span class="badge badge-crimson">' + escapeHtml(outcome) + "</span>"
        : '<span class="badge badge-emerald">' + escapeHtml(outcome) + "</span>";

    const pendingWfId = runData.pending_workflow_id;
    const approvalBoxHtml = pendingWfId
      ? '<div class="approval-gate-box" id="live-approval-box">' +
        "<div>" +
        '<div class="alert-title" style="color:var(--amber)">Durable Human Approval Gate Paused &mdash; Workflow <code>' +
        escapeHtml(pendingWfId) +
        "</code></div>" +
        '<p class="alert-body">' +
        "Priya Nair's $75,000 SAP Purchase Order exceeds her $50,000 autonomous ceiling. Exercise live Four-Eyes Segregation-of-Duties (SoD) enforcement below:" +
        "</p>" +
        "</div>" +
        '<div class="approval-btn-row">' +
        '<button type="button" class="btn btn-amber" data-action="decide-workflow" data-workflow-id="' +
        escapeHtml(pendingWfId) +
        '" data-persona="priya.nair" data-decision="approve">' +
        "Attempt Self-Approve as Priya Nair (Requester)" +
        "</button>" +
        '<button type="button" class="btn btn-emerald" data-action="decide-workflow" data-workflow-id="' +
        escapeHtml(pendingWfId) +
        '" data-persona="elena.vance" data-decision="approve">' +
        "Approve as Elena Vance (Independent MD)" +
        "</button>" +
        '<button type="button" class="btn btn-ghost-danger btn-sm" data-action="decide-workflow" data-workflow-id="' +
        escapeHtml(pendingWfId) +
        '" data-persona="elena.vance" data-decision="reject">' +
        "Reject PO as Elena Vance" +
        "</button>" +
        "</div>" +
        '<div id="workflow-approval-result"></div>' +
        "</div>"
      : "";

    const tok = runData.delegated_token_preview;
    const tokCardHtml = tok
      ? '<div class="card subcard">' +
        '<h4 class="subcard-title">Decoded RFC 8693 <code>at+jwt</code> Agent Token</h4>' +
        '<dl class="kv-list">' +
        "<dt>Subject (sub)</dt><dd><code>" +
        escapeHtml(tok.sub) +
        "</code></dd>" +
        "<dt>Actor SPIFFE ID</dt><dd><code>" +
        escapeHtml(tok.actor_spiffe_id) +
        "</code></dd>" +
        "<dt>Effective Clearance</dt><dd><span class=\"badge badge-sky\">" +
        escapeHtml(tok.effective_clearance) +
        "</span></dd>" +
        "<dt>Attenuated Scopes</dt><dd>" +
        (Array.isArray(tok.scopes)
          ? tok.scopes
              .map(function (s) {
                return "<code>" + escapeHtml(s) + "</code> ";
              })
              .join("")
          : "") +
        "</dd>" +
        "<dt>JTI / Max TTL</dt><dd><code>" +
        escapeHtml(tok.jti) +
        "</code> (" +
        escapeHtml(tok.ttl_seconds) +
        "s)</dd>" +
        "</dl>" +
        "</div>"
      : "";

    const receipt = runData.audit_receipt || {};
    const receiptCardHtml =
      '<div class="card subcard">' +
      '<h4 class="subcard-title">Cryptographic Audit Ledger &amp; WORM Receipt</h4>' +
      '<dl class="kv-list">' +
      "<dt>Hash Chain Intact</dt><dd>" +
      (receipt.chain_intact
        ? '<span class="badge badge-emerald">VERIFIED TRUE (' +
          escapeHtml(receipt.total_records) +
          " records)</span>"
        : '<span class="badge badge-crimson">FAILED</span>') +
      "</dd>" +
      "<dt>Chain Tip SHA-256</dt><dd><code>" +
      escapeHtml(receipt.chain_tip_sha256) +
      "</code></dd>" +
      "<dt>Signed WORM JWS</dt><dd><code>" +
      escapeHtml(receipt.worm_jws_preview) +
      "</code></dd>" +
      "</dl>" +
      "</div>";

    const stepsHtml = steps
      .map(function (st) {
        const stMeta = renderStepStatusBadge(st.status);
        const rowClass =
          st.execution_mode === "ENTERPRISE_EDITION_GATED" ? "step-ent" : stMeta.cls;
        const jsonEv = JSON.stringify(st.evidence || {}, null, 2);
        return (
          '<div class="timeline-step ' +
          rowClass +
          '">' +
          '<div class="timeline-top">' +
          '<div class="module-title-line">' +
          '<span class="module-num">STEP ' +
          escapeHtml(st.step_number) +
          "</span>" +
          '<strong style="color:var(--text-bright)">' +
          escapeHtml(st.stage_name) +
          "</strong>" +
          "<code>" +
          escapeHtml(st.module_ref) +
          "</code>" +
          "</div>" +
          '<div class="module-title-line">' +
          renderExecutionModeBadge(st.execution_mode) +
          stMeta.badge +
          '<span class="tag-chip mono">' +
          escapeHtml(st.duration_ms) +
          " ms</span>" +
          "</div>" +
          "</div>" +
          '<p class="timeline-summary">' +
          escapeHtml(st.summary) +
          "</p>" +
          '<details class="evidence-details">' +
          "<summary>Inspect Structured Step Evidence (JSON)</summary>" +
          '<pre class="code-output">' +
          escapeHtml(jsonEv) +
          "</pre>" +
          "</details>" +
          "</div>"
        );
      })
      .join("");

    outEl.innerHTML =
      '<div class="card">' +
      '<div class="panel-nav-header" style="margin-bottom:14px">' +
      "<div>" +
      '<span class="eyebrow">LIVE WORKFLOW EXECUTION RECEIPT</span>' +
      '<h3 class="card-title" style="font-size:18px;margin-bottom:4px">' +
      escapeHtml(runData.title) +
      "</h3>" +
      '<span class="muted-text">Executed ' +
      steps.length +
      " stages in " +
      escapeHtml(totalMs.toFixed(2)) +
      " ms total in-process runtime</span>" +
      "</div>" +
      outcomeBadge +
      "</div>" +
      approvalBoxHtml +
      '<div class="meta-two-col" style="margin-top:12px">' +
      tokCardHtml +
      receiptCardHtml +
      "</div>" +
      '<h4 class="subsection-title" style="margin-top:16px;margin-bottom:10px">Stage-by-Stage Execution Timeline</h4>' +
      '<div class="timeline-list">' +
      stepsHtml +
      "</div>" +
      "</div>";
  }

  async function runScenario(scenarioId) {
    const outEl = byId("workflow-execution-output");
    if (outEl) {
      outEl.innerHTML =
        '<div class="card muted-placeholder">Executing scenario <code>' +
        escapeHtml(scenarioId) +
        "</code> across live domain services&hellip;</div>";
    }
    const res = await fetchJson("/v1/demo/workflows/run", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    if (!res.ok) {
      showToast("Scenario run failed (HTTP " + res.status + ")", "err");
      if (outEl) {
        outEl.innerHTML =
          '<div class="alert-banner alert-crimson"><div class="alert-title">Workflow Execution Failed</div><pre class="code-output">' +
          escapeHtml(JSON.stringify(res.data, null, 2)) +
          "</pre></div>";
      }
      return;
    }
    renderWorkflowRunResult(res.data);
    await refreshOverviewSilently();
    showToast("Completed scenario: " + String(res.data.overall_outcome || "OK"), "ok");
  }

  async function decideWorkflow(workflowId, approverPersona, decision) {
    const resultSlot = byId("workflow-approval-result");
    const res = await fetchJson("/v1/demo/workflows/approve", {
      method: "POST",
      body: JSON.stringify({
        workflow_id: workflowId,
        approver_persona: approverPersona,
        action: decision,
      }),
    });

    const payload = res.data || {};
    const applied = Boolean(res.ok && payload.decision_applied);

    if (resultSlot) {
      if (!applied) {
        const reason =
          payload.reason ||
          payload.error ||
          "Four-Eyes Segregation-of-Duties blocked requester self-approval.";
        resultSlot.innerHTML =
          '<div class="alert-banner alert-crimson" style="margin-top:4px">' +
          '<div class="alert-title">Four-Eyes Segregation-of-Duties (SoD) Blocked Self-Approval (' +
          escapeHtml(payload.status || "DENIED") +
          ")</div>" +
          '<p class="alert-body">' +
          escapeHtml(reason) +
          " &mdash; Audit Chain Intact: <code>" +
          escapeHtml(String(payload.audit_chain_intact !== false)) +
          "</code>. Now click <strong>Approve as Elena Vance (Independent MD)</strong> above to complete quorum." +
          "</p>" +
          "</div>";
        showToast("Blocked self-approval by " + approverPersona + " (Four-Eyes SoD)", "warn");
      } else {
        const poBadge = payload.sap_po_number
          ? ' &middot; Committed SAP PO: <code>' + escapeHtml(payload.sap_po_number) + "</code>"
          : "";
        resultSlot.innerHTML =
          '<div class="alert-banner alert-emerald" style="margin-top:4px">' +
          '<div class="alert-title">Independent Executive Decision Applied (' +
          escapeHtml(payload.status) +
          ")</div>" +
          '<p class="alert-body">' +
          escapeHtml(payload.reason) +
          poBadge +
          " &middot; Audit Chain Intact: <code>" +
          escapeHtml(String(payload.audit_chain_intact)) +
          "</code></p>" +
          "</div>";
        const buttons = document.querySelectorAll(
          '[data-action="decide-workflow"][data-workflow-id="' + CSS.escape(workflowId) + '"]',
        );
        buttons.forEach(function (b) {
          b.disabled = true;
        });
        showToast(
          payload.sap_po_number
            ? "Approved by " + approverPersona + " — SAP PO " + payload.sap_po_number + " committed!"
            : "Workflow decision recorded (" + payload.status + ")",
          "ok",
        );
      }
    }
    await refreshOverviewSilently();
  }

  /* -------------------------------------------------------------------------- */
  /* Step 3: Security & Governance Evidence                                     */
  /* -------------------------------------------------------------------------- */

  function renderListOrText(value) {
    if (Array.isArray(value)) {
      return (
        '<ul class="clean-list">' +
        value
          .map(function (v) {
            return "<li>" + escapeHtml(v) + "</li>";
          })
          .join("") +
        "</ul>"
      );
    }
    return "<div>" + escapeHtml(value) + "</div>";
  }

  async function loadSecurityEvidence() {
    const grid = byId("security-controls-grid");
    const res = await fetchJson("/v1/demo/security-evidence");
    if (!res.ok) {
      if (grid) {
        grid.innerHTML =
          '<div class="alert-banner alert-crimson">Failed to load security evidence (HTTP ' +
          res.status +
          ")</div>";
      }
      return;
    }
    state.securityEvidence = res.data;
    if (res.data.runtime_state) {
      updateHeaderFromRuntimeState(res.data.runtime_state);
    }
    const discEl = byId("security-disclaimer-text");
    if (discEl && res.data.certification_disclaimer) {
      discEl.textContent = res.data.certification_disclaimer;
    }
    if (grid) {
      const controls = Array.isArray(res.data.controls) ? res.data.controls : [];
      grid.innerHTML = controls
        .map(function (c) {
          const locs = Array.isArray(c.repo_locations) ? c.repo_locations : [c.repo_locations];
          return (
            '<article class="card control-card">' +
            '<div class="module-top">' +
            '<span class="badge badge-sky">' +
            escapeHtml(c.control_id) +
            "</span>" +
            '<span class="badge badge-slate">Code + Test Evidenced</span>' +
            "</div>" +
            '<h3 class="card-title" style="margin-bottom:2px">' +
            escapeHtml(c.domain) +
            "</h3>" +
            '<p class="card-copy">' +
            escapeHtml(c.what_it_does) +
            "</p>" +
            '<div class="module-meta-row">' +
            locs
              .filter(Boolean)
              .map(function (loc) {
                return "<code>" + escapeHtml(loc) + "</code>";
              })
              .join(" ") +
            "</div>" +
            '<div class="evidence-split">' +
            '<div class="evidence-box-proven">' +
            '<strong style="color:var(--emerald);display:block;font-size:11px;text-transform:uppercase;margin-bottom:3px">What This Demo &amp; Repo Prove</strong>' +
            renderListOrText(c.proven_in_this_demo) +
            "</div>" +
            '<div class="evidence-box-depends">' +
            '<strong style="color:var(--amber);display:block;font-size:11px;text-transform:uppercase;margin-bottom:3px">Depends on Customer VPC / Infra / External Audit</strong>' +
            renderListOrText(c.depends_on_customer_or_audit) +
            "</div>" +
            "</div>" +
            "</article>"
          );
        })
        .join("");
    }
  }

  /* -------------------------------------------------------------------------- */
  /* Step 4: Buyer Diligence Cockpit & Editable Risk Register                   */
  /* -------------------------------------------------------------------------- */

  function renderEvidenceStatusBadge(status) {
    const s = String(status || "").toUpperCase();
    if (s === "NOT_ESTABLISHED_IN_DEMO") {
      return '<span class="badge badge-amber">NOT_ESTABLISHED_IN_DEMO</span>';
    }
    if (s.includes("SIMULATED")) {
      return '<span class="badge badge-sky">' + escapeHtml(status) + "</span>";
    }
    if (s.includes("VERIFIED") || s.includes("PROVEN")) {
      return '<span class="badge badge-emerald">' + escapeHtml(status) + "</span>";
    }
    return '<span class="badge badge-slate">' + escapeHtml(status) + "</span>";
  }

  function renderDiligenceKpis() {
    const strip = byId("diligence-kpi-strip");
    if (!strip || !state.diligence) {
      return;
    }
    const sections = state.diligence.sections || [];
    let totalItems = 0;
    let notEstablished = 0;
    sections.forEach(function (sec) {
      (sec.items || []).forEach(function (it) {
        totalItems += 1;
        if (it.evidence_status === "NOT_ESTABLISHED_IN_DEMO") {
          notEstablished += 1;
        }
      });
    });

    let p0Count = 0;
    let openCount = 0;
    let validatedCount = 0;
    state.editableRisks.forEach(function (r) {
      if (r.priority === "P0") p0Count += 1;
      if (r.status === "VALIDATED") {
        validatedCount += 1;
      } else if (
        r.status === "OPEN_DILIGENCE_QUESTION" ||
        r.status === "NOT_ESTABLISHED_IN_DEMO"
      ) {
        openCount += 1;
      }
    });

    strip.innerHTML =
      '<div class="kpi-card"><div class="kpi-label">Evidence Items Assessed</div><div class="kpi-value">' +
      totalItems +
      "</div></div>" +
      '<div class="kpi-card kpi-amber"><div class="kpi-label">Not Established in Demo</div><div class="kpi-value">' +
      notEstablished +
      "</div></div>" +
      '<div class="kpi-card kpi-amber"><div class="kpi-label">Open / Unestablished Risks</div><div class="kpi-value">' +
      openCount +
      " (" +
      p0Count +
      " P0)</div></div>" +
      '<div class="kpi-card"><div class="kpi-label">Validated / Mitigated</div><div class="kpi-value" style="color:var(--emerald)">' +
      validatedCount +
      " / " +
      state.editableRisks.length +
      "</div></div>";
  }

  function renderDiligenceSections() {
    if (!state.diligence) {
      return;
    }
    const subtabsEl = byId("diligence-subtabs");
    const container = byId("diligence-sections-container");
    const sections = state.diligence.sections || [];

    if (subtabsEl) {
      const allBtn =
        '<button type="button" class="subtab-btn' +
        (state.activeDiligenceSection === "ALL" ? " is-active" : "") +
        '" data-action="select-diligence-tab" data-section-id="ALL">All 5 Workstreams</button>';
      const secBtns = sections
        .map(function (sec) {
          const active = state.activeDiligenceSection === sec.section_id;
          return (
            '<button type="button" class="subtab-btn' +
            (active ? " is-active" : "") +
            '" data-action="select-diligence-tab" data-section-id="' +
            escapeHtml(sec.section_id) +
            '">' +
            escapeHtml(sec.title) +
            "</button>"
          );
        })
        .join("");
      subtabsEl.innerHTML = allBtn + secBtns;
    }

    if (container) {
      const visible =
        state.activeDiligenceSection === "ALL"
          ? sections
          : sections.filter(function (s) {
              return s.section_id === state.activeDiligenceSection;
            });

      container.innerHTML = visible
        .map(function (sec) {
          const itemsHtml = (sec.items || [])
            .map(function (it) {
              const isNotEst = it.evidence_status === "NOT_ESTABLISHED_IN_DEMO";
              return (
                '<div class="diligence-item-row' +
                (isNotEst ? " is-not-established" : "") +
                '">' +
                '<div class="module-top">' +
                '<strong style="color:var(--text-bright)">' +
                escapeHtml(it.label) +
                "</strong>" +
                renderEvidenceStatusBadge(it.evidence_status) +
                "</div>" +
                '<p class="card-copy" style="margin:5px 0">' +
                escapeHtml(it.detail) +
                "</p>" +
                "<div><span class=\"muted-text\" style=\"font-size:11.5px\">Artifact Ref: </span><code>" +
                escapeHtml(it.artifact_ref) +
                "</code></div>" +
                "</div>"
              );
            })
            .join("");

          return (
            '<div class="card" style="margin-bottom:12px">' +
            '<h3 class="card-title">' +
            escapeHtml(sec.title) +
            "</h3>" +
            itemsHtml +
            "</div>"
          );
        })
        .join("");
    }
  }

  function renderBenchmarksAndFinOps() {
    if (!state.diligence) {
      return;
    }
    const benchEl = byId("diligence-benchmarks-container");
    if (benchEl && state.diligence.benchmarks) {
      const b = state.diligence.benchmarks;
      const rows = Array.isArray(b.rows) ? b.rows : [];
      benchEl.innerHTML =
        '<h3 class="card-title">Empirical Single-Host Microbenchmarks</h3>' +
        '<div class="alert-banner alert-amber" style="margin-bottom:10px">' +
        '<div class="alert-title">Benchmark Scope Disclaimer</div>' +
        '<p class="alert-body">' +
        escapeHtml(b.environment_disclaimer) +
        "</p></div>" +
        '<div class="table-scroll"><table class="data-table">' +
        "<thead><tr><th>Workload</th><th>Iters / Conc</th><th>p50 (ms)</th><th>p95 (ms)</th><th>p99 (ms)</th><th>Ops/sec</th></tr></thead>" +
        "<tbody>" +
        rows
          .map(function (r) {
            const wName = r.workload || r.name || "workload";
            const conc = r.concurrency !== undefined ? r.concurrency : r.workers || 1;
            const ops = r.ops_per_sec !== undefined ? r.ops_per_sec : r.throughput_ops_sec || 0;
            return (
              "<tr>" +
              "<td><code>" +
              escapeHtml(wName) +
              "</code></td>" +
              '<td class="mono">' +
              escapeHtml(r.iterations) +
              " / " +
              escapeHtml(conc) +
              "</td>" +
              '<td class="mono">' +
              escapeHtml(r.p50_ms) +
              "</td>" +
              '<td class="mono">' +
              escapeHtml(r.p95_ms) +
              "</td>" +
              '<td class="mono">' +
              escapeHtml(r.p99_ms) +
              "</td>" +
              '<td class="mono">' +
              escapeHtml(formatNumber(ops)) +
              "</td>" +
              "</tr>"
            );
          })
          .join("") +
        "</tbody></table></div>";
    }

    const finEl = byId("diligence-finops-container");
    if (finEl && state.diligence.finops_illustrative) {
      const f = state.diligence.finops_illustrative;
      const depts = Array.isArray(f.departments) ? f.departments : [];
      finEl.innerHTML =
        '<h3 class="card-title">Tenant Cost-Center Telemetry Attribution</h3>' +
        '<div class="alert-banner alert-amber" style="margin-bottom:10px">' +
        '<div class="alert-title">Illustrative Formula Over Synthetic Telemetry &mdash; Not Audited Customer ROI</div>' +
        '<p class="alert-body">' +
        escapeHtml(f.disclaimer) +
        "</p></div>" +
        '<div class="table-scroll"><table class="data-table">' +
        "<thead><tr><th>Cost Center</th><th>Events / Resolved</th><th>Tokens</th><th>Synthetic Spend</th><th>Est. Hours</th><th>Illustrative Net Value</th></tr></thead>" +
        "<tbody>" +
        depts
          .map(function (d) {
            return (
              "<tr>" +
              "<td><strong>" +
              escapeHtml(d.cost_center || d.department || "DEPT") +
              "</strong></td>" +
              '<td class="mono">' +
              escapeHtml(d.total_events) +
              " / " +
              escapeHtml(d.verified_resolutions) +
              "</td>" +
              '<td class="mono">' +
              escapeHtml(formatNumber(d.total_tokens)) +
              "</td>" +
              '<td class="mono">$' +
              escapeHtml(Number(d.total_ai_spend_usd || 0).toFixed(4)) +
              "</td>" +
              '<td class="mono">' +
              escapeHtml(d.net_hours_saved) +
              "h</td>" +
              '<td class="mono">' +
              escapeHtml(formatUsd(d.net_roi_usd)) +
              "</td>" +
              "</tr>"
            );
          })
          .join("") +
        "</tbody></table></div>";
    }
  }

  function renderRisksTable() {
    const tbody = byId("diligence-risks-tbody");
    if (!tbody) {
      return;
    }
    const priorities = ["P0", "P1", "P2"];
    const statuses = [
      "NOT_ESTABLISHED_IN_DEMO",
      "OPEN_DILIGENCE_QUESTION",
      "MITIGATED_IN_DESIGN",
      "VALIDATED",
    ];

    tbody.innerHTML = state.editableRisks
      .map(function (r, idx) {
        const isAmber =
          r.status === "NOT_ESTABLISHED_IN_DEMO" || r.status === "OPEN_DILIGENCE_QUESTION";
        const prioOpts = priorities
          .map(function (p) {
            return (
              '<option value="' +
              p +
              '"' +
              (r.priority === p ? " selected" : "") +
              ">" +
              p +
              "</option>"
            );
          })
          .join("");
        const statusOpts = statuses
          .map(function (st) {
            return (
              '<option value="' +
              st +
              '"' +
              (r.status === st ? " selected" : "") +
              ">" +
              st +
              "</option>"
            );
          })
          .join("");

        return (
          '<tr class="' +
          (isAmber ? "risk-row-amber" : "") +
          '">' +
          "<td><code>" +
          escapeHtml(r.risk_id) +
          '</code><div class="muted-text" style="font-size:11px;margin-top:3px">' +
          escapeHtml(r.category) +
          "</div></td>" +
          "<td><strong>" +
          escapeHtml(r.title) +
          "</strong></td>" +
          '<td><input type="text" data-risk-index="' +
          idx +
          '" data-risk-field="owner" value="' +
          escapeHtml(r.owner) +
          '" aria-label="Owner for ' +
          escapeHtml(r.risk_id) +
          '" /></td>' +
          '<td><select data-risk-index="' +
          idx +
          '" data-risk-field="priority" aria-label="Priority for ' +
          escapeHtml(r.risk_id) +
          '">' +
          prioOpts +
          "</select></td>" +
          '<td><input type="text" data-risk-index="' +
          idx +
          '" data-risk-field="evidence_required" value="' +
          escapeHtml(r.evidence_required) +
          '" aria-label="Evidence required for ' +
          escapeHtml(r.risk_id) +
          '" /></td>' +
          '<td><select data-risk-index="' +
          idx +
          '" data-risk-field="status" aria-label="Status for ' +
          escapeHtml(r.risk_id) +
          '">' +
          statusOpts +
          "</select></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  async function loadDiligenceCockpit() {
    const res = await fetchJson("/v1/demo/diligence");
    if (!res.ok) {
      showToast("Failed to load diligence cockpit (HTTP " + res.status + ")", "err");
      return;
    }
    state.diligence = res.data;
    state.editableRisks = Array.isArray(res.data.risks_and_questions)
      ? res.data.risks_and_questions.map(function (r) {
          return Object.assign({}, r);
        })
      : [];
    renderDiligenceKpis();
    renderDiligenceSections();
    renderBenchmarksAndFinOps();
    renderRisksTable();
  }

  async function saveDiligenceRisks() {
    const res = await fetchJson("/v1/demo/diligence/risks", {
      method: "PUT",
      body: JSON.stringify({ risks: state.editableRisks }),
    });
    if (!res.ok) {
      showToast("Failed to save risk register (HTTP " + res.status + ")", "err");
      return;
    }
    state.editableRisks = Array.isArray(res.data.risks_and_questions)
      ? res.data.risks_and_questions.map(function (r) {
          return Object.assign({}, r);
        })
      : state.editableRisks;
    renderDiligenceKpis();
    renderRisksTable();
    showToast("Saved " + state.editableRisks.length + " diligence items to workbench.", "ok");
  }

  function buildDiligenceMarkdownClientSide() {
    const lines = [
      "# Aegis Enterprise AI — Buyer Technical & Commercial Diligence Register",
      "",
      "## 1. Evidence Workstreams",
      "",
    ];
    if (state.diligence && Array.isArray(state.diligence.sections)) {
      state.diligence.sections.forEach(function (sec) {
        lines.push("### " + sec.title);
        (sec.items || []).forEach(function (it) {
          lines.push(
            "- **[" +
              it.evidence_status +
              "] " +
              it.label +
              ":** " +
              it.detail +
              " (`" +
              it.artifact_ref +
              "`)",
          );
        });
        lines.push("");
      });
    }
    lines.push("## 2. Editable Risks & Open Diligence Questions");
    lines.push("");
    lines.push("| ID | Priority | Category | Title | Owner | Status | Evidence Required |");
    lines.push("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
    state.editableRisks.forEach(function (r) {
      const clean = function (s) {
        return String(s || "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
      };
      lines.push(
        "| `" +
          clean(r.risk_id) +
          "` | **" +
          clean(r.priority) +
          "** | " +
          clean(r.category) +
          " | " +
          clean(r.title) +
          " | " +
          clean(r.owner) +
          " | `" +
          clean(r.status) +
          "` | " +
          clean(r.evidence_required) +
          " |",
      );
    });
    return lines.join("\n");
  }

  /* -------------------------------------------------------------------------- */
  /* Step 5: Operating-Value & Services Opportunity Planner                     */
  /* -------------------------------------------------------------------------- */

  function renderPlannerProfileSelectors(profiles) {
    const fallbackProfiles =
      profiles && profiles.length > 0
        ? profiles
        : [
            {
              profile_id: "cybersecurity_identity",
              title: "Cybersecurity, IAM & Zero-Trust Platform Bolt-On",
              ideal_acquirer_or_partner: "IAM / Zero-Trust Vendor",
              headline_play: "Extend human SSO/PAM governance to non-human AI agents.",
            },
            {
              profile_id: "cloud_platform",
              title: "Cloud, Sovereign Enclave & Air-Gap Platform",
              ideal_acquirer_or_partner: "Cloud / Sovereign Hosting Provider",
              headline_play: "Deliver turnkey private-VPC and Zarf air-gapped AI enclaves.",
            },
            {
              profile_id: "data_mainframe",
              title: "Legacy Data & Mainframe Modernization Platform",
              ideal_acquirer_or_partner: "Data / Mainframe Modernization Vendor",
              headline_play: "Unlock COBOL, DB2 & scanned records inside FORCE RLS RAG.",
            },
            {
              profile_id: "enterprise_integrator",
              title: "Enterprise Systems Integrator & ERP Practice",
              ideal_acquirer_or_partner: "SAP / Oracle Systems Integrator",
              headline_play: "Package governed 6-week SAP/Oracle copilot pilots.",
            },
            {
              profile_id: "ai_managed_services",
              title: "Managed AI SRE, Evaluation & FinOps Practice",
              ideal_acquirer_or_partner: "MSP / MSSP / FinOps Provider",
              headline_play: "Recurring Day-2 retainers around shadow gating & FinOps.",
            },
          ];

    const cardsEl = byId("planner-profile-cards");
    const selectEl = byId("planner-profile-select");

    if (selectEl) {
      selectEl.innerHTML = fallbackProfiles
        .map(function (p) {
          return (
            '<option value="' +
            escapeHtml(p.profile_id) +
            '"' +
            (p.profile_id === state.selectedBuyerProfile ? " selected" : "") +
            ">" +
            escapeHtml(p.title) +
            "</option>"
          );
        })
        .join("");
    }

    if (cardsEl) {
      cardsEl.innerHTML = fallbackProfiles
        .map(function (p) {
          const selected = p.profile_id === state.selectedBuyerProfile;
          return (
            '<button type="button" class="profile-card' +
            (selected ? " is-selected" : "") +
            '" data-action="select-buyer-profile" data-profile-id="' +
            escapeHtml(p.profile_id) +
            '">' +
            '<div class="card-kicker">' +
            escapeHtml(p.ideal_acquirer_or_partner) +
            "</div>" +
            '<div style="font-weight:700;color:var(--text-bright);font-size:13px;margin-bottom:4px">' +
            escapeHtml(p.title) +
            "</div>" +
            '<div class="muted-text" style="font-size:12px">' +
            escapeHtml(p.headline_play) +
            "</div>" +
            "</button>"
          );
        })
        .join("");
    }
  }

  function clampInt(val, min, max, fallback) {
    const parsed = parseInt(String(val), 10);
    if (!Number.isFinite(parsed)) {
      return fallback;
    }
    return Math.max(min, Math.min(max, parsed));
  }

  function formatPlannerItem(entry) {
    if (typeof entry === "string") {
      return escapeHtml(entry);
    }
    if (entry && typeof entry === "object") {
      const title = entry.name || entry.title || entry.module_id || entry.package_name || "";
      const code = entry.module_id ? " <code>" + escapeHtml(entry.module_id) + "</code>" : "";
      const body =
        entry.role_in_offering ||
        entry.scope_summary ||
        entry.summary ||
        entry.rationale ||
        "";
      return "<strong>" + escapeHtml(title) + "</strong>" + code + (body ? " &mdash; " + escapeHtml(body) : "");
    }
    return "";
  }

  function renderOperatingPlan(plan) {
    state.currentPlan = plan;
    const outEl = byId("planner-output-container");
    if (!outEl) {
      return;
    }

    const sum = plan.illustrative_summary || {};
    const pilotFee =
      sum.illustrative_pilot_fee_per_client_usd !== undefined
        ? sum.illustrative_pilot_fee_per_client_usd
        : sum.illustrative_pilot_fee_usd || 0;
    const fullLifecycle = sum.illustrative_full_lifecycle_per_client_usd || 0;
    const annualBook = sum.illustrative_annual_pilot_book_usd || 0;
    const pilotDays = sum.illustrative_pilot_person_days || 0;

    const pkgs = Array.isArray(plan.service_packages) ? plan.service_packages : [];
    const pkgsHtml = pkgs
      .map(function (pkg, idx) {
        const stg = pkg.stage || "Stage " + (idx + 1);
        const pName = pkg.package_name || pkg.name || pkg.title || stg;
        const days = pkg.illustrative_effort_person_days;
        const fee =
          pkg.illustrative_service_fee_usd !== undefined
            ? pkg.illustrative_service_fee_usd
            : pkg.illustrative_fee_usd;
        const scope = pkg.scope_summary || pkg.summary || pkg.scope || "";
        const basis = pkg.formula_basis || pkg.pricing_note || "";
        return (
          '<div class="card subcard">' +
          '<div class="card-kicker">' +
          escapeHtml("0" + (idx + 1) + " · " + stg) +
          "</div>" +
          '<h4 class="card-title" style="font-size:14px">' +
          escapeHtml(pName) +
          "</h4>" +
          (fee !== undefined
            ? '<div style="font-size:17px;font-weight:800;color:var(--sky);margin-bottom:4px">' +
              escapeHtml(formatUsd(fee)) +
              (days ? ' <span class="muted-text" style="font-size:11.5px;font-weight:500">(' + escapeHtml(days) + " person-days)</span>" : "") +
              "</div>"
            : "") +
          '<p class="card-copy" style="font-size:12.5px">' +
          escapeHtml(scope) +
          "</p>" +
          (basis
            ? '<div class="muted-text mono" style="font-size:11px;margin-top:6px">Basis: ' +
              escapeHtml(basis) +
              "</div>"
            : "") +
          "</div>"
        );
      })
      .join("");

    const p30 = (plan.plan_30_60_90 && plan.plan_30_60_90.days_1_to_30) || [];
    const p60 = (plan.plan_30_60_90 && plan.plan_30_60_90.days_31_to_60) || [];
    const p90 = (plan.plan_30_60_90 && plan.plan_30_60_90.days_61_to_90) || [];

    const renderBulletList = function (arr) {
      return (
        '<ul class="clean-list">' +
        (Array.isArray(arr) ? arr : [])
          .map(function (item) {
            return "<li>" + formatPlannerItem(item) + "</li>";
          })
          .join("") +
        "</ul>"
      );
    };

    outEl.innerHTML =
      '<div class="alert-banner alert-amber">' +
      '<div class="alert-title">Mandatory Non-Financial-Fact Disclaimer</div>' +
      '<p class="alert-body">' +
      escapeHtml(plan.disclaimer) +
      "</p></div>" +
      '<div class="kpi-grid">' +
      '<div class="kpi-card"><div class="kpi-label">Illustrative Pilot Fee / Client</div><div class="kpi-value">' +
      escapeHtml(formatUsd(pilotFee)) +
      '</div><div class="muted-text" style="font-size:11.5px">' +
      escapeHtml(pilotDays) +
      " person-days effort</div></div>" +
      '<div class="kpi-card"><div class="kpi-label">5-Stage Full Lifecycle / Client</div><div class="kpi-value">' +
      escapeHtml(formatUsd(fullLifecycle)) +
      '</div><div class="muted-text" style="font-size:11.5px">Assessment through Managed Ops</div></div>' +
      '<div class="kpi-card"><div class="kpi-label">Illustrative Yr-1 Pilot Cohort</div><div class="kpi-value" style="color:var(--sky)">' +
      escapeHtml(formatUsd(annualBook)) +
      '</div><div class="muted-text" style="font-size:11.5px">' +
      escapeHtml(sum.target_pilot_clients_yr1 || 4) +
      " target Yr-1 pilot clients</div></div>" +
      "</div>" +
      '<div class="two-col-grid">' +
      '<div class="card">' +
      '<div class="card-kicker">STRATEGIC FIT &amp; RELEVANT MODULES</div>' +
      '<h3 class="card-title">' +
      escapeHtml(plan.profile_title) +
      "</h3>" +
      '<p class="card-copy" style="margin-bottom:10px">' +
      escapeHtml(plan.strategic_fit_rationale) +
      "</p>" +
      '<strong style="font-size:12px;color:var(--sky);text-transform:uppercase">Core Aegis Modules Leveraged</strong>' +
      renderBulletList(plan.relevant_modules) +
      "</div>" +
      '<div class="card">' +
      '<div class="card-kicker">CUSTOMER DELIVERY SCOPE</div>' +
      '<h3 class="card-title">Implementation &amp; Integration Work</h3>' +
      renderBulletList(plan.implementation_and_integration_work) +
      '<strong style="display:block;margin-top:12px;font-size:12px;color:var(--sky);text-transform:uppercase">Required Pod Skills &amp; Client Dependencies</strong>' +
      renderBulletList(plan.required_skills_and_dependencies) +
      "</div>" +
      "</div>" +
      '<div class="card">' +
      '<h3 class="card-title">5 Repeatable Lifecycle Service Packages (Assessment &rarr; Managed Operations)</h3>' +
      '<div class="packages-grid" style="margin-top:10px">' +
      pkgsHtml +
      "</div>" +
      "</div>" +
      '<div class="card">' +
      '<h3 class="card-title">30 / 60 / 90-Day Post-Acquisition / Practice Launch Plan</h3>' +
      '<div class="plan-306090-grid" style="margin-top:10px">' +
      '<div class="card subcard"><div class="card-kicker">PHASE 1</div><h4 class="card-title">Days 1 &ndash; 30: Foundation &amp; Readiness</h4>' +
      renderBulletList(p30) +
      "</div>" +
      '<div class="card subcard"><div class="card-kicker">PHASE 2</div><h4 class="card-title">Days 31 &ndash; 60: Design-Partner Pilots</h4>' +
      renderBulletList(p60) +
      "</div>" +
      '<div class="card subcard"><div class="card-kicker">PHASE 3</div><h4 class="card-title">Days 61 &ndash; 90: Repeatable Scale &amp; V3 Attach</h4>' +
      renderBulletList(p90) +
      "</div>" +
      "</div>" +
      "</div>" +
      '<div class="card">' +
      '<h3 class="card-title">Profile-Specific Risks &amp; Validation Questions</h3>' +
      renderBulletList(plan.risks_and_validation_questions) +
      "</div>";
  }

  async function recalculateOperatingPlan() {
    const sel = byId("planner-profile-select");
    const clientsEl = byId("planner-clients");
    const weeksEl = byId("planner-weeks");
    const fteEl = byId("planner-fte");
    const rateEl = byId("planner-day-rate");

    if (sel && sel.value) {
      state.selectedBuyerProfile = sel.value;
    }

    const payload = {
      buyer_profile: state.selectedBuyerProfile || "cybersecurity_identity",
      target_pilot_clients_yr1: clampInt(clientsEl && clientsEl.value, 1, 100, 4),
      avg_pilot_weeks: clampInt(weeksEl && weeksEl.value, 2, 52, 6),
      delivery_pod_fte: clampInt(fteEl && fteEl.value, 1, 50, 4),
      illustrative_day_rate_usd: clampInt(rateEl && rateEl.value, 200, 10000, 1800),
    };

    if (clientsEl) clientsEl.value = String(payload.target_pilot_clients_yr1);
    if (weeksEl) weeksEl.value = String(payload.avg_pilot_weeks);
    if (fteEl) fteEl.value = String(payload.delivery_pod_fte);
    if (rateEl) rateEl.value = String(payload.illustrative_day_rate_usd);

    if (state.overview) {
      renderPlannerProfileSelectors(state.overview.buyer_profiles);
    }

    const res = await fetchJson("/v1/demo/planner", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      showToast("Planner calculation failed (HTTP " + res.status + ")", "err");
      return;
    }
    renderOperatingPlan(res.data);
  }

  /* -------------------------------------------------------------------------- */
  /* Step 6: Architecture, Deployment Realities & Live Admin Control Plane      */
  /* -------------------------------------------------------------------------- */

  async function loadArchitectureView() {
    const res = await fetchJson("/v1/demo/architecture");
    if (!res.ok) {
      showToast("Failed to load architecture view (HTTP " + res.status + ")", "err");
      return;
    }
    state.architecture = res.data;

    const ringsEl = byId("arch-rings-container");
    if (ringsEl) {
      const rings = Array.isArray(res.data.concentric_rings) ? res.data.concentric_rings : [];
      const ringsHtml = rings
        .map(function (r) {
          const lic = r.license || r.license_tier || "Apache-2.0";
          const isCom = String(lic).toUpperCase().includes("COMMERCIAL") || String(lic).toUpperCase().includes("ENTERPRISE");
          const paths = Array.isArray(r.paths) ? r.paths : [r.paths];
          const inv = r.import_invariant || r.dependency_rule || "";
          const resp = r.responsibility || r.summary || r.description || "";
          return (
            '<div class="ring-box">' +
            '<div class="module-top">' +
            '<strong style="color:var(--text-bright)">' +
            escapeHtml((r.ring_order ? "Ring " + r.ring_order + ": " : "") + (r.name || r.ring || "")) +
            "</strong>" +
            '<span class="badge ' +
            (isCom ? "badge-violet" : "badge-emerald") +
            '">' +
            escapeHtml(lic) +
            "</span>" +
            "</div>" +
            '<div class="module-meta-row">' +
            paths
              .filter(Boolean)
              .map(function (p) {
                return "<code>" + escapeHtml(p) + "</code>";
              })
              .join(" ") +
            "</div>" +
            '<p class="card-copy" style="margin-top:7px;font-size:12.5px"><strong style="color:var(--sky)">AST Import Rule:</strong> ' +
            escapeHtml(inv) +
            "</p>" +
            '<p class="card-copy" style="margin-top:4px;font-size:12.5px">' +
            escapeHtml(resp) +
            "</p>" +
            "</div>"
          );
        })
        .join("");

      ringsEl.innerHTML =
        '<div class="module-top">' +
        "<div>" +
        '<h3 class="card-title" style="margin-bottom:2px">Concentric Hexagonal &amp; Open-Core Dependency Rings</h3>' +
        '<p class="card-copy">Enforced on every commit by AST fitness tests (<code>tests/unit/test_architectural_boundaries.py</code>) — inward-only dependencies.</p>' +
        "</div>" +
        '<button type="button" class="btn btn-secondary btn-sm" data-action="copy-mermaid">Copy Mermaid Source</button>' +
        "</div>" +
        '<div class="ring-stack">' +
        ringsHtml +
        "</div>" +
        '<details class="module-details" style="margin-top:12px">' +
        "<summary>Inspect Raw Architecture Topology Diagram (Mermaid Source)</summary>" +
        '<pre class="code-output">' +
        escapeHtml(res.data.mermaid_diagram || "") +
        "</pre>" +
        "</details>";
    }

    const realEl = byId("arch-realities-container");
    if (realEl) {
      const modes = Array.isArray(res.data.deployment_realities)
        ? res.data.deployment_realities
        : [];
      realEl.innerHTML = modes
        .map(function (m, idx) {
          return (
            '<article class="card reality-card">' +
            '<div class="card-kicker">DEPLOYMENT REALITY 0' +
            (idx + 1) +
            "</div>" +
            '<h4 class="card-title" style="margin-bottom:4px">' +
            escapeHtml(m.title) +
            "</h4>" +
            "<div><code>" +
            escapeHtml(m.config_anchor) +
            "</code></div>" +
            '<div class="evidence-box-proven">' +
            '<strong style="color:var(--emerald);display:block;font-size:11px;text-transform:uppercase;margin-bottom:3px">What Runs Locally / In-Enclave</strong>' +
            renderListOrText(m.what_runs_locally) +
            "</div>" +
            '<div class="evidence-box-depends">' +
            '<strong style="color:var(--amber);display:block;font-size:11px;text-transform:uppercase;margin-bottom:3px">What Is Simulated</strong>' +
            renderListOrText(m.what_is_simulated) +
            "</div>" +
            '<div class="ext-dep-callout">' +
            '<strong style="color:var(--sky);display:block;font-size:11px;text-transform:uppercase;margin-bottom:3px">External Dependencies Required</strong>' +
            renderListOrText(m.external_dependencies) +
            "</div>" +
            "</article>"
          );
        })
        .join("");
    }

    const agEl = byId("arch-airgap-container");
    if (agEl && res.data.airgap_bundle_verification) {
      const ag = res.data.airgap_bundle_verification;
      const findings = Array.isArray(ag.findings) ? ag.findings : [];
      agEl.innerHTML =
        '<div class="module-top">' +
        "<div>" +
        '<h3 class="card-title" style="margin-bottom:2px">Live <code>audit_airgap</code> Supply-Chain &amp; Zero-Egress Verification</h3>' +
        '<p class="card-copy">Static audit of Helm overlays, @sha256 Zarf bundle, rootless UID 65532 Dockerfile, and AWS/Azure zero-IGW Terraform.</p>' +
        "</div>" +
        (ag.all_passed
          ? '<span class="badge badge-emerald">ALL ' + findings.length + " CHECKS PASSED</span>"
          : '<span class="badge badge-amber">CHECK FINDINGS</span>') +
        "</div>" +
        '<div class="airgap-checks-grid">' +
        findings
          .map(function (f) {
            return (
              '<div class="airgap-check-item">' +
              '<div class="module-top">' +
              "<code>" +
              escapeHtml(f.check_id) +
              "</code>" +
              (f.passed
                ? '<span class="badge badge-emerald">PASS</span>'
                : '<span class="badge badge-crimson">FAIL</span>') +
              "</div>" +
              '<div class="muted-text" style="font-size:12px;margin-top:5px">' +
              escapeHtml(f.detail) +
              "</div>" +
              "</div>"
            );
          })
          .join("") +
        "</div>";
    }
  }

  /* -------------------------------------------------------------------------- */
  /* Live IT Admin Control Plane Actions (Auto-Token in Demo Mode!)             */
  /* -------------------------------------------------------------------------- */

  async function ensureAdminBearerToken(forceRefresh) {
    const input = byId("jwt-input");
    const meta = byId("admin-token-meta");
    const existing = input ? input.value.trim() : "";
    if (existing && !forceRefresh) {
      return existing;
    }
    if (state.standaloneMode) {
      showToast("Standalone mode: paste a valid delegated admin Bearer JWT first.", "warn");
      return "";
    }
    const res = await fetchJson("/v1/demo/admin-token");
    if (!res.ok || !res.data || !res.data.access_token) {
      showToast("Unable to mint demo admin token (HTTP " + res.status + ")", "err");
      return "";
    }
    if (input) {
      input.value = res.data.access_token;
    }
    if (meta) {
      meta.textContent =
        "Auto-issued short-lived ES256 admin JWT for " +
        String(res.data.subject || "david.kim") +
        " (" +
        String(res.data.expires_in || 300) +
        "s TTL · scopes: " +
        (Array.isArray(res.data.scopes) ? res.data.scopes.join(", ") : "") +
        ")";
    }
    await refreshOverviewSilently();
    return String(res.data.access_token);
  }

  async function adminDraftAndCanary() {
    const statusEl = byId("prompt-status");
    const promptInput = byId("prompt-input");
    const pctSelect = byId("canary-pct");
    const tok = await ensureAdminBearerToken(false);
    if (!tok) {
      return;
    }
    const systemPrompt = promptInput ? promptInput.value : "";
    const pct = pctSelect ? parseInt(pctSelect.value, 10) : 10;
    const headers = { Authorization: "Bearer " + tok };

    const draftRes = await fetchJson("/v1/admin/prompts", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({ system_prompt: systemPrompt }),
    });
    if (!draftRes.ok) {
      if (statusEl) statusEl.textContent = JSON.stringify(draftRes.data, null, 2);
      showToast("Prompt draft rejected (HTTP " + draftRes.status + ")", "err");
      return;
    }

    const canRes = await fetchJson("/v1/admin/canary", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({
        canary_version_id: draftRes.data.version_id,
        weight_pct: pct,
      }),
    });
    if (statusEl) {
      statusEl.textContent = JSON.stringify(
        { prompt_draft: draftRes.data, canary_rollout: canRes.data },
        null,
        2,
      );
    }
    await refreshOverviewSilently();
    showToast(
      canRes.ok
        ? "500-ticket Shadow Replay Gate passed — Canary set to " + pct + "%"
        : "Shadow Replay Gate blocked canary rollout (HTTP " + canRes.status + ")",
      canRes.ok ? "ok" : "warn",
    );
  }

  async function adminExplainPolicy() {
    const outEl = byId("explain-status");
    const tok = await ensureAdminBearerToken(false);
    if (!tok) {
      return;
    }
    const sub = (byId("exp-sub") && byId("exp-sub").value.trim()) || "marcus.chen";
    const subClr = clampInt(byId("exp-sub-clearance") && byId("exp-sub-clearance").value, 0, 100, 10);
    const docId = (byId("exp-doc") && byId("exp-doc").value.trim()) || "doc-ma-chronos";
    const docClr = clampInt(byId("exp-doc-clearance") && byId("exp-doc-clearance").value, 0, 100, 40);

    const res = await fetchJson("/v1/admin/policy/explain", {
      method: "POST",
      headers: { Authorization: "Bearer " + tok },
      body: JSON.stringify({
        subject_id: sub,
        direct_groups: ["junior_analysts"],
        subject_clearance: subClr,
        document_id: docId,
        document_clearance_required: docClr,
      }),
    });
    if (outEl) {
      outEl.textContent = JSON.stringify(res.data, null, 2);
    }
    showToast("Policy Explain decision: " + String((res.data && res.data.decision) || res.status), "ok");
  }

  async function adminExportWorm() {
    const container = byId("traces-container");
    const tok = await ensureAdminBearerToken(false);
    if (!tok) {
      return;
    }
    const res = await fetchJson("/v1/admin/audit/worm-export", {
      headers: { Authorization: "Bearer " + tok },
    });
    if (container) {
      container.innerHTML =
        '<pre class="code-output">' + escapeHtml(JSON.stringify(res.data, null, 2)) + "</pre>";
    }
    showToast("Exported JWS-signed SEC 17a-4 WORM SIEM bundle.", res.ok ? "ok" : "err");
  }

  async function adminLoadTracesAndFinOps() {
    const container = byId("traces-container");
    const tok = await ensureAdminBearerToken(false);
    if (!tok) {
      return;
    }
    const headers = { Authorization: "Bearer " + tok };
    const results = await Promise.all([
      fetchJson("/v1/admin/traces", { headers: headers }),
      fetchJson("/v1/admin/finops", { headers: headers }),
      fetchJson("/v1/admin/config", { headers: headers }),
    ]);
    const traces = Array.isArray(results[0].data) ? results[0].data : [];
    const payload = {
      runtime_config: results[2].data,
      otel_span_count: traces.length,
      otel_recent_spans: traces.slice(0, 8),
      finops_department_reports: results[1].data,
    };
    if (container) {
      container.innerHTML =
        '<pre class="code-output">' + escapeHtml(JSON.stringify(payload, null, 2)) + "</pre>";
    }
    showToast("Loaded " + traces.length + " OTel spans, Runtime Config & FinOps.", "ok");
  }

  /* -------------------------------------------------------------------------- */
  /* Top-Level Actions: License Toggle, Reset & Bootstrap                       */
  /* -------------------------------------------------------------------------- */

  async function toggleEnterpriseLicense() {
    if (state.standaloneMode) {
      return;
    }
    const current = Boolean(state.runtimeState && state.runtimeState.enterprise_license_enabled);
    const nextEnabled = !current;
    const res = await fetchJson("/v1/demo/license-toggle", {
      method: "POST",
      body: JSON.stringify({ enabled: nextEnabled }),
    });
    if (!res.ok) {
      showToast("License toggle failed (HTTP " + res.status + ")", "err");
      return;
    }
    updateHeaderFromRuntimeState(res.data.runtime_state);
    showToast(
      nextEnabled
        ? "Enabled Demo Enterprise V3 License — GraphRAG & Automated Runbooks unlocked!"
        : "Switched to Apache-2.0 Community Core — Enterprise V3 gated with HTTP 402.",
      "ok",
    );
  }

  async function resetDemoWorkbench() {
    if (state.standaloneMode) {
      return;
    }
    const res = await fetchJson("/v1/demo/reset", { method: "POST" });
    if (!res.ok) {
      showToast("Reset failed (HTTP " + res.status + ")", "err");
      return;
    }
    state.lastWorkflowRun = null;
    state.securityEvidence = null;
    state.diligence = null;
    state.currentPlan = null;
    state.architecture = null;

    const jwtInput = byId("jwt-input");
    if (jwtInput) {
      jwtInput.value = "";
    }
    const wfOut = byId("workflow-execution-output");
    if (wfOut) {
      wfOut.innerHTML =
        '<div class="card empty-execution-state"><strong>Demo State Reset:</strong> Click any scenario card above to execute a fresh workflow against clean Meridian state.</div>';
    }

    updateHeaderFromRuntimeState(res.data.runtime_state);
    await loadInitialWorkbench();
    if (state.currentStep === 3) await loadSecurityEvidence();
    if (state.currentStep === 4) await loadDiligenceCockpit();
    if (state.currentStep === 5) await recalculateOperatingPlan();
    if (state.currentStep === 6) await loadArchitectureView();

    showToast("Demo state reset — clean Meridian ledger, workflows & risk register restored.", "ok");
  }

  async function refreshOverviewSilently() {
    if (state.standaloneMode) {
      return;
    }
    const res = await fetchJson("/v1/demo/overview");
    if (res.ok && res.data && res.data.runtime_state) {
      state.overview = res.data;
      updateHeaderFromRuntimeState(res.data.runtime_state);
    }
  }

  async function loadInitialWorkbench() {
    const res = await fetchJson("/v1/demo/overview");
    if (res.status === 404) {
      enterStandaloneFallbackMode();
      return;
    }
    if (!res.ok) {
      showToast("Failed to load /v1/demo/overview (HTTP " + res.status + ")", "err");
      return;
    }
    renderOverview(res.data);
  }

  /* -------------------------------------------------------------------------- */
  /* Delegated Event Listeners (Zero Inline JS Handlers)                        */
  /* -------------------------------------------------------------------------- */

  document.addEventListener("click", function (ev) {
    const btn = ev.target instanceof Element ? ev.target.closest("[data-action]") : null;
    if (!btn) {
      return;
    }
    const action = btn.getAttribute("data-action");

    switch (action) {
      case "goto-step":
        gotoStep(Number(btn.getAttribute("data-step") || "1"));
        window.scrollTo({ top: 0, behavior: "smooth" });
        break;

      case "start-walkthrough":
        state.walkthroughActive = true;
        gotoStep(1);
        window.scrollTo({ top: 0, behavior: "smooth" });
        showToast("Started 8-Minute Guided Walkthrough — follow the presenter cue bar!", "ok");
        break;

      case "prev-step":
        gotoStep(state.currentStep - 1);
        break;

      case "next-step":
        gotoStep(state.currentStep + 1);
        break;

      case "close-walkthrough":
        state.walkthroughActive = false;
        updateWalkthroughCueBar();
        break;

      case "toggle-license":
        void toggleEnterpriseLicense();
        break;

      case "reset-demo":
        void resetDemoWorkbench();
        break;

      case "run-scenario": {
        const scId = btn.getAttribute("data-scenario-id");
        if (scId) {
          void runScenario(scId);
        }
        break;
      }

      case "decide-workflow": {
        const wfId = btn.getAttribute("data-workflow-id");
        const persona = btn.getAttribute("data-persona");
        const dec = btn.getAttribute("data-decision") || "approve";
        if (wfId && persona) {
          void decideWorkflow(wfId, persona, dec);
        }
        break;
      }

      case "select-diligence-tab": {
        const secId = btn.getAttribute("data-section-id") || "ALL";
        state.activeDiligenceSection = secId;
        renderDiligenceSections();
        break;
      }

      case "toggle-add-risk-form": {
        const form = byId("add-risk-form");
        if (form) {
          form.hidden = !form.hidden;
        }
        break;
      }

      case "confirm-add-risk": {
        const cat = (byId("new-risk-category") && byId("new-risk-category").value.trim()) || "General";
        const title = (byId("new-risk-title") && byId("new-risk-title").value.trim()) || "";
        const owner = (byId("new-risk-owner") && byId("new-risk-owner").value.trim()) || "Diligence Team";
        const priority = (byId("new-risk-priority") && byId("new-risk-priority").value) || "P1";
        const evidence =
          (byId("new-risk-evidence") && byId("new-risk-evidence").value.trim()) ||
          "Design-partner validation artifact";
        const status =
          (byId("new-risk-status") && byId("new-risk-status").value) || "OPEN_DILIGENCE_QUESTION";

        if (!title) {
          showToast("Enter a question or risk title first.", "warn");
          return;
        }
        const nextNum = String(state.editableRisks.length + 1).padStart(2, "0");
        state.editableRisks.push({
          risk_id: "RISK-" + nextNum,
          category: cat,
          title: title,
          owner: owner,
          priority: priority,
          evidence_required: evidence,
          status: status,
        });
        if (byId("new-risk-title")) byId("new-risk-title").value = "";
        if (byId("new-risk-evidence")) byId("new-risk-evidence").value = "";
        if (byId("add-risk-form")) byId("add-risk-form").hidden = true;
        renderDiligenceKpis();
        renderRisksTable();
        showToast("Added RISK-" + nextNum + " — click 'Save Register' to persist.", "ok");
        break;
      }

      case "save-risks":
        void saveDiligenceRisks();
        break;

      case "copy-diligence-md":
        void copyTextWithFallback(buildDiligenceMarkdownClientSide(), "Buyer Diligence Register Markdown");
        break;

      case "export-diligence-json":
        triggerBlobDownload(
          "aegis-buyer-diligence-register.json",
          JSON.stringify(
            {
              exported_at: new Date().toISOString(),
              sections: state.diligence ? state.diligence.sections : [],
              risks_and_questions: state.editableRisks,
            },
            null,
            2,
          ),
          "application/json;charset=utf-8",
        );
        break;

      case "select-buyer-profile": {
        const pid = btn.getAttribute("data-profile-id");
        if (pid) {
          state.selectedBuyerProfile = pid;
          const sel = byId("planner-profile-select");
          if (sel) sel.value = pid;
          void recalculateOperatingPlan();
        }
        break;
      }

      case "recalculate-plan":
        void recalculateOperatingPlan();
        break;

      case "copy-plan-md":
        if (state.currentPlan && state.currentPlan.markdown_export) {
          void copyTextWithFallback(state.currentPlan.markdown_export, "30/60/90-Day Operating Plan");
        }
        break;

      case "download-plan-md":
        if (state.currentPlan && state.currentPlan.markdown_export) {
          triggerBlobDownload(
            "aegis-30-60-90-plan-" + state.selectedBuyerProfile + ".md",
            state.currentPlan.markdown_export,
            "text/markdown;charset=utf-8",
          );
        }
        break;

      case "copy-mermaid":
        if (state.architecture && state.architecture.mermaid_diagram) {
          void copyTextWithFallback(state.architecture.mermaid_diagram, "Mermaid Architecture Diagram");
        }
        break;

      case "issue-admin-token":
        void ensureAdminBearerToken(true).then(function (tok) {
          if (tok) {
            showToast("Minted fresh 300s ES256 admin JWT for david.kim.", "ok");
          }
        });
        break;

      case "admin-draft-canary":
        void adminDraftAndCanary();
        break;

      case "admin-explain-access":
        void adminExplainPolicy();
        break;

      case "admin-export-worm":
        void adminExportWorm();
        break;

      case "admin-load-traces":
        void adminLoadTracesAndFinOps();
        break;

      case "close-copy-modal": {
        const modal = byId("copy-modal");
        if (modal) modal.hidden = true;
        break;
      }

      default:
        break;
    }
  });

  document.addEventListener("input", function (ev) {
    const el = ev.target;
    if (!(el instanceof HTMLInputElement || el instanceof HTMLSelectElement)) {
      return;
    }
    const idxAttr = el.getAttribute("data-risk-index");
    const fieldAttr = el.getAttribute("data-risk-field");
    if (idxAttr !== null && fieldAttr) {
      const idx = parseInt(idxAttr, 10);
      const item = state.editableRisks[idx];
      if (item) {
        item[fieldAttr] = el.value;
      }
    }
  });

  document.addEventListener("change", function (ev) {
    const el = ev.target;
    if (!(el instanceof HTMLSelectElement)) {
      return;
    }
    if (el.id === "planner-profile-select") {
      state.selectedBuyerProfile = el.value;
      void recalculateOperatingPlan();
      return;
    }
    const idxAttr = el.getAttribute("data-risk-index");
    const fieldAttr = el.getAttribute("data-risk-field");
    if (idxAttr !== null && fieldAttr) {
      const idx = parseInt(idxAttr, 10);
      const item = state.editableRisks[idx];
      if (item) {
        item[fieldAttr] = el.value;
        renderDiligenceKpis();
        renderRisksTable();
      }
    }
  });

  // Backwards-compatible global hooks for legacy portal callers
  window.draftAndCanary = adminDraftAndCanary;
  window.explainAccess = adminExplainPolicy;
  window.exportWorm = adminExportWorm;
  window.refreshPortal = adminLoadTracesAndFinOps;

  document.addEventListener("DOMContentLoaded", function () {
    void loadInitialWorkbench();
  });
})();
