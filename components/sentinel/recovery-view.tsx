"use client";

import { useState } from "react";
import {
  Check,
  ShieldCheck,
  Play,
  CheckCircle2,
  XCircle,
  Sparkles,
  Lock,
  ArrowRight,
  RotateCcw,
} from "lucide-react";
import { ACTION_REGISTRY } from "@/lib/sentinel/remediation-registry";
import {
  CloudProofPanel,
  SmartStrategyPanel,
  StatusPill,
  formatUtcTime,
  getFriendlyActionName,
  type SentinelPage,
} from "./ui-helpers";
import type { DashboardPayload } from "./overview-view";
import type { IncidentRecord, RemediationActionId } from "@/lib/sentinel/types";

const LIFECYCLE_STAGES = [
  "DETECTED",
  "INVESTIGATING",
  "AWAITING_APPROVAL",
  "EXECUTING",
  "VERIFYING",
  "RESOLVED",
] as const;

export function RecoveryView({
  data,
  selectedIncidentId,
  onSelectIncidentId,
  onRefreshDashboard,
  onNavigate,
  onNotify,
}: {
  data: DashboardPayload;
  selectedIncidentId: string;
  onSelectIncidentId: (id: string) => void;
  onRefreshDashboard: () => Promise<void>;
  onNavigate: (p: SentinelPage) => void;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const [busyStep, setBusyStep] = useState("");
  const [comment, setComment] = useState("");
  const [actionOverride, setActionOverride] = useState<string>("");

  const incident: IncidentRecord | undefined =
    data.incidents.find((i) => i.id === selectedIncidentId) ?? data.incidents[0];

  const runsForIncident = data.remediationRuns.filter(
    (r) => r.incident_id === incident?.id,
  );
  const activeRun =
    (incident?.status === "RESOLVED"
      ? runsForIncident.find((r) => r.verification_status === "passed") ??
        runsForIncident.find((r) => r.execution_status === "succeeded")
      : null) ??
    runsForIncident[0] ??
    null;

  const isIncidentResolved = incident?.status === "RESOLVED";
  const openIncidentIds = new Set(
    data.incidents
      .filter((i) => i.status !== "RESOLVED" && i.status !== "FAILED")
      .map((i) => i.id),
  );

  const serviceNameMap = new Map(data.services.map((s) => [s.id, s.name]));
  const incidentCodeMap = new Map(
    data.incidents.map((i) => [i.id, i.incident_code]),
  );

  const stageIdx = incident
    ? incident.status === "FAILED"
      ? 4
      : Math.max(0, LIFECYCLE_STAGES.indexOf(incident.status as (typeof LIFECYCLE_STAGES)[number]))
    : 0;

  async function postStep(url: string, body: Record<string, unknown>, label: string) {
    setBusyStep(label);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        summary?: string;
        passed?: boolean;
        mttr_seconds?: number;
        alternativeActionId?: string;
        outcome?: { summary?: string };
      };
      if (!res.ok) {
        onNotify("error", json.error || `${label} failed.`);
        return;
      }
      if (url.endsWith("/verify")) {
        onNotify(
          json.passed ? "success" : "error",
          json.passed
            ? `Recovery verified! Incident resolved in ${json.mttr_seconds}s MTTR.`
            : json.outcome?.summary ||
                `Verification failed — proposed fallback "${json.alternativeActionId}".`,
        );
      } else {
        onNotify("success", json.summary || `${label} succeeded.`);
      }
      setComment("");
      setActionOverride("");
      await onRefreshDashboard();
    } finally {
      setBusyStep("");
    }
  }

  const pendingApprovals = data.remediationRuns.filter(
    (r) => r.approval_status === "pending" && openIncidentIds.has(r.incident_id),
  );
  const completedRuns = data.remediationRuns.filter(
    (r) => r.execution_status !== "pending" || r.approval_status === "rejected",
  );

  return (
    <div className="stack">
      {/* Context Selector & Lifecycle Pipeline */}
      <section className="panel content-card">
        <div className="panel-head full-width wrap">
          <label className="context-select">
            <span>Active Recovery Context</span>
            <select
              value={incident?.id || ""}
              onChange={(e) => onSelectIncidentId(e.target.value)}
            >
              {data.incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incident_code} · {inc.title} [{inc.status}]
                </option>
              ))}
            </select>
          </label>
          {incident && <StatusPill text={incident.status} />}
        </div>

        <div className="eyebrow">AUTONOMOUS SELF-HEALING WORKFLOW</div>
        <div className="stage-row">
          {LIFECYCLE_STAGES.map((st, idx) => (
            <div key={st} className={idx <= stageIdx ? "reached" : ""}>
              <span>{idx < stageIdx || incident?.status === "RESOLVED" ? <Check size={13} /> : idx + 1}</span>
              {st.replaceAll("_", " ")}
            </div>
          ))}
        </div>
      </section>

      {/* Active Incident Remediation Control Card */}
      {incident && (
        <section className="panel content-card">
          <div className="panel-head full-width wrap">
            <div>
              <div className="eyebrow">CONTROLLED REMEDIATION EXECUTION</div>
              <h2>
                {incident.incident_code} · {serviceNameMap.get(incident.service_id)}
              </h2>
            </div>
            <div className="inline">
              <span className="mono muted">
                Allowlist Guard: Active
              </span>
              <Lock size={14} className="green" />
            </div>
          </div>

          {!activeRun ? (
            <div className="stack full-width">
              <p>
                No remediation plan has been proposed for {incident.incident_code} yet.
                Run AI Investigation to generate an allowlist-verified remediation plan.
              </p>
              <div className="inline">
                <button
                  type="button"
                  className="primary"
                  disabled={Boolean(busyStep)}
                  onClick={() =>
                    postStep(
                      `/api/incidents/${incident.id}/investigate`,
                      {},
                      "investigate",
                    )
                  }
                >
                  <Sparkles size={14} />
                  {busyStep === "investigate"
                    ? "Running Gemini RCA…"
                    : "Run Gemini Investigation & Stage Plan"}
                </button>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => onNavigate("AI Investigation")}
                >
                  Open Investigation Center <ArrowRight size={14} />
                </button>
              </div>
            </div>
          ) : (
            <div className="stack full-width">
              <SmartStrategyPanel
                strategy={incident.ai_raw_report?.smart_remediation_strategy}
              />
              <CloudProofPanel
                proof={incident.ai_raw_report?.last_execution_proof}
              />

              <div className="info-grid">
                <div>
                  <small>Safe Action</small>
                  <b>{getFriendlyActionName(activeRun.action_id)}</b>
                </div>
                <div>
                  <small>Risk Level</small>
                  <StatusPill text={activeRun.risk_level} />
                </div>
                <div>
                  <small>Approval Status</small>
                  <StatusPill text={activeRun.approval_status} />
                </div>
                <div>
                  <small>Execution / Verification</small>
                  <div className="inline">
                    <StatusPill text={activeRun.execution_status} />
                    <StatusPill text={activeRun.verification_status} />
                  </div>
                </div>
              </div>

              <details>
                <summary className="muted">Show technical summary &amp; ID</summary>
                <div className="code full-width" style={{ marginTop: 6 }}>
                  <p>{activeRun.reason}</p>
                  <small className="muted">
                    Expected: {activeRun.expected_result} · Key: {activeRun.idempotency_key}
                  </small>
                </div>
              </details>

              {isIncidentResolved && (
                <div className="notice full-width">
                  <CheckCircle2 size={15} className="green" />
                  <span>
                    <strong>{incident.incident_code} is resolved and verified.</strong>{" "}
                    No approval or server action is needed.
                  </span>
                </div>
              )}

              {/* Step A: Human Approval Gate (hidden once incident is already resolved) */}
              {!isIncidentResolved && activeRun.approval_status === "pending" && (
                <div className="stack full-width approval-box">
                  <div className="inline">
                    <label className="field" style={{ flex: 1, minWidth: 220 }}>
                      Execution Guardrail Action (Server Safety Allowlist)
                      <select
                        value={actionOverride || activeRun.action_id}
                        onChange={(e) => setActionOverride(e.target.value)}
                      >
                        {(Object.keys(ACTION_REGISTRY) as RemediationActionId[]).map(
                          (k) => (
                            <option key={k} value={k}>
                              {k} — {ACTION_REGISTRY[k].label}
                            </option>
                          ),
                        )}
                      </select>
                    </label>
                    <label className="field" style={{ flex: 1, minWidth: 220 }}>
                      Approval / Rejection Note
                      <input
                        placeholder="Verified telemetry spike; approved for rollout"
                        value={comment}
                        onChange={(e) => setComment(e.target.value)}
                      />
                    </label>
                  </div>

                  <div className="inline">
                    <button
                      type="button"
                      className="primary"
                      disabled={Boolean(busyStep)}
                      onClick={() =>
                        postStep(
                          "/api/remediation/approve",
                          {
                            remediationRunId: activeRun.id,
                            decision: "approved",
                            comment: comment || undefined,
                            alternativeActionId:
                              actionOverride || activeRun.action_id,
                          },
                          "approve",
                        )
                      }
                    >
                      <CheckCircle2 size={14} />
                      {busyStep === "approve"
                        ? "Recording approval…"
                        : "Approve Recovery Action"}
                    </button>

                    <button
                      type="button"
                      className="secondary"
                      disabled={Boolean(busyStep)}
                      onClick={() =>
                        postStep(
                          "/api/remediation/approve",
                          {
                            remediationRunId: activeRun.id,
                            decision: "rejected",
                            comment: comment || "Rejected by operator review",
                          },
                          "reject",
                        )
                      }
                    >
                      <XCircle size={14} />
                      Reject Action
                    </button>
                  </div>
                </div>
              )}

              {/* Rejected -> Allow re-investigating */}
              {!isIncidentResolved && activeRun.approval_status === "rejected" && (
                <div className="inline">
                  <button
                    type="button"
                    className="primary"
                    disabled={Boolean(busyStep)}
                    onClick={() =>
                      postStep(
                        `/api/incidents/${incident.id}/investigate`,
                        {},
                        "reinvestigate",
                      )
                    }
                  >
                    <RotateCcw size={14} />
                    Generate Alternative Plan
                  </button>
                </div>
              )}

              {/* Step B: Controlled Execution */}
              {!isIncidentResolved &&
                activeRun.approval_status === "approved" &&
                activeRun.execution_status === "pending" && (
                  <div className="inline">
                    <button
                      type="button"
                      className="primary"
                      disabled={Boolean(busyStep)}
                      onClick={() =>
                        postStep(
                          "/api/remediation/execute",
                          { remediationRunId: activeRun.id },
                          "execute",
                        )
                      }
                    >
                      <Play size={14} />
                      {busyStep === "execute"
                        ? "Executing controlled remediation…"
                        : `Execute Approved Action (${activeRun.action_id})`}
                    </button>
                  </div>
                )}

              {/* Step C: Multi-Sample Health Verification */}
              {!isIncidentResolved &&
                activeRun.execution_status === "succeeded" &&
                activeRun.verification_status === "pending" && (
                  <div className="inline">
                    <button
                      type="button"
                      className="primary"
                      disabled={Boolean(busyStep)}
                      onClick={() =>
                        postStep(
                          "/api/remediation/verify",
                          { remediationRunId: activeRun.id },
                          "verify",
                        )
                      }
                    >
                      <ShieldCheck size={14} />
                      {busyStep === "verify"
                        ? "Collecting 3 verification probes…"
                        : "Verify Service Recovery (3-Sample Probe)"}
                    </button>
                  </div>
                )}

              {/* Before vs After Comparison & 3-Sample Checks */}
              {(activeRun.before_metrics || activeRun.after_metrics) && (
                <div className="two-col full-width">
                  <div className="code">
                    <strong>Before vs After Telemetry</strong>
                    {activeRun.before_metrics && (
                      <p className="mono">
                        BEFORE: latency={activeRun.before_metrics.latency_ms}ms ·
                        cpu=
                        {activeRun.before_metrics.cpu_pct === null ||
                        activeRun.before_metrics.cpu_pct === undefined
                          ? "N/A"
                          : `${activeRun.before_metrics.cpu_pct}%`}{" "}
                        · mem=
                        {activeRun.before_metrics.memory_pct === null ||
                        activeRun.before_metrics.memory_pct === undefined
                          ? "N/A"
                          : `${activeRun.before_metrics.memory_pct}%`}{" "}
                        · err={activeRun.before_metrics.error_rate_pct}%
                      </p>
                    )}
                    {activeRun.after_metrics && (
                      <p className="mono green">
                        AFTER: latency={activeRun.after_metrics.latency_ms}ms ·
                        cpu=
                        {activeRun.after_metrics.cpu_pct === null ||
                        activeRun.after_metrics.cpu_pct === undefined
                          ? "N/A"
                          : `${activeRun.after_metrics.cpu_pct}%`}{" "}
                        · mem=
                        {activeRun.after_metrics.memory_pct === null ||
                        activeRun.after_metrics.memory_pct === undefined
                          ? "N/A"
                          : `${activeRun.after_metrics.memory_pct}%`}{" "}
                        · err={activeRun.after_metrics.error_rate_pct}%
                      </p>
                    )}
                  </div>

                  {activeRun.verification_checks?.length > 0 && (
                    <div className="code">
                      <strong>3-Sample Consecutive Probe Checks</strong>
                      {activeRun.verification_checks.map((c) => (
                        <div key={c.sample} className="mono">
                          Sample #{c.sample}:{" "}
                          {c.healthy ? "PASS" : `FAIL (${c.reason})`} ·{" "}
                          {c.latency_ms}ms /{" "}
                          {c.cpu_pct === null || c.cpu_pct === undefined
                            ? "Agent N/A"
                            : `${c.cpu_pct}% CPU`}{" "}
                          / {c.error_rate_pct}% err
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Pending Approvals + Executed History */}
      <div className="two-col">
        <section className="panel content-card">
          <h3>Pending Recovery Approvals ({pendingApprovals.length})</h3>
          {pendingApprovals.length ? (
            pendingApprovals.map((run) => (
              <button
                type="button"
                className="result"
                key={run.id}
                onClick={() => onSelectIncidentId(run.incident_id)}
              >
                <span className="mono">
                  {incidentCodeMap.get(run.incident_id) || "INC"}
                </span>
                <span>
                  {serviceNameMap.get(run.service_id)} · {getFriendlyActionName(run.action_id)}
                </span>
                <StatusPill text={run.approval_status} />
              </button>
            ))
          ) : (
            <p className="muted">No pending recovery approvals across workspace.</p>
          )}
        </section>

        <section className="panel content-card">
          <h3>Execution &amp; Verification History ({completedRuns.length})</h3>
          <div className="stack full-width">
            {completedRuns.slice(0, 8).map((run) => (
              <button
                type="button"
                className="result"
                key={run.id}
                onClick={() => onSelectIncidentId(run.incident_id)}
              >
                <span className="mono">
                  {incidentCodeMap.get(run.incident_id) || "INC"}
                </span>
                <span>
                  {run.action_id} · {formatUtcTime(run.executed_at || run.created_at)}
                </span>
                <StatusPill text={run.verification_status} />
              </button>
            ))}
            {!completedRuns.length && (
              <p className="muted">No completed remediation runs recorded yet.</p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
