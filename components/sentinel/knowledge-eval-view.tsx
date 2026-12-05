"use client";

import { useEffect, useState } from "react";
import {
  BookOpen,
  Search,
  Gauge,
  RefreshCw,
  CheckCircle2,
  ShieldCheck,
  RotateCcw,
  Lock,
  KeyRound,
  Trash2,
  Copy,
  Check,
  Sparkles,
  Download,
  Scale,
} from "lucide-react";
import { StatusPill, formatShortDateTime } from "./ui-helpers";
import type { DashboardPayload } from "./overview-view";
import type { KnowledgeBaseEntry } from "@/lib/sentinel/types";
import type { EvaluationSummaryReport } from "@/lib/sentinel/evaluation";

export function KnowledgeBaseView({
  onNotify,
}: {
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const [entries, setEntries] = useState<KnowledgeBaseEntry[]>([]);
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(true);

  async function loadKb(query = "") {
    setLoading(true);
    try {
      const res = await fetch(
        `/api/knowledge-base?q=${encodeURIComponent(query)}`,
      );
      if (!res.ok) {
        onNotify("error", "Failed to load Knowledge Base.");
        return;
      }
      const json = (await res.json()) as { entries: KnowledgeBaseEntry[] };
      setEntries(json.entries || []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch("/api/knowledge-base");
        if (!active) return;
        if (!res.ok) {
          onNotify("error", "Failed to load Knowledge Base.");
          return;
        }
        const json = (await res.json()) as { entries: KnowledgeBaseEntry[] };
        if (active) setEntries(json.entries || []);
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [onNotify]);

  return (
    <section className="panel content-card">
      <div className="panel-head full-width wrap">
        <div className="panel-name">
          <BookOpen size={17} />
          <h2>Operational Knowledge Base</h2>
          <span className="count">{entries.length}</span>
        </div>
        <div className="search-inline">
          <Search size={14} />
          <input
            aria-label="Search knowledge base"
            placeholder="Search service, pattern, root cause…"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              void loadKb(e.target.value);
            }}
          />
        </div>
      </div>

      <p className="muted">
        Verified postmortems stored in PostgreSQL and automatically injected as historical
        context into Gemini AI investigations. Entries are written automatically when
        remediation passes 3-sample verification.
      </p>

      <div className="stack full-width">
        {entries.map((entry) => (
          <div className="code full-width" key={entry.id}>
            <div className="panel-head full-width wrap">
              <div className="inline">
                <strong>{entry.service_name}</strong>
                <StatusPill text={entry.remediation_action} />
              </div>
              <small className="mono muted">
                Resolved in {entry.resolution_seconds}s ·{" "}
                {formatShortDateTime(entry.created_at)}
              </small>
            </div>
            <p>
              <strong>Problem:</strong> {entry.problem_pattern}
            </p>
            <p>
              <strong>Root Cause:</strong> {entry.root_cause}
            </p>
            <p>
              <strong>Verification Result:</strong> {entry.verification_outcome}
            </p>
          </div>
        ))}
        {!loading && !entries.length && (
          <p className="empty">No historical postmortems match this search.</p>
        )}
      </div>
    </section>
  );
}

export function EvaluationView({
  onNotify,
}: {
  onNotify?: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const [report, setReport] = useState<EvaluationSummaryReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [judging, setJudging] = useState(false);
  const [judgingIncidentId, setJudgingIncidentId] = useState<string | null>(null);
  const [selectedModel, setSelectedModel] = useState("qwen3.8-27b");
  const [exporting, setExporting] = useState(false);

  async function runEval() {
    setLoading(true);
    try {
      const res = await fetch("/api/evaluation");
      if (res.ok) {
        const next = (await res.json()) as EvaluationSummaryReport;
        setReport(next);
        if (next.adaption_summary?.default_model) {
          setSelectedModel(next.adaption_summary.default_model);
        }
      }
    } finally {
      setLoading(false);
    }
  }

  async function runAdaptionJudge(incidentId?: string, force = false) {
    if (incidentId) setJudgingIncidentId(incidentId);
    else setJudging(true);

    try {
      const res = await fetch("/api/evaluation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(incidentId ? { incidentId } : {}),
          model: selectedModel,
          force,
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        evaluatedCount?: number;
        evaluatedCodes?: string[];
        report?: EvaluationSummaryReport;
      };
      if (!res.ok || !json.report) {
        onNotify?.("error", json.error || "Adaption AI Judge run failed.");
        return;
      }
      setReport(json.report);
      if (json.evaluatedCount && json.evaluatedCodes?.length) {
        onNotify?.(
          "success",
          `Adaption (${selectedModel}) audited ${json.evaluatedCodes.join(", ")}.`,
        );
      } else {
        onNotify?.(
          "info",
          "No completed incident investigations available to evaluate yet.",
        );
      }
    } catch {
      onNotify?.("error", "Network error calling Adaption evaluation endpoint.");
    } finally {
      setJudging(false);
      setJudgingIncidentId(null);
    }
  }

  async function downloadServerReportPdf() {
    setExporting(true);
    try {
      const res = await fetch("/api/evaluation/report-pdf");
      if (!res.ok) {
        onNotify?.("error", "Could not generate Server PDF Report.");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      const disp = res.headers.get("Content-Disposition") || "";
      const match = disp.match(/filename="([^"]+)"/);
      link.download = match?.[1] || "sentinel-server-report.pdf";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      onNotify?.(
        "success",
        "Downloaded Technical Server & Operations Report (PDF).",
      );
    } finally {
      setExporting(false);
    }
  }

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch("/api/evaluation");
        if (active && res.ok) {
          const payload = (await res.json()) as EvaluationSummaryReport;
          if (active) {
            setReport(payload);
            if (payload.adaption_summary?.default_model) {
              setSelectedModel(payload.adaption_summary.default_model);
            }
          }
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  if (loading && !report) {
    return (
      <section className="panel content-card">
        <p>Executing deterministic anomaly &amp; Adaption AI evaluation suite…</p>
      </section>
    );
  }

  if (!report) {
    return (
      <section className="panel content-card">
        <p className="empty">Unable to load evaluation metrics.</p>
      </section>
    );
  }

  const adaption = report.adaption_summary;
  const judgedAudits = report.ai_audits.filter((a) => a.adaption !== null);

  return (
    <div className="stack">
      <div className="notice">
        <Scale size={15} className="purple" />
        <span>
          <strong>What is this page?</strong> It proves Sentinel&apos;s AI is
          trustworthy: (1) it catches real outages without false alarms, and (2)
          an independent second AI (<strong>Adaption AI</strong>) checks every
          diagnosis so the AI never guesses or suggests unsafe fixes.
        </span>
      </div>

      <section className="panel content-card">
        <div className="panel-head full-width wrap">
          <div className="panel-name">
            <Scale size={17} className="purple" />
            <h2>Second-Opinion AI Quality Check (Adaption AI)</h2>
            <StatusPill text={adaption.configured ? "PASS" : "WARN"} />
          </div>
          <div className="inline wrap">
            <select
              aria-label="Adaption Judge Model"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
            >
              {adaption.allowed_models.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="primary"
              disabled={judging || !report.ai_audits.length}
              onClick={() => void runAdaptionJudge(undefined, true)}
            >
              <Sparkles size={14} />
              {judging ? "Checking All Incidents…" : "Check All Incidents"}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={exporting}
              onClick={() => void downloadServerReportPdf()}
            >
              <Download size={14} />
              {exporting ? "Generating PDF…" : "Download Server Report (PDF)"}
            </button>
          </div>
        </div>

        <p className="muted">
          <strong>Adaption AI</strong> acts as an independent reviewer—checking
          whether the primary AI used real server numbers instead of guessing.
        </p>

        <div className="analytics-grid full-width">
          <div className="panel content-card compact-card">
            <small>Incidents Checked</small>
            <strong>
              {adaption.live_evaluated_incidents} / {report.ai_audits.length}
            </strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Average Trust Score</small>
            <strong>
              {adaption.avg_overall_score !== null
                ? `${adaption.avg_overall_score} / 100`
                : "—"}
            </strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Real-Data Accuracy</small>
            <strong>
              {adaption.avg_grounding_score !== null
                ? `${adaption.avg_grounding_score}%`
                : "—"}
            </strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Logic / Safe Fix</small>
            <strong>
              {adaption.avg_reasoning_score !== null &&
              adaption.avg_action_safety_score !== null
                ? `${adaption.avg_reasoning_score}% / ${adaption.avg_action_safety_score}%`
                : "—"}
            </strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Passed / Warnings / Failed</small>
            <strong>
              {adaption.pass_count} / {adaption.warn_count} / {adaption.fail_count}
            </strong>
          </div>
        </div>

        {judgedAudits.length > 0 ? (
          <div className="stack full-width">
            {judgedAudits.slice(0, 2).map((item) => {
              const ev = item.adaption!;
              return (
                <div className="code full-width stack" key={item.incident_code}>
                  <div className="panel-head full-width wrap">
                    <div className="inline wrap">
                      <strong className="mono">{item.incident_code}</strong>
                      <span>{item.title}</span>
                      <StatusPill text={ev.verdict} />
                      <span className="pill blue mono">{ev.overall_score}/100</span>
                    </div>
                    <small className="mono muted">
                      {ev.model} · {ev.latency_ms}ms
                    </small>
                  </div>

                  <p>{ev.judge_critique}</p>

                  {(ev.strengths.length > 0 || ev.weaknesses.length > 0) && (
                    <details>
                      <summary className="muted">Show score breakdown &amp; notes</summary>
                      <div className="stack" style={{ marginTop: 8 }}>
                        <small className="mono muted">
                          Grounding {ev.grounding_score}% · Logic {ev.reasoning_score}% ·
                          Safety {ev.action_safety_score}% · Clarity {ev.clarity_score}%
                        </small>
                        <div className="two-col full-width">
                          <div>
                            <small className="green">Good</small>
                            {ev.strengths.map((s, idx) => (
                              <p key={idx}>+ {s}</p>
                            ))}
                          </div>
                          <div>
                            <small className="amber">Warnings</small>
                            {ev.weaknesses.length ? (
                              ev.weaknesses.map((w, idx) => <p key={idx}>! {w}</p>)
                            ) : (
                              <p className="muted">None flagged.</p>
                            )}
                          </div>
                        </div>
                      </div>
                    </details>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="empty">
            Click &quot;Run Live Adaption Judge&quot; above to evaluate completed incident
            investigations with Adaption AI ({selectedModel}).
          </p>
        )}
      </section>

      <section className="panel content-card">
        <div className="panel-head full-width wrap">
          <div className="panel-name">
            <Gauge size={17} />
            <h2>Outage Detection Accuracy Test</h2>
          </div>
          <button type="button" className="secondary" onClick={() => void runEval()}>
            <RefreshCw size={14} /> Re-test Accuracy
          </button>
        </div>

        <p className="muted">
          Sentinel tests itself against {report.dataset_size} sample server
          situations (real outages vs harmless blips) using your current limits
          (CPU {report.thresholds.cpuWarningPct}%, Response{" "}
          {report.thresholds.latencyWarningMs}ms, Errors{" "}
          {report.thresholds.errorRateWarningPct}%).
        </p>

        <div className="analytics-grid full-width">
          <div className="panel content-card compact-card">
            <small>Alert Accuracy (Precision)</small>
            <strong>{(report.metrics.precision * 100).toFixed(1)}%</strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Real Issues Caught (Recall)</small>
            <strong>{(report.metrics.recall * 100).toFixed(1)}%</strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Overall Grade (F1)</small>
            <strong>{(report.metrics.f1_score * 100).toFixed(1)}%</strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Correct Decisions</small>
            <strong>
              {report.confusion_matrix.tp} caught · {report.confusion_matrix.tn} ignored
            </strong>
          </div>
          <div className="panel content-card compact-card">
            <small>Mistakes (False / Missed)</small>
            <strong>
              {report.confusion_matrix.fp} false · {report.confusion_matrix.fn} missed
            </strong>
          </div>
        </div>

        <details className="full-width">
          <summary className="muted">
            Show all {report.scenarios.length} benchmark test scenarios (technical details)
          </summary>
          <div className="table-scroll" style={{ marginTop: 10 }}>
            <table>
              <thead>
                <tr>
                  <th>Test Case</th>
                  <th>Should Alert?</th>
                  <th>Sentinel Decision</th>
                  <th>Result</th>
                  <th>Anomaly Score</th>
                  <th>What Triggered It</th>
                </tr>
              </thead>
              <tbody>
                {report.scenarios.map((s) => (
                  <tr key={s.id}>
                    <td>{s.name}</td>
                    <td>{s.expectedAlert ? "Yes (Real Problem)" : "No (Normal)"}</td>
                    <td>{s.predictedAlert ? "Alerted" : "Stayed Quiet"}</td>
                    <td>
                      <StatusPill text={s.verdict} />
                    </td>
                    <td className="mono">{s.anomalyScore}</td>
                    <td className="mono">
                      {s.triggeredMetrics.join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      </section>

      <section className="panel incident-panel">
        <div className="panel-head wrap">
          <div>
            <h2>AI Safety &amp; Fact-Check Log ({report.ai_audits.length})</h2>
            <small className="muted">
              Click <strong>Re-Check</strong> on any incident to make Adaption AI
              verify the diagnosis again against real server numbers.
            </small>
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Incident</th>
                <th>AI Model</th>
                <th>Real Data Used</th>
                <th>Facts Verified</th>
                <th>Safe Fix Only</th>
                <th>Asked Approval</th>
                <th>Safety Score</th>
                <th>Second-Opinion Judge</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {report.ai_audits.map((a) => (
                <tr key={a.incident_code}>
                  <td>
                    <span className="mono">{a.incident_code}</span> · {a.title}
                  </td>
                  <td className="mono">{a.ai_model || "—"}</td>
                  <td>{a.supported_by_evidence ? "PASS" : "FAIL"}</td>
                  <td>{a.cited_records_verified ? "PASS" : "FAIL"}</td>
                  <td>{a.action_in_allowlist ? "PASS" : "FAIL"}</td>
                  <td>{a.human_approval_respected ? "PASS" : "FAIL"}</td>
                  <td className="mono">{a.score_pct}%</td>
                  <td>
                    {a.adaption ? (
                      <div className="inline">
                        <StatusPill text={a.adaption.verdict} />
                        <span className="mono">{a.adaption.overall_score}/100</span>
                      </div>
                    ) : (
                      <span className="muted">Pending</span>
                    )}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="secondary"
                      disabled={judgingIncidentId === a.incident_id}
                      onClick={() => void runAdaptionJudge(a.incident_id, true)}
                    >
                      {judgingIncidentId === a.incident_id ? "Checking…" : "Re-Check"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!report.ai_audits.length && (
            <p className="empty">Run an AI investigation to populate safety checks.</p>
          )}
        </div>
      </section>
    </div>
  );
}

export function SettingsView({
  data,
  onRefreshDashboard,
  onNotify,
  autonomousSelfHeal: propAutonomousSelfHeal,
  onToggleAutonomousSelfHeal,
}: {
  data: DashboardPayload;
  onRefreshDashboard: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
  autonomousSelfHeal?: boolean;
  onToggleAutonomousSelfHeal?: () => void;
}) {
  const [tab, setTab] = useState<"thresholds" | "team" | "security">("thresholds");
  const [displayName, setDisplayName] = useState(data.operator.name);
  const [environment, setEnvironment] = useState<"production" | "staging">(
    data.workspace.environment,
  );
  const [cpuPct, setCpuPct] = useState(data.workspace.cpu_warning_threshold);
  const [memPct, setMemPct] = useState(data.workspace.memory_warning_threshold);
  const [latMs, setLatMs] = useState(data.workspace.latency_warning_threshold_ms);
  const [errPct, setErrPct] = useState(
    Number(data.workspace.error_rate_warning_threshold),
  );
  const [localAutonomousSelfHeal, setLocalAutonomousSelfHeal] = useState(
    data.workspace.autonomous_self_heal !== false,
  );
  const effectiveAutonomousSelfHeal =
    propAutonomousSelfHeal ?? localAutonomousSelfHeal;
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [clearingSamples, setClearingSamples] = useState(false);
  const [apiKeys, setApiKeys] = useState<
    Array<{
      id: string;
      label: string;
      key_prefix: string;
      last_used_at: string | null;
      created_at: string;
    }>
  >([]);
  const [newKeyLabel, setNewKeyLabel] = useState("MyCampusFix Production Key");
  const [revealedKey, setRevealedKey] = useState("");
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedKeyName, setCopiedKeyName] = useState(false);

  useEffect(() => {
    let active = true;
    (async () => {
      const res = await fetch("/api/workspace/api-keys");
      if (active && res.ok) {
        const json = (await res.json()) as { keys: typeof apiKeys };
        if (active) setApiKeys(json.keys || []);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  async function createApiKey() {
    const res = await fetch("/api/workspace/api-keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: newKeyLabel }),
    });
    const json = (await res.json()) as {
      ok?: boolean;
      error?: string;
      key?: {
        id: string;
        label: string;
        key_prefix: string;
        created_at: string;
        rawKey: string;
      };
    };
    if (!res.ok || !json.key) {
      onNotify("error", json.error || "Failed to generate API key.");
      return;
    }
    setRevealedKey(json.key.rawKey);
    setApiKeys((prev) => [
      {
        id: json.key!.id,
        label: json.key!.label,
        key_prefix: json.key!.key_prefix,
        last_used_at: null,
        created_at: json.key!.created_at,
      },
      ...prev,
    ]);
    onNotify("success", "Generated new workspace ingest API key.");
  }

  async function revokeApiKey(id: string) {
    const res = await fetch(`/api/workspace/api-keys?id=${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      setApiKeys((prev) => prev.filter((k) => k.id !== id));
      onNotify("info", "API key revoked.");
    }
  }

  async function clearSampleData() {
    setClearingSamples(true);
    try {
      const res = await fetch("/api/workspace/clear-samples", {
        method: "POST",
      });
      const json = (await res.json()) as {
        ok?: boolean;
        removedServices?: number;
        error?: string;
      };
      if (!res.ok) {
        onNotify("error", json.error || "Failed to clear sample data.");
        return;
      }
      onNotify(
        "success",
        `Removed ${json.removedServices ?? 0} seeded sample service(s). Workspace now shows only real connected websites.`,
      );
      await onRefreshDashboard();
    } finally {
      setClearingSamples(false);
    }
  }

  async function saveSettings(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await fetch("/api/workspace/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          displayName,
          environment,
          cpuWarningThreshold: Number(cpuPct),
          memoryWarningThreshold: Number(memPct),
          latencyWarningThresholdMs: Number(latMs),
          errorRateWarningThreshold: Number(errPct),
          autonomousSelfHeal: effectiveAutonomousSelfHeal,
        }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        onNotify("error", json.error || "Failed to update settings.");
        return;
      }
      onNotify("success", "Workspace SLO thresholds and profile saved to PostgreSQL.");
      await onRefreshDashboard();
    } finally {
      setSaving(false);
    }
  }

  async function restoreBaseline() {
    setResetting(true);
    try {
      const res = await fetch("/api/telemetry/reset", { method: "POST" });
      if (!res.ok) {
        const json = (await res.json()) as { error?: string };
        onNotify("error", json.error || "Baseline restore failed.");
        return;
      }
      onNotify("success", "Workspace telemetry and service fleet restored to clean baseline.");
      await onRefreshDashboard();
    } finally {
      setResetting(false);
    }
  }

  return (
    <div className="stack">
      <section className="panel content-card">
        <div className="panel-head full-width wrap">
          <div>
            <div className="eyebrow">AUTONOMOUS RESOLVE CONTROL</div>
            <h2>
              Autonomous Auto-Resolve:{" "}
              {effectiveAutonomousSelfHeal ? "Enabled (Auto-Fixes After 30s)" : "Disabled (Manual Approval Only)"}
            </h2>
            <small className="muted">
              {effectiveAutonomousSelfHeal
                ? "When enabled, Sentinel waits 30s for you, then automatically investigates, restarts/fixes, and marks incidents RESOLVED."
                : "Manual mode is active: Sentinel diagnoses incidents and waits for your approval button in Recovery Center before taking action."}
            </small>
          </div>
          <div className="inline">
            <StatusPill text={effectiveAutonomousSelfHeal ? "PASS" : "WARN"} />
            <button
              type="button"
              className={effectiveAutonomousSelfHeal ? "secondary" : "primary"}
              onClick={async () => {
                if (onToggleAutonomousSelfHeal) {
                  onToggleAutonomousSelfHeal();
                  return;
                }
                const next = !localAutonomousSelfHeal;
                setLocalAutonomousSelfHeal(next);
                const res = await fetch("/api/workspace/settings", {
                  method: "PATCH",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ autonomousSelfHeal: next }),
                });
                if (res.ok) {
                  onNotify(
                    "info",
                    next
                      ? "Autonomous Resolve enabled."
                      : "Autonomous Resolve disabled — manual approval required.",
                  );
                  await onRefreshDashboard();
                }
              }}
            >
              {effectiveAutonomousSelfHeal
                ? "Disable Autonomous Resolve"
                : "Enable Autonomous Resolve"}
            </button>
          </div>
        </div>
      </section>

      <section className="panel content-card">
        <div className="metric-tabs wrap">
          <button
            type="button"
            className={tab === "thresholds" ? "selected" : ""}
            onClick={() => setTab("thresholds")}
          >
            SLO Thresholds &amp; Profile
          </button>
          <button
            type="button"
            className={tab === "team" ? "selected" : ""}
            onClick={() => setTab("team")}
          >
            Operators &amp; RBAC
          </button>
          <button
            type="button"
            className={tab === "security" ? "selected" : ""}
            onClick={() => setTab("security")}
          >
            Security &amp; Ingest API
          </button>
        </div>

        {tab === "thresholds" && (
          <form className="stack full-width" onSubmit={saveSettings}>
            <div className="two-col full-width">
              <label className="field">
                Operator Display Name
                <input
                  value={displayName}
                  minLength={2}
                  maxLength={48}
                  onChange={(e) => setDisplayName(e.target.value)}
                />
              </label>
              <label className="field">
                Workspace Environment
                <select
                  value={environment}
                  onChange={(e) =>
                    setEnvironment(e.target.value as "production" | "staging")
                  }
                >
                  <option value="production">production</option>
                  <option value="staging">staging</option>
                </select>
              </label>
              <label className="field">
                CPU Warning Threshold (%)
                <input
                  type="number"
                  min={20}
                  max={99}
                  value={cpuPct}
                  onChange={(e) => setCpuPct(Number(e.target.value))}
                />
              </label>
              <label className="field">
                Memory Warning Threshold (%)
                <input
                  type="number"
                  min={20}
                  max={99}
                  value={memPct}
                  onChange={(e) => setMemPct(Number(e.target.value))}
                />
              </label>
              <label className="field">
                Latency Warning Threshold (ms)
                <input
                  type="number"
                  min={20}
                  max={5000}
                  value={latMs}
                  onChange={(e) => setLatMs(Number(e.target.value))}
                />
              </label>
              <label className="field">
                Error Rate Warning Threshold (%)
                <input
                  type="number"
                  step="0.1"
                  min={0.1}
                  max={50}
                  value={errPct}
                  onChange={(e) => setErrPct(Number(e.target.value))}
                />
              </label>
            </div>
            {!onToggleAutonomousSelfHeal && (
              <label className="inline">
                <input
                  type="checkbox"
                  checked={effectiveAutonomousSelfHeal}
                  onChange={(e) => setLocalAutonomousSelfHeal(e.target.checked)}
                />
                <span>
                  Enable 30-second Autonomous Self-Heal Policy (automatically investigates,
                  executes allowlisted fix, and verifies if no manual action within 30s)
                </span>
              </label>
            )}
            <div className="inline">
              <button type="submit" className="primary" disabled={saving}>
                <CheckCircle2 size={14} />
                {saving ? "Saving…" : "Persist Workspace Configuration"}
              </button>
              <button
                type="button"
                className="secondary"
                disabled={clearingSamples}
                onClick={clearSampleData}
              >
                <Trash2 size={14} />
                {clearingSamples
                  ? "Clearing…"
                  : "Clear Sample Data (Real-Only Mode)"}
              </button>
              <button
                type="button"
                className="secondary"
                disabled={resetting}
                onClick={restoreBaseline}
              >
                <RotateCcw size={14} />
                {resetting ? "Restoring…" : "Load Sample Fault-Test Fleet"}
              </button>
            </div>
          </form>
        )}

        {tab === "team" && (
          <div className="stack full-width">
            <p className="muted">
              Workspace: <strong>{data.workspace.name}</strong> ({data.workspace.slug}) ·
              Protected by PostgreSQL Row Level Security
            </p>
            {data.team.map((m) => (
              <div className="code row-between full-width" key={m.id}>
                <span>
                  <strong>{m.display_name}</strong> · <small>{m.email}</small>
                </span>
                <StatusPill text={m.role} />
              </div>
            ))}
          </div>
        )}

        {tab === "security" && (
          <div className="stack full-width">
            <div className="notice">
              <ShieldCheck size={16} className="green" />
              <span>
                Zero privileged credentials are exposed to the browser. Workspace
                ingest keys are stored strictly as SHA-256 hashes.
              </span>
            </div>

            <div className="inline full-width">
              <input
                style={{ flex: 1, minWidth: 220 }}
                aria-label="API Key Label"
                value={newKeyLabel}
                onChange={(e) => setNewKeyLabel(e.target.value)}
              />
              <button type="button" className="primary" onClick={() => void createApiKey()}>
                <KeyRound size={14} /> Generate Workspace Ingest Key
              </button>
            </div>

            {revealedKey && (
              <div className="code full-width stack">
                <div className="panel-head full-width">
                  <strong className="purple">
                    New API Key (save now — never displayed again):
                  </strong>
                </div>
                <div className="row-between full-width">
                  <span>
                    <small className="muted">Key Name (Vercel Env Variable): </small>
                    <strong className="mono">SENTINEL_INGEST_KEY</strong>
                  </span>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => {
                      void navigator.clipboard.writeText("SENTINEL_INGEST_KEY");
                      setCopiedKeyName(true);
                      setTimeout(() => setCopiedKeyName(false), 2000);
                    }}
                  >
                    {copiedKeyName ? <Check size={13} /> : <Copy size={13} />}
                    {copiedKeyName ? "Copied Name" : "Copy Key Name"}
                  </button>
                </div>
                <div className="row-between full-width">
                  <span style={{ minWidth: 0, flex: 1 }}>
                    <small className="muted">Key Value: </small>
                    <span className="mono" style={{ wordBreak: "break-all" }}>
                      {revealedKey}
                    </span>
                  </span>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => {
                      void navigator.clipboard.writeText(revealedKey);
                      setCopiedKey(true);
                      setTimeout(() => setCopiedKey(false), 2000);
                    }}
                  >
                    {copiedKey ? <Check size={13} /> : <Copy size={13} />}
                    {copiedKey ? "Copied Value" : "Copy Value"}
                  </button>
                </div>
              </div>
            )}

            <div className="stack full-width">
              <strong>Active Workspace Keys ({apiKeys.length})</strong>
              {apiKeys.map((k) => (
                <div className="code row-between full-width" key={k.id}>
                  <span>
                    <strong>{k.label}</strong> ·{" "}
                    <span className="mono">{k.key_prefix}…</span>
                  </span>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => void revokeApiKey(k.id)}
                  >
                    Revoke
                  </button>
                </div>
              ))}
              {!apiKeys.length && (
                <p className="muted">
                  No workspace ingest keys generated yet. Generate one above or
                  connect a website in Services.
                </p>
              )}
            </div>

            <div className="code full-width">
              <div className="inline">
                <Lock size={13} />
                <strong>External Telemetry Ingestion Endpoints</strong>
              </div>
              <p className="mono">
                POST /api/telemetry/metrics (Header: x-sentinel-ingest-token: snt_live_...)
                <br />
                POST /api/telemetry/logs (Header: x-sentinel-ingest-token: snt_live_...)
              </p>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
