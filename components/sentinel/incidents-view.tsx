"use client";

import { useEffect, useState } from "react";
import {
  ArrowLeft,
  ListFilter,
  Search,
  ShieldAlert,
  Sparkles,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  History,
  Database,
  Network,
  Wand2,
} from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ReferenceLine } from "recharts";
import { ChartContainer, ChartTooltipContent } from "@/components/ui/chart";
import {
  CloudProofPanel,
  SmartStrategyPanel,
  StatusPill,
  formatShortDateTime,
  formatUtcTime,
  getFriendlyActionName,
  type SentinelPage,
} from "./ui-helpers";
import type { IncidentBundle } from "@/lib/sentinel/incident-loader";
import type { IncidentRecord } from "@/lib/sentinel/types";

export function IncidentsView({
  incidents,
  selectedIncidentId,
  detailOpen,
  onOpenDetail,
  onCloseDetail,
  onNavigate,
  onRefreshDashboard,
  onNotify,
  onAutoFixIncident,
  autonomousSelfHeal,
  onToggleAutonomousSelfHeal,
  nowMs,
}: {
  incidents: IncidentRecord[];
  selectedIncidentId: string;
  detailOpen: boolean;
  onOpenDetail: (id: string) => void;
  onCloseDetail: () => void;
  onNavigate: (p: SentinelPage) => void;
  onRefreshDashboard: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
  onAutoFixIncident: (incidentId: string) => Promise<boolean>;
  autonomousSelfHeal: boolean;
  onToggleAutonomousSelfHeal: () => void;
  nowMs: number;
}) {
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [bundle, setBundle] = useState<IncidentBundle | null>(null);
  const [loading, setLoading] = useState(false);
  const [investigating, setInvestigating] = useState(false);
  const [fixingId, setFixingId] = useState("");
  const [fixingAll, setFixingAll] = useState(false);
  const [clearingFailed, setClearingFailed] = useState(false);
  const [showAllIncidents, setShowAllIncidents] = useState(false);
  const [showAllAudit, setShowAllAudit] = useState(false);

  useEffect(() => {
    if (!detailOpen || !selectedIncidentId) return;
    let active = true;
    (async () => {
      try {
        const res = await fetch(`/api/incidents/${encodeURIComponent(selectedIncidentId)}`);
        if (active && res.ok) {
          const payload = (await res.json()) as IncidentBundle;
          if (active) setBundle(payload);
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [detailOpen, selectedIncidentId]);

  async function triggerAiInvestigation() {
    if (!bundle) return;
    setInvestigating(true);
    try {
      const res = await fetch(
        `/api/incidents/${bundle.incident.id}/investigate`,
        { method: "POST" },
      );
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        investigation?: { model: string; status: string };
        bundle?: IncidentBundle;
      };
      if (!res.ok) {
        onNotify("error", json.error || "AI investigation failed.");
        return;
      }
      if (json.bundle) setBundle(json.bundle);
      onNotify(
        "success",
        `AI root-cause analysis completed (${json.investigation?.model ?? "gemini"}).`,
      );
      await onRefreshDashboard();
    } finally {
      setInvestigating(false);
    }
  }

  async function runSingleAutoFix(id: string) {
    setFixingId(id);
    try {
      await onAutoFixIncident(id);
      if (detailOpen && selectedIncidentId === id) {
        const res = await fetch(`/api/incidents/${encodeURIComponent(id)}`);
        if (res.ok) setBundle((await res.json()) as IncidentBundle);
      }
    } finally {
      setFixingId("");
    }
  }

  async function runAutoFixAll(openRows: IncidentRecord[]) {
    if (!openRows.length) return;
    setFixingAll(true);
    let resolvedCount = 0;
    try {
      for (const inc of openRows) {
        setFixingId(inc.id);
        const ok = await onAutoFixIncident(inc.id);
        if (ok) resolvedCount += 1;
      }
      onNotify(
        resolvedCount === openRows.length ? "success" : "info",
        `Autonomous Fix All finished: ${resolvedCount}/${openRows.length} incident(s) resolved.`,
      );
    } finally {
      setFixingId("");
      setFixingAll(false);
    }
  }

  async function clearFailedIncidents() {
    setClearingFailed(true);
    try {
      const res = await fetch("/api/incidents/clear-failed", { method: "POST" });
      const json = (await res.json()) as { clearedCount?: number; error?: string };
      if (!res.ok) {
        onNotify("error", json.error || "Failed to clear stale incidents.");
        return;
      }
      onNotify(
        "success",
        `Cleared ${json.clearedCount ?? 0} stale failed incident(s) and restored healthy status.`,
      );
      await onRefreshDashboard();
    } finally {
      setClearingFailed(false);
    }
  }

  if (detailOpen && selectedIncidentId) {
    if (loading && !bundle) {
      return (
        <section className="panel content-card">
          <p>Loading full 14-section incident telemetry dossier…</p>
        </section>
      );
    }

    if (!bundle) {
      return (
        <section className="panel content-card">
          <button type="button" className="secondary" onClick={onCloseDetail}>
            <ArrowLeft size={14} /> Back to Incidents
          </button>
          <p className="empty">Incident record could not be loaded.</p>
        </section>
      );
    }

    const inc = bundle.incident;
    const latestRun =
      (inc.status === "RESOLVED"
        ? bundle.remediationRuns.find((r) => r.verification_status === "passed") ??
          bundle.remediationRuns.find((r) => r.execution_status === "succeeded")
        : null) ??
      bundle.remediationRuns[0] ??
      null;

    // Identify the exact anomalous metric & threshold that caused this incident
    const alertMetricNames = new Set(bundle.alerts.map((a) => a.metric_name));
    const lowerTitle = `${inc.title} ${inc.summary}`.toLowerCase();
    const focusMetric: "cpu" | "memory" | "errors" | "latency" =
      alertMetricNames.has("cpu_pct") || lowerTitle.includes("cpu")
        ? "cpu"
        : alertMetricNames.has("memory_pct") || lowerTitle.includes("memory")
          ? "memory"
          : alertMetricNames.has("error_rate_pct") || lowerTitle.includes("error")
            ? "errors"
            : "latency";

    const matchingAlert =
      bundle.alerts.find((a) =>
        focusMetric === "cpu"
          ? a.metric_name === "cpu_pct"
          : focusMetric === "memory"
            ? a.metric_name === "memory_pct"
            : focusMetric === "errors"
              ? a.metric_name === "error_rate_pct"
              : a.metric_name === "latency_ms",
      ) ?? bundle.alerts[0];
    const limitValue = matchingAlert ? Number(matchingAlert.threshold_value) : null;

    // Group into clean 5-second buckets using peak values during anomalies so mixed probe/push rows don't create noisy zigzags
    const focusLabel =
      focusMetric === "cpu"
        ? "CPU Usage (%)"
        : focusMetric === "memory"
          ? "Memory Usage (%)"
          : focusMetric === "errors"
            ? "Error Rate (%)"
            : "Response Speed (ms)";

    const bucketMap = new Map<
      string,
      { time: string; value: number; isAnomalous: boolean; count: number; sum: number }
    >();
    const rawSamples = bundle.metrics;
    // Focus tightly around anomalous activity (+/- 4 samples) when there are many noisy normal samples
    const firstAnomIdx = rawSamples.findIndex((m) => m.is_anomalous);
    const lastAnomIdx = rawSamples.reduce(
      (acc, m, idx) => (m.is_anomalous ? idx : acc),
      -1,
    );
    const scopedSamples =
      firstAnomIdx >= 0
        ? rawSamples.slice(
            Math.max(0, firstAnomIdx - 3),
            Math.min(rawSamples.length, lastAnomIdx + 5),
          )
        : rawSamples.slice(-16);

    for (const m of scopedSamples) {
      if (focusMetric === "cpu" && (m.cpu_pct === null || m.cpu_pct === undefined)) {
        continue;
      }
      if (focusMetric === "memory" && (m.memory_pct === null || m.memory_pct === undefined)) {
        continue;
      }
      const val =
        focusMetric === "cpu"
          ? Number(m.cpu_pct)
          : focusMetric === "memory"
            ? Number(m.memory_pct)
            : focusMetric === "errors"
              ? Number(m.error_rate_pct)
              : Number(m.latency_ms);
      // Skip unrelated 0ms push rows on latency view or 0% probe-only rows on CPU/Memory view
      if (focusMetric === "latency" && m.source === "telemetry_api" && val <= 5) {
        continue;
      }
      if ((focusMetric === "cpu" || focusMetric === "memory") && m.source === "probe" && val === 0) {
        continue;
      }

      const dt = new Date(m.recorded_at);
      dt.setUTCMilliseconds(0);
      dt.setUTCSeconds(Math.floor(dt.getUTCSeconds() / 5) * 5);
      const bucketKey = dt.toISOString();
      const timeLabel = dt.toISOString().slice(11, 19);
      const cur = bucketMap.get(bucketKey);
      if (!cur) {
        bucketMap.set(bucketKey, {
          time: timeLabel,
          value: val,
          isAnomalous: Boolean(m.is_anomalous),
          count: 1,
          sum: val,
        });
      } else {
        cur.count += 1;
        cur.sum += val;
        if (m.is_anomalous || val > cur.value) {
          cur.isAnomalous = cur.isAnomalous || Boolean(m.is_anomalous);
          cur.value = Math.max(cur.value, val);
        }
      }
    }

    const chartData = Array.from(bucketMap.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([, b]) => ({
        time: `${b.time} UTC`,
        Value: b.isAnomalous ? Number(b.value.toFixed(1)) : Number((b.sum / b.count).toFixed(1)),
      }));

    return (
      <div className="stack">
        {/* 1. Incident Overview */}
        <section className="panel content-card">
          <div className="panel-head full-width">
            <button type="button" className="secondary" onClick={onCloseDetail}>
              <ArrowLeft size={14} /> Back to Incident Queue
            </button>
            <div className="inline">
              {inc.status !== "RESOLVED" && (
                <button
                  type="button"
                  className="primary"
                  disabled={fixingId === inc.id}
                  onClick={() => void runSingleAutoFix(inc.id)}
                >
                  <Wand2 size={14} />
                  {fixingId === inc.id
                    ? "Auto-Fixing…"
                    : "1-Click Auto-Fix"}
                </button>
              )}
              <button
                type="button"
                className="secondary"
                disabled={investigating}
                onClick={triggerAiInvestigation}
              >
                <Sparkles size={14} />
                {investigating
                  ? "Investigating with Gemini…"
                  : inc.ai_status === "pending"
                    ? "Run Gemini Investigation"
                    : "Re-run AI Investigation"}
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() => onNavigate("Recovery Center")}
              >
                <RotateCcw size={14} /> Open Recovery Center
              </button>
            </div>
          </div>

          <div className="inline">
            <span className="mono purple">{inc.incident_code}</span>
            <StatusPill text={inc.severity} />
            <StatusPill text={inc.status} />
            {inc.mttr_seconds && (
              <span className="mono muted">MTTR: {inc.mttr_seconds}s</span>
            )}
          </div>
          <h2>{inc.title}</h2>
          <p>{inc.summary}</p>
          <div className="info-grid">
            <div>
              <small>Primary Service</small>
              <b>{bundle.service.name}</b>
            </div>
            <div>
              <small>Assigned Operator</small>
              <b>{inc.assigned_to}</b>
            </div>
            <div>
              <small>Detected At</small>
              <b className="mono">{formatShortDateTime(inc.detected_at)}</b>
            </div>
            <div>
              <small>Resolved At</small>
              <b className="mono">{formatShortDateTime(inc.resolved_at)}</b>
            </div>
          </div>
        </section>

        {/* 2. Affected Services & 3. Incident Timeline */}
        <div className="two-col">
          <section className="panel content-card">
            <div className="panel-name">
              <Network size={16} />
              <h3>2. Affected Services &amp; Dependency Impact</h3>
            </div>
            <div className="stack full-width">
              {bundle.affectedServices.map((item) => (
                <div className="code row-between" key={item.service.id}>
                  <span>
                    <strong>{item.service.name}</strong> ·{" "}
                    <small>{item.relationship}</small>
                  </span>
                  <StatusPill text={item.service.status} />
                </div>
              ))}
            </div>
          </section>

          <section className="panel content-card">
            <div className="panel-name">
              <History size={16} />
              <h3>3. Recent Activity ({bundle.auditLogs.length})</h3>
            </div>
            <div className="timeline-list">
              {bundle.auditLogs
                .slice(0, showAllAudit ? bundle.auditLogs.length : 3)
                .map((evt) => (
                  <div className="timeline-item" key={evt.id}>
                    <div className="timeline-meta">
                      <StatusPill text={evt.event_type} />
                      <small className="mono">{formatUtcTime(evt.created_at)}</small>
                    </div>
                    <p>{evt.summary}</p>
                  </div>
                ))}
              {bundle.auditLogs.length > 3 && (
                <button
                  type="button"
                  className="secondary"
                  onClick={() => setShowAllAudit((v) => !v)}
                >
                  {showAllAudit
                    ? "Show less (3)"
                    : `Show all (${bundle.auditLogs.length})`}
                </button>
              )}
            </div>
          </section>
        </div>

        {/* 4. Related Alerts & 5. Relevant Operational Logs */}
        <div className="two-col">
          <section className="panel content-card">
            <h3>4. Related Threshold Alerts ({bundle.alerts.length})</h3>
            <div className="stack full-width">
              {bundle.alerts.slice(0, 3).map((a) => (
                <div className="code" key={a.id}>
                  <div className="inline">
                    <StatusPill text={a.severity} />
                    <StatusPill text={a.status} />
                    <small className="mono">{formatUtcTime(a.triggered_at)}</small>
                  </div>
                  <p>{a.title}</p>
                </div>
              ))}
              {!bundle.alerts.length && (
                <p className="muted">No alerts linked to this incident.</p>
              )}
            </div>
          </section>

          <section className="panel content-card">
            <h3>5. Recent Logs ({bundle.logs.length})</h3>
            <div className="stack full-width">
              {bundle.logs.slice(0, 3).map((l) => (
                <div className="log-entry" key={l.id}>
                  <div className="log-row-static">
                    <small className="mono">{formatUtcTime(l.logged_at)}</small>
                    <StatusPill text={l.level} />
                    <span>{l.message}</span>
                  </div>
                </div>
              ))}
              {!bundle.logs.length && (
                <p className="muted">No correlated logs captured.</p>
              )}
            </div>
          </section>
        </div>

        {/* 6. Focused Anomaly Telemetry Window */}
        <section className="panel content-card">
          <div className="panel-head full-width wrap">
            <div>
              <h3>6. Anomaly Window — {focusLabel}</h3>
              <small className="muted">
                Shows only the affected metric around when {inc.incident_code} happened (
                {formatUtcTime(inc.detected_at)} UTC)
                {limitValue !== null ? ` · Alert limit: ${limitValue}` : ""}
              </small>
            </div>
            <div className="legend">
              <span>
                <i style={{ background: "var(--chart-1)" }} /> {focusLabel}
              </span>
              {limitValue !== null && (
                <span>
                  <i style={{ background: "var(--red)" }} /> Alert Limit ({limitValue})
                </span>
              )}
            </div>
          </div>
          {chartData.length > 0 ? (
            <ChartContainer
              className="main-chart"
              initialDimension={{ width: 640, height: 220 }}
              config={{
                Value: { label: focusLabel, color: "var(--chart-1)" },
              }}
            >
              <AreaChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 4" />
                <XAxis dataKey="time" minTickGap={28} tickLine={false} axisLine={false} />
                <YAxis
                  tickLine={false}
                  axisLine={false}
                  domain={
                    focusMetric === "cpu" || focusMetric === "memory"
                      ? [0, 100]
                      : [0, "auto"]
                  }
                />
                <Tooltip content={<ChartTooltipContent />} />
                {limitValue !== null && (
                  <ReferenceLine
                    y={limitValue}
                    stroke="var(--red)"
                    strokeDasharray="4 4"
                    strokeWidth={1.5}
                  />
                )}
                <Area
                  type="monotone"
                  dataKey="Value"
                  stroke="var(--chart-1)"
                  fill="var(--chart-1)"
                  fillOpacity={0.2}
                  strokeWidth={2}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ChartContainer>
          ) : (
            <p className="empty">No anomaly samples found in this incident window.</p>
          )}
        </section>

        {/* 7, 8, 9, 10: AI Root-Cause Analysis, Supporting Evidence, Confidence, Alternatives */}
        <div className="two-col">
          <section className="panel content-card">
            <div className="eyebrow">
              <Sparkles size={12} /> 7 &amp; 9. AI ROOT-CAUSE HYPOTHESIS &amp; CONFIDENCE
            </div>
            <h3>
              {inc.ai_root_cause ||
                "AI investigation pending — run Gemini RCA to generate structured diagnosis."}
            </h3>
            <div className="info-grid">
              <div>
                <small>Model &amp; Mode</small>
                <b className="mono">{inc.ai_model || "Not executed yet"}</b>
              </div>
              <div>
                <small>9. Confidence Score</small>
                <b>
                  {inc.ai_confidence !== null
                    ? `${Math.round(inc.ai_confidence * 100)}%`
                    : "Pending"}
                </b>
              </div>
            </div>
            {inc.ai_raw_report?.uncertainty_note && (
              <div className="notice">
                <AlertTriangle size={14} />
                <span>{inc.ai_raw_report.uncertainty_note}</span>
              </div>
            )}
            {(inc.ai_alternative_causes ?? []).length > 0 && (
              <details>
                <summary className="muted">
                  10. Other Possible Causes ({inc.ai_alternative_causes.length})
                </summary>
                <div className="stack full-width" style={{ marginTop: 8 }}>
                  {inc.ai_alternative_causes.map((alt, i) => (
                    <div className="code" key={i}>
                      {i + 1}. {alt}
                    </div>
                  ))}
                </div>
              </details>
            )}
          </section>

          <section className="panel content-card">
            <div className="eyebrow">
              <Database size={12} /> 8. VERIFIED EVIDENCE RECEIPTS ({bundle.evidence.length})
            </div>
            <small className="muted">
              Saved facts from telemetry &amp; logs so AI guesses stay grounded.
            </small>
            <div className="stack full-width">
              {bundle.evidence.slice(0, 3).map((ev) => (
                <div className="code" key={ev.id}>
                  <div className="inline">
                    <StatusPill text={ev.evidence_type} />
                    <small className="mono muted">{ev.reference_id.slice(0, 12)}</small>
                  </div>
                  <strong>{ev.title}</strong>
                  <p>{ev.summary}</p>
                </div>
              ))}
              {!bundle.evidence.length && (
                <p className="muted">No telemetry evidence items attached yet.</p>
              )}
            </div>
          </section>
        </div>

        {/* 11, 12, 13, 14: Recommended Remediation, Recovery Status, Verification Results, Audit History */}
        <div className="two-col">
          <section className="panel content-card">
            <h3>11 &amp; 12. Fix Plan &amp; Website Impact</h3>
            <SmartStrategyPanel strategy={inc.ai_raw_report?.smart_remediation_strategy} />
            <CloudProofPanel proof={inc.ai_raw_report?.last_execution_proof} />
            {latestRun ? (
              <div className="stack full-width">
                <div className="info-grid">
                  <div>
                    <small>Safe Action</small>
                    <b>{getFriendlyActionName(latestRun.action_id)}</b>
                  </div>
                  <div>
                    <small>Approval Status</small>
                    <StatusPill text={latestRun.approval_status} />
                  </div>
                  <div>
                    <small>Execution Status</small>
                    <StatusPill text={latestRun.execution_status} />
                  </div>
                  <div>
                    <small>Verification Status</small>
                    <StatusPill text={latestRun.verification_status} />
                  </div>
                </div>
                <p>{latestRun.reason}</p>
                <small className="muted">Expected outcome: {latestRun.expected_result}</small>
                <button
                  type="button"
                  className="primary"
                  onClick={() => onNavigate("Recovery Center")}
                >
                  Manage in Recovery Center
                </button>
              </div>
            ) : (
              <p className="muted">
                No remediation plan staged yet. Run Gemini investigation to generate an
                allowlisted recovery plan.
              </p>
            )}
          </section>

          <section className="panel content-card">
            <h3>13. Verification Results &amp; 14. Complete Audit History</h3>
            {latestRun?.verification_checks?.length ? (
              <div className="stack full-width">
                <div className="notice">
                  <CheckCircle2 size={15} />
                  <span>{latestRun.verification_summary}</span>
                </div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Probe</th>
                        <th>Healthy</th>
                        <th>Latency</th>
                        <th>CPU</th>
                        <th>Errors</th>
                      </tr>
                    </thead>
                    <tbody>
                      {latestRun.verification_checks.map((c) => (
                        <tr key={c.sample}>
                          <td className="mono">#{c.sample}</td>
                          <td>
                            <StatusPill text={c.healthy ? "passed" : "failed"} />
                          </td>
                          <td className="mono">{c.latency_ms}ms</td>
                          <td className="mono">
                            {c.cpu_pct === null || c.cpu_pct === undefined
                              ? "Agent N/A"
                              : `${c.cpu_pct}%`}
                          </td>
                          <td className="mono">{c.error_rate_pct}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <p className="muted">
                Verification checks execute after controlled remediation runs.
              </p>
            )}
            <details className="full-width">
              <summary className="muted">
                14. Full Audit History ({bundle.auditLogs.length})
              </summary>
              <div className="stack full-width" style={{ marginTop: 8 }}>
                {bundle.auditLogs.slice(0, 8).map((a) => (
                  <div className="code" key={a.id}>
                    <small className="mono">{formatUtcTime(a.created_at)}</small> ·{" "}
                    <strong>{a.event_type}</strong> — {a.summary}
                  </div>
                ))}
              </div>
            </details>
          </section>
        </div>
      </div>
    );
  }

  const filtered = incidents.filter((inc) => {
    const matchesSev =
      severityFilter === "all" || inc.severity === severityFilter;
    const matchesStatus =
      statusFilter === "all" || inc.status === statusFilter;
    const matchesQuery =
      !searchQuery.trim() ||
      `${inc.incident_code} ${inc.title} ${inc.service_name} ${inc.summary}`
        .toLowerCase()
        .includes(searchQuery.toLowerCase());
    return matchesSev && matchesStatus && matchesQuery;
  });

  const openFiltered = filtered.filter(
    (i) => i.status !== "RESOLVED" && i.status !== "FAILED",
  );
  const failedFiltered = filtered.filter((i) => i.status === "FAILED");
  const isFilteredView =
    severityFilter !== "all" || statusFilter !== "all" || searchQuery.trim().length > 0;
  const visibleRows =
    showAllIncidents || isFilteredView ? filtered : filtered.slice(0, 5);

  return (
    <section className="panel incident-panel">
      <div className="panel-head wrap">
        <div className="panel-name">
          <ShieldAlert />
          <h2>Incident Management Queue</h2>
          <span className="count">{filtered.length}</span>
        </div>

        <div className="inline">
          <button
            type="button"
            className="secondary"
            onClick={onToggleAutonomousSelfHeal}
            title="Automatically remediate & verify open incidents after 30s if no operator acts"
          >
            <i
              className={`status-dot ${autonomousSelfHeal ? "green pulse-dot" : "amber"}`}
            />
            {autonomousSelfHeal ? "Auto-Heal 30s ON" : "Auto-Heal 30s OFF"}
          </button>
          {openFiltered.length > 0 && (
            <button
              type="button"
              className="primary"
              disabled={fixingAll || Boolean(fixingId)}
              onClick={() => void runAutoFixAll(openFiltered)}
            >
              <Wand2 size={13} />
              {fixingAll
                ? "Auto-Fixing All…"
                : `Auto-Fix All Open (${openFiltered.length})`}
            </button>
          )}
          {failedFiltered.length > 0 && (
            <button
              type="button"
              className="secondary"
              disabled={clearingFailed}
              onClick={() => void clearFailedIncidents()}
            >
              <CheckCircle2 size={13} />
              {clearingFailed
                ? "Clearing…"
                : `Clear Failed (${failedFiltered.length})`}
            </button>
          )}
          <div className="search-inline">
            <Search size={14} />
            <input
              aria-label="Search incidents"
              placeholder="Search code, title, service…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          <label className="range">
            <ListFilter size={13} />
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="all">All Statuses</option>
            <option value="DETECTED">DETECTED</option>
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="AWAITING_APPROVAL">AWAITING APPROVAL</option>
            <option value="EXECUTING">EXECUTING</option>
            <option value="VERIFYING">VERIFYING</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="FAILED">FAILED</option>
          </select>
        </div>
      </div>

      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Incident</th>
              <th>Severity</th>
              <th>Affected Service</th>
              <th>Lifecycle Status</th>
              <th>AI Diagnosis</th>
              <th>MTTR</th>
              <th>Detected</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {visibleRows.map((inc) => (
              <tr key={inc.id} onClick={() => onOpenDetail(inc.id)}>
                <td>
                  <span className="incident-title">{inc.title}</span>
                  <small className="mono block muted">{inc.incident_code}</small>
                </td>
                <td>
                  <StatusPill text={inc.severity} />
                </td>
                <td>{inc.service_name}</td>
                <td>
                  <StatusPill text={inc.status} />
                </td>
                <td>
                  <StatusPill text={inc.ai_status} />
                </td>
                <td className="mono">
                  {inc.mttr_seconds ? `${inc.mttr_seconds}s` : "—"}
                </td>
                <td className="mono">{formatUtcTime(inc.detected_at)}</td>
                <td onClick={(e) => e.stopPropagation()}>
                  {inc.status !== "RESOLVED" ? (
                    <div className="inline">
                      <button
                        type="button"
                        className="primary"
                        style={{ padding: "4px 9px", fontSize: 11 }}
                        disabled={fixingId === inc.id || fixingAll}
                        onClick={() => void runSingleAutoFix(inc.id)}
                      >
                        <Wand2 size={12} />
                        {fixingId === inc.id ? "Fixing…" : "Auto-Fix"}
                      </button>
                      {autonomousSelfHeal &&
                        ["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL"].includes(
                          inc.status,
                        ) && (
                          <small className="mono purple">
                            {(() => {
                              const rem = Math.max(
                                0,
                                30 -
                                  Math.floor(
                                    (nowMs - new Date(inc.detected_at).getTime()) /
                                      1000,
                                  ),
                              );
                              return rem > 0 ? `Auto ${rem}s` : "Escalate ready";
                            })()}
                          </small>
                        )}
                      {inc.status === "FAILED" && (
                        <small className="mono red">Needs review</small>
                      )}
                    </div>
                  ) : (
                    <span className="mono green">Resolved</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!filtered.length && (
          <p className="empty">No incidents match the selected filters.</p>
        )}
        {filtered.length > 5 && !isFilteredView && (
          <div className="inline" style={{ marginTop: 10 }}>
            <button
              type="button"
              className="secondary"
              onClick={() => setShowAllIncidents((v) => !v)}
            >
              {showAllIncidents
                ? "Show less (latest 5)"
                : `Show all (${filtered.length})`}
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
