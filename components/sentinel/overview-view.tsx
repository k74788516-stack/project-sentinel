"use client";

import { useId, useState } from "react";
import {
  Activity,
  ShieldAlert,
  Gauge,
  AlertOctagon,
  ShieldCheck,
  Timer,
  TrendingUp,
  Clock3,
  ChartNoAxesCombined,
  Radio,
  ArrowUpRight,
  Sparkles,
  History,
  Globe,
  RefreshCw,
  Wand2,
} from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip } from "recharts";
import { ChartContainer, ChartTooltipContent } from "@/components/ui/chart";
import { StatusPill, formatUtcTime, type SentinelPage } from "./ui-helpers";
import type {
  AuditLogEntry,
  IncidentRecord,
  MonitoredService,
} from "@/lib/sentinel/types";

export interface DashboardPayload {
  workspace: {
    id: string;
    slug: string;
    name: string;
    environment: "production" | "staging";
    cpu_warning_threshold: number;
    memory_warning_threshold: number;
    latency_warning_threshold_ms: number;
    error_rate_warning_threshold: number;
    auto_investigate: boolean;
    auto_probe_enabled?: boolean;
    autonomous_self_heal?: boolean;
  };
  operator: {
    id: string;
    name: string;
    email: string;
    role: string;
  };
  team: Array<{ id: string; display_name: string; email: string; role: string }>;
  kpis: {
    availabilityPct: number;
    activeIncidents: number;
    criticalIncidents: number;
    avgResponseMs: number;
    errorRatePct: number;
    successfulRecoveries: number;
    totalExecutions: number;
    mttrMinutes: number;
    monitoredServices: number;
    healthyServices: number;
  };
  services: MonitoredService[];
  dependencies: Array<{
    id: string;
    source_service_id: string;
    target_service_id: string;
    dependency_type: string;
    criticality: string;
  }>;
  chartSeries: Array<{
    time: string;
    CPU: number | null;
    Memory: number | null;
    Latency: number;
    Errors: number;
    Throughput: number;
  }>;
  incidents: IncidentRecord[];
  alerts: Array<{
    id: string;
    service_id: string;
    incident_id: string | null;
    metric_name: string;
    observed_value: number;
    threshold_value: number;
    z_score: number;
    severity: string;
    status: string;
    title: string;
    triggered_at: string;
  }>;
  remediationRuns: Array<{
    id: string;
    incident_id: string;
    service_id: string;
    action_id: string;
    reason: string;
    expected_result: string;
    risk_level: string;
    idempotency_key: string;
    approval_status: string;
    execution_status: string;
    verification_status: string;
    before_metrics: Record<string, number | null> | null;
    after_metrics: Record<string, number | null> | null;
    verification_checks: Array<{
      sample: number;
      healthy: boolean;
      latency_ms: number;
      cpu_pct: number | null;
      memory_pct: number | null;
      error_rate_pct: number;
      reason?: string;
    }>;
    verification_summary: string | null;
    created_by: string;
    executed_at: string | null;
    verified_at: string | null;
    created_at: string;
  }>;
  auditLogs: AuditLogEntry[];
  aiOperationsSummary: {
    health_status: string;
    most_critical_incident: string;
    recent_recovery_activity: string;
    operational_risk: string;
  };
}

export function OverviewView({
  data,
  rangeHours,
  onChangeRange,
  chartTab,
  onChangeChartTab,
  onSelectService,
  onSelectIncident,
  onNavigate,
  onOpenConnect,
  onProbeAll,
  probingAll,
  autoProbe,
  onToggleAutoProbe,
  liveStream,
  onToggleLiveStream,
  onAutoFixIncident,
  autonomousSelfHeal,
  onToggleAutonomousSelfHeal,
  nowMs,
}: {
  data: DashboardPayload;
  rangeHours: number;
  onChangeRange: (h: number) => void;
  chartTab?: number;
  onChangeChartTab?: (t: number) => void;
  onSelectService: (s: MonitoredService) => void;
  onSelectIncident: (inc: IncidentRecord) => void;
  onNavigate: (p: SentinelPage) => void;
  onOpenConnect: () => void;
  onProbeAll: () => void;
  probingAll: boolean;
  autoProbe: boolean;
  onToggleAutoProbe: () => void;
  liveStream: boolean;
  onToggleLiveStream: () => void;
  onAutoFixIncident: (incidentId: string) => Promise<boolean>;
  autonomousSelfHeal: boolean;
  onToggleAutonomousSelfHeal: () => void;
  nowMs: number;
}) {
  const [localTab, setLocalTab] = useState(0);
  const tab = chartTab ?? localTab;
  const setTab = onChangeChartTab ?? setLocalTab;
  const [fixingId, setFixingId] = useState("");
  const chartId = useId().replace(/:/g, "");

  const metricTabs = [
    { label: "CPU & Memory", keys: ["CPU", "Memory"], unit: "%" },
    { label: "Response Time", keys: ["Latency"], unit: " ms" },
    { label: "Error Rate", keys: ["Errors"], unit: "%" },
    { label: "Request Volume", keys: ["Throughput"], unit: " req/s" },
  ];
  const activeTab = metricTabs[tab];

  const kpiCards = [
    {
      label: "Service Availability",
      val: String(data.kpis.availabilityPct),
      unit: "%",
      foot: `${data.kpis.healthyServices}/${data.kpis.monitoredServices} services healthy`,
      color: data.kpis.availabilityPct >= 99.5 ? "green" : "amber",
      icon: Activity,
    },
    {
      label: "Active Incidents",
      val: String(data.kpis.activeIncidents),
      unit: "",
      foot: `${data.kpis.criticalIncidents} critical severity`,
      color: data.kpis.activeIncidents > 0 ? "amber" : "green",
      icon: ShieldAlert,
    },
    {
      label: "Avg Response Time",
      val: String(data.kpis.avgResponseMs),
      unit: "ms",
      foot: `SLO threshold ${data.workspace.latency_warning_threshold_ms}ms`,
      color:
        data.kpis.avgResponseMs > data.workspace.latency_warning_threshold_ms
          ? "amber"
          : "blue",
      icon: Gauge,
    },
    {
      label: "Fleet Error Rate",
      val: String(data.kpis.errorRatePct),
      unit: "%",
      foot: `Alert threshold ${data.workspace.error_rate_warning_threshold}%`,
      color:
        data.kpis.errorRatePct >= data.workspace.error_rate_warning_threshold
          ? "red"
          : "teal",
      icon: AlertOctagon,
    },
    {
      label: "Verified Recoveries",
      val: String(data.kpis.successfulRecoveries),
      unit: "",
      foot: `${data.kpis.totalExecutions} total remediations run`,
      color: "purple",
      icon: ShieldCheck,
    },
    {
      label: "Mean Time to Recovery",
      val: data.kpis.mttrMinutes > 0 ? String(data.kpis.mttrMinutes) : "—",
      unit: data.kpis.mttrMinutes > 0 ? "m" : "",
      foot: "Measured from detection to verification",
      color: "teal",
      icon: Timer,
    },
  ];

  const activeIncidents = data.incidents.filter(
    (i) => i.status !== "RESOLVED" && i.status !== "FAILED",
  );

  return (
    <div className="stack">
      {data.services.length === 0 && (
        <section className="panel content-card">
          <div className="eyebrow">REAL-ONLY WORKSPACE READY</div>
          <h2>Connect your first website or microservice</h2>
          <p>
            This workspace has zero sample services or synthetic data. Register any
            HTTPS website URL (such as a Next.js + Vercel deployment) to collect live
            round-trip latency, HTTP availability, and optional push runtime metrics.
          </p>
          <button type="button" className="primary" onClick={onOpenConnect}>
            <Globe size={14} /> Connect Website / Service
          </button>
        </section>
      )}

      {/* 6 KPI Cards */}
      <div className="stats">
        {kpiCards.map((k, idx) => {
          const Icon = k.icon;
          const pts = data.chartSeries
            .slice(-16)
            .map((pt, j, arr) => {
              const raw =
                idx === 2
                  ? pt.Latency / 5
                  : idx === 3
                    ? pt.Errors * 10
                    : (pt.CPU ?? 0) / 4;
              const y = Math.max(4, Math.min(26, 26 - raw));
              return `${(j * 156) / Math.max(1, arr.length - 1)},${y.toFixed(1)}`;
            })
            .join(" ");

          return (
            <div className={`stat ${k.color}`} key={k.label}>
              <div className="stat-icon">
                <Icon size={15} />
              </div>
              <div className="stat-label">{k.label}</div>
              <strong>
                {k.val}
                {k.unit && <small>{k.unit}</small>}
              </strong>
              <div className="spark">
                <svg viewBox="0 0 156 30" preserveAspectRatio="none" aria-hidden="true">
                  <polyline
                    points={pts || "0,18 156,18"}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.6"
                    vectorEffect="non-scaling-stroke"
                  />
                </svg>
              </div>
              <div className="stat-foot">
                <TrendingUp size={11} />
                <span>{k.foot}</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Main Grid: Performance Monitoring + Infrastructure Health */}
      <div className="overview-grid">
        <section className="panel metrics">
          <div className="panel-head wrap">
            <div className="panel-name">
              <ChartNoAxesCombined />
              <h2>Performance Monitoring</h2>
            </div>
            <div className="inline">
              <button
                type="button"
                className={liveStream ? "primary" : "secondary"}
                style={{ padding: "4px 9px", fontSize: 11 }}
                disabled={data.services.length === 0}
                onClick={() => {
                  if (!liveStream) setTab(1);
                  onToggleLiveStream();
                }}
              >
                <i
                  className={`status-dot ${liveStream ? "green pulse-dot" : "blue"}`}
                />
                {liveStream ? "Streaming Live (5s)" : "Start Live (5s)"}
              </button>
              <label className="range">
                <Clock3 size={13} />
                <select
                  aria-label="Metrics time range"
                  value={rangeHours}
                  onChange={(e) => onChangeRange(Number(e.target.value))}
                >
                  <option value={0}>Live (Real-time)</option>
                  <option value={1}>Last 1 hour</option>
                  <option value={6}>Last 6 hours</option>
                  <option value={24}>Last 24 hours</option>
                </select>
              </label>
            </div>
          </div>

          <div className="metric-tabs">
            {metricTabs.map((t, i) => (
              <button
                type="button"
                key={t.label}
                aria-pressed={tab === i}
                className={tab === i ? "selected" : ""}
                onClick={() => setTab(i)}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="legend">
            {activeTab.keys.map((n, i) => (
              <span key={n}>
                <i style={{ background: `var(--chart-${i + 1})` }} />
                {n}
              </span>
            ))}
          </div>

          <ChartContainer
            className="main-chart"
            config={Object.fromEntries(
              activeTab.keys.map((n, i) => [
                n,
                { label: n, color: `var(--chart-${i + 1})` },
              ]),
            )}
          >
            <AreaChart
              data={data.chartSeries}
              margin={{ top: 6, right: 9, left: -12, bottom: 1 }}
            >
              <defs>
                {activeTab.keys.map((n, i) => (
                  <linearGradient key={n} id={`${chartId}-${n}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={`var(--chart-${i + 1})`} stopOpacity={0.28} />
                    <stop offset="100%" stopColor={`var(--chart-${i + 1})`} stopOpacity={0.015} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 4" />
              <XAxis dataKey="time" minTickGap={30} tickLine={false} axisLine={false} tickMargin={8} />
              <YAxis
                tickLine={false}
                axisLine={false}
                tickMargin={6}
                domain={tab === 0 ? [0, 100] : [0, "auto"]}
              />
              <Tooltip content={<ChartTooltipContent />} />
              {activeTab.keys.map((n, i) => (
                <Area
                  key={n}
                  type="monotone"
                  dataKey={n}
                  unit={activeTab.unit}
                  stroke={`var(--chart-${i + 1})`}
                  fill={`url(#${chartId}-${n})`}
                  strokeWidth={2}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              ))}
            </AreaChart>
          </ChartContainer>
        </section>

        <section className="panel service-panel">
          <div className="panel-head">
            <div className="panel-name">
              <Radio />
              <h2>Infrastructure Health</h2>
            </div>
            <div className="inline">
              <button
                type="button"
                className="text-btn"
                disabled={probingAll || data.services.length === 0}
                onClick={onProbeAll}
                title="Run one manual live check now"
              >
                <RefreshCw size={12} className={probingAll ? "spin" : ""} />
                Probe
              </button>
              <button
                type="button"
                className={`text-btn ${liveStream ? "green" : ""}`}
                disabled={data.services.length === 0}
                onClick={onToggleLiveStream}
                title="Stream real-time live probes every 5 seconds and update graph live"
              >
                <i className={`status-dot ${liveStream ? "green" : "blue"}`} />
                {liveStream ? "Live 5s ON" : "Live 5s"}
              </button>
              <button
                type="button"
                className={`text-btn ${autoProbe ? "teal" : ""}`}
                onClick={onToggleAutoProbe}
                title="Toggle saved 30-second background polling"
              >
                {autoProbe ? "Auto 30s ON" : "Auto 30s"}
              </button>
              <button
                type="button"
                className="text-btn"
                onClick={() => onNavigate("Services")}
              >
                Fleet <ArrowUpRight size={14} />
              </button>
            </div>
          </div>
          <div className="services">
            {data.services.map((s) => {
              const probeOnly =
                s.telemetry_mode === "external_probe" &&
                !s.metadata?.runtime_telemetry;
              return (
                <button
                  type="button"
                  className="service-row"
                  key={s.id}
                  onClick={() => onSelectService(s)}
                >
                  <i
                    className={`status-dot ${
                      s.status === "healthy"
                        ? "green"
                        : s.status === "unhealthy"
                          ? "red"
                          : s.status === "recovering"
                            ? "teal"
                            : "amber"
                    }`}
                  />
                  <span className="service-name-col">{s.name}</span>
                  <small>
                    {probeOnly || s.cpu_pct === null
                      ? s.endpoint_url?.startsWith("https://") && s.metadata?.domain_verified !== true
                        ? "Verify domain"
                        : s.last_http_status
                          ? `HTTP ${s.last_http_status}`
                          : "HTTP probe"
                      : `${Math.round(s.cpu_pct)}% CPU`}
                  </small>
                  <small>{Math.round(s.latency_ms)} ms</small>
                </button>
              );
            })}
            {data.services.length === 0 && (
              <p className="empty">No services registered yet.</p>
            )}
          </div>
          <div className="service-foot">
            <i className="status-dot green" /> {data.kpis.healthyServices} healthy
            <i className="status-dot amber" />{" "}
            {data.kpis.monitoredServices - data.kpis.healthyServices} degraded/unhealthy
          </div>
        </section>
      </div>

      {/* Active Incidents Table */}
      <section className="panel incident-panel">
        <div className="panel-head wrap">
          <div className="panel-name">
            <ShieldAlert />
            <h2>Active &amp; Recent Incidents</h2>
            <span className="count">{data.incidents.length}</span>
          </div>
          <div className="inline">
            <button
              type="button"
              className={`text-btn ${autonomousSelfHeal ? "green" : ""}`}
              onClick={onToggleAutonomousSelfHeal}
              title="Automatically investigate, approve, execute, and verify if no manual action occurs within 30s"
            >
              <i
                className={`status-dot ${autonomousSelfHeal ? "green pulse-dot" : "amber"}`}
              />
              {autonomousSelfHeal ? "Auto-Heal 30s ON" : "Auto-Heal 30s OFF"}
            </button>
            <button
              type="button"
              className="text-btn"
              onClick={() => onNavigate("Incidents")}
            >
              All incidents <ArrowUpRight size={14} />
            </button>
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
                <th>AI Analysis</th>
                <th>Detected</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {(activeIncidents.length ? activeIncidents : data.incidents)
                .slice(0, 4)
                .map((inc) => (
                  <tr key={inc.id} onClick={() => onSelectIncident(inc)}>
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
                    <td className="mono">{formatUtcTime(inc.detected_at)}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      {inc.status !== "RESOLVED" ? (
                        <div className="inline">
                          <button
                            type="button"
                            className="primary"
                            style={{ padding: "4px 9px", fontSize: 11 }}
                            disabled={fixingId === inc.id}
                            onClick={async () => {
                              setFixingId(inc.id);
                              try {
                                await onAutoFixIncident(inc.id);
                              } finally {
                                setFixingId("");
                              }
                            }}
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
          {data.incidents.length === 0 && (
            <p className="empty">No incidents recorded in this workspace.</p>
          )}
        </div>
      </section>

      {/* Bottom 2-column row: Recent Activity Timeline + AI Operations Summary */}
      <div className="two-col">
        <section className="panel content-card">
          <div className="panel-head full-width">
            <div className="panel-name">
              <History />
              <h2>Recent Operations Activity</h2>
              <span className="count">{Math.min(3, data.auditLogs.length)}</span>
            </div>
            <button
              type="button"
              className="text-btn"
              onClick={() => onNavigate("Observability")}
            >
              Audit stream <ArrowUpRight size={14} />
            </button>
          </div>
          <div className="timeline-list">
            {data.auditLogs.slice(0, 3).map((evt) => (
              <div className="timeline-item" key={evt.id}>
                <div className="timeline-meta">
                  <StatusPill text={evt.event_type} />
                  <small className="mono">{formatUtcTime(evt.created_at)}</small>
                </div>
                <p>{evt.summary}</p>
                <small className="muted">Actor: {evt.actor_name}</small>
              </div>
            ))}
          </div>
        </section>

        <section className="panel content-card">
          <div className="panel-head full-width">
            <div className="panel-name">
              <Sparkles className="purple" />
              <h2>AI Operations Summary</h2>
            </div>
            <button
              type="button"
              className="text-btn"
              onClick={() => onNavigate("AI Investigation")}
            >
              Investigation Center <ArrowUpRight size={14} />
            </button>
          </div>
          <div className="info-grid">
            <div>
              <small>Fleet Posture</small>
              <b>{data.aiOperationsSummary.health_status}</b>
            </div>
            <div>
              <small>Critical Priority</small>
              <b>{data.aiOperationsSummary.most_critical_incident}</b>
            </div>
            <div>
              <small>Recovery Status</small>
              <b>{data.aiOperationsSummary.recent_recovery_activity}</b>
            </div>
            <div>
              <small>Operational Risk</small>
              <b>{data.aiOperationsSummary.operational_risk}</b>
            </div>
          </div>
          {activeIncidents[0] && (
            <button
              type="button"
              className="primary"
              onClick={() => onSelectIncident(activeIncidents[0])}
            >
              <Sparkles size={14} />
              Triage {activeIncidents[0].incident_code}
            </button>
          )}
        </section>
      </div>
    </div>
  );
}
