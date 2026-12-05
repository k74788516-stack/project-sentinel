"use client";

import { useEffect, useState } from "react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip } from "recharts";
import { ChartContainer, ChartTooltipContent } from "@/components/ui/chart";
import { StatusPill, formatUtcTime } from "./ui-helpers";
import type { DashboardPayload } from "./overview-view";

interface LogRow {
  id: string;
  level: string;
  message: string;
  request_id: string;
  trace_id: string;
  logged_at: string;
  service_name: string;
  incident_id: string | null;
  incident_code: string | null;
}

export function ObservabilityView({
  data,
  onOpenIncident,
}: {
  data: DashboardPayload;
  onOpenIncident: (id: string) => void;
}) {
  const [tab, setTab] = useState<"logs" | "alerts" | "metrics" | "audit">("logs");
  const [logs, setLogs] = useState<LogRow[]>([]);
  const [q, setQ] = useState("");
  const [level, setLevel] = useState("all");
  const [serviceId, setServiceId] = useState("all");
  const [hours, setHours] = useState("24");
  const [expanded, setExpanded] = useState("");

  async function loadLogs() {
    const qs = new URLSearchParams({
      level,
      serviceId,
      hours,
      q,
    });
    const res = await fetch(`/api/telemetry/logs?${qs.toString()}`);
    if (res.ok) {
      const json = (await res.json()) as { logs: LogRow[] };
      setLogs(json.logs || []);
    }
  }

  useEffect(() => {
    let active = true;
    (async () => {
      const qs = new URLSearchParams({ level, serviceId, hours });
      const res = await fetch(`/api/telemetry/logs?${qs.toString()}`);
      if (active && res.ok) {
        const json = (await res.json()) as { logs: LogRow[] };
        if (active) setLogs(json.logs || []);
      }
    })();
    return () => {
      active = false;
    };
  }, [level, serviceId, hours]);

  const serviceMap = new Map(data.services.map((s) => [s.id, s.name]));

  return (
    <div className="stack">
      <div className="metric-tabs">
        {(
          [
            ["logs", "Log Explorer"],
            ["metrics", "Metrics Explorer"],
            ["alerts", `Alert History (${data.alerts.length})`],
            ["audit", `Event & Audit Stream (${data.auditLogs.length})`],
          ] as const
        ).map(([k, label]) => (
          <button
            type="button"
            key={k}
            className={tab === k ? "selected" : ""}
            onClick={() => setTab(k)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "logs" && (
        <section className="panel content-card">
          <div className="inline filters full-width">
            <input
              aria-label="Search logs"
              placeholder="Search log message or request ID…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void loadLogs();
              }}
            />
            <select
              aria-label="Severity filter"
              value={level}
              onChange={(e) => setLevel(e.target.value)}
            >
              <option value="all">All levels</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="ERROR">ERROR</option>
              <option value="WARN">WARN</option>
              <option value="INFO">INFO</option>
            </select>
            <select
              aria-label="Service filter"
              value={serviceId}
              onChange={(e) => setServiceId(e.target.value)}
            >
              <option value="all">All services</option>
              {data.services.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
            <select
              aria-label="Time window"
              value={hours}
              onChange={(e) => setHours(e.target.value)}
            >
              <option value="1">Last 1 hour</option>
              <option value="6">Last 6 hours</option>
              <option value="24">Last 24 hours</option>
            </select>
            <button type="button" className="secondary" onClick={() => void loadLogs()}>
              Filter
            </button>
          </div>

          <small className="mono muted">
            {logs.length} MATCHING ENTRIES · SUPABASE POSTGRESQL STREAM
          </small>

          {logs
            .filter(
              (l) =>
                !q.trim() ||
                `${l.message} ${l.request_id} ${l.service_name}`
                  .toLowerCase()
                  .includes(q.toLowerCase()),
            )
            .map((r) => (
              <div className="log-entry" key={r.id}>
                <button
                  type="button"
                  onClick={() => setExpanded(expanded === r.id ? "" : r.id)}
                >
                  <small>{formatUtcTime(r.logged_at)}</small>
                  <StatusPill text={r.level} />
                  <strong>{r.service_name}</strong>
                  <span>{r.message}</span>
                </button>
                {expanded === r.id && (
                  <div className="code">
                    Request ID: {r.request_id} · Trace ID: {r.trace_id}
                    {r.incident_id && (
                      <>
                        {" "}
                        ·{" "}
                        <button
                          type="button"
                          className="text-btn"
                          onClick={() => onOpenIncident(r.incident_id!)}
                        >
                          Open {r.incident_code || "incident"} ↗
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
            ))}
          {!logs.length && (
            <p className="empty">No log entries match the selected filters.</p>
          )}
        </section>
      )}

      {tab === "metrics" && (
        <div className="two-col">
          <section className="panel content-card">
            <h3>Fleet CPU &amp; Memory Utilization</h3>
            <ChartContainer
              className="main-chart"
              config={{
                CPU: { label: "CPU %", color: "var(--chart-1)" },
                Memory: { label: "Memory %", color: "var(--chart-2)" },
              }}
            >
              <AreaChart data={data.chartSeries} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 4" />
                <XAxis dataKey="time" minTickGap={28} tickLine={false} axisLine={false} />
                <YAxis domain={[0, 100]} tickLine={false} axisLine={false} />
                <Tooltip content={<ChartTooltipContent />} />
                <Area type="monotone" dataKey="CPU" stroke="var(--chart-1)" fill="var(--chart-1)" fillOpacity={0.18} isAnimationActive={false} />
                <Area type="monotone" dataKey="Memory" stroke="var(--chart-2)" fill="var(--chart-2)" fillOpacity={0.14} isAnimationActive={false} />
              </AreaChart>
            </ChartContainer>
          </section>

          <section className="panel content-card">
            <h3>Response Latency &amp; Error Rate</h3>
            <ChartContainer
              className="main-chart"
              config={{
                Latency: { label: "Latency ms", color: "var(--chart-1)" },
                Errors: { label: "Error %", color: "var(--red)" },
              }}
            >
              <AreaChart data={data.chartSeries} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 4" />
                <XAxis dataKey="time" minTickGap={28} tickLine={false} axisLine={false} />
                <YAxis tickLine={false} axisLine={false} />
                <Tooltip content={<ChartTooltipContent />} />
                <Area type="monotone" dataKey="Latency" stroke="var(--chart-1)" fill="var(--chart-1)" fillOpacity={0.18} isAnimationActive={false} />
                <Area type="monotone" dataKey="Errors" stroke="var(--red)" fill="var(--red)" fillOpacity={0.14} isAnimationActive={false} />
              </AreaChart>
            </ChartContainer>
          </section>
        </div>
      )}

      {tab === "alerts" && (
        <section className="panel incident-panel">
          <div className="panel-head">
            <h2>Correlated Threshold &amp; Statistical Alerts</h2>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Alert</th>
                  <th>Service</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Observed / Threshold</th>
                  <th>Z-Score</th>
                  <th>Triggered</th>
                </tr>
              </thead>
              <tbody>
                {data.alerts.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => {
                      if (a.incident_id) onOpenIncident(a.incident_id);
                    }}
                  >
                    <td>{a.title}</td>
                    <td>{serviceMap.get(a.service_id) ?? "Service"}</td>
                    <td>
                      <StatusPill text={a.severity} />
                    </td>
                    <td>
                      <StatusPill text={a.status} />
                    </td>
                    <td className="mono">
                      {a.observed_value} / {a.threshold_value}
                    </td>
                    <td className="mono">{a.z_score}</td>
                    <td className="mono">{formatUtcTime(a.triggered_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.alerts.length && (
              <p className="empty">No alerts triggered in the active window.</p>
            )}
          </div>
        </section>
      )}

      {tab === "audit" && (
        <section className="panel content-card">
          <h2>Immutable Operations &amp; Remediation Audit Stream</h2>
          <div className="stack full-width">
            {data.auditLogs.map((a) => (
              <div className="code row-between" key={a.id}>
                <div>
                  <div className="inline">
                    <StatusPill text={a.event_type} />
                    <small className="mono">{formatUtcTime(a.created_at)}</small>
                    <small className="muted">by {a.actor_name}</small>
                  </div>
                  <p>{a.summary}</p>
                </div>
                {a.incident_id && (
                  <button
                    type="button"
                    className="text-btn"
                    onClick={() => onOpenIncident(a.incident_id!)}
                  >
                    Incident ↗
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

export { TopologyView } from "./topology-view";
