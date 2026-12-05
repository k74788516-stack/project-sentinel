"use client";

import { useEffect, useState } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  Position,
  MarkerType,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip } from "recharts";
import { ChartContainer, ChartTooltipContent } from "@/components/ui/chart";
import { StatusPill, formatUtcTime } from "./ui-helpers";
import type { DashboardPayload } from "./overview-view";
import type { MonitoredService } from "@/lib/sentinel/types";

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

export function TopologyView({
  data,
  onSelectService,
}: {
  data: DashboardPayload;
  onSelectService: (s: MonitoredService) => void;
}) {
  const [selectedId, setSelectedId] = useState(
    data.services[0]?.id || "",
  );

  const positions = [
    { x: 20, y: 120 },
    { x: 230, y: 30 },
    { x: 230, y: 210 },
    { x: 450, y: 30 },
    { x: 450, y: 210 },
    { x: 670, y: 110 },
    { x: 670, y: 230 },
  ];

  const bySlugOrder = [
    "api-gateway",
    "auth-service",
    "payment-service",
    "ai-inference-engine",
    "background-worker",
    "database-service",
    "notification-service",
  ];

  const orderedServices = [...data.services].sort((a, b) => {
    const ia = bySlugOrder.indexOf(a.slug);
    const ib = bySlugOrder.indexOf(b.slug);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });

  const serviceById = new Map(orderedServices.map((s) => [s.id, s]));
  const selectedService =
    serviceById.get(selectedId) ?? orderedServices[0] ?? null;

  const nodes = orderedServices.map((s, idx) => {
    const pos = positions[idx % positions.length];
    const borderColor =
      s.id === selectedService?.id
        ? "var(--purple)"
        : s.status === "unhealthy"
          ? "var(--red)"
          : s.status === "degraded"
            ? "var(--amber)"
            : s.status === "recovering"
              ? "var(--teal)"
              : "var(--green)";

    return {
      id: s.id,
      position: pos,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      data: {
        label: (
          <span>
            {s.name}
            <small>
              {s.status.toUpperCase()} · {Math.round(s.latency_ms)} ms · {Math.round(s.cpu_pct)}% CPU
            </small>
          </span>
        ),
      },
      style: {
        background: "var(--card)",
        color: "var(--foreground)",
        border: `1.5px solid ${borderColor}`,
        borderRadius: 6,
        padding: "8px 10px",
      },
    };
  });

  const edges = data.dependencies.map((d) => {
    const src = serviceById.get(d.source_service_id);
    const tgt = serviceById.get(d.target_service_id);
    const degradedEdge =
      src?.status !== "healthy" || tgt?.status !== "healthy";

    return {
      id: d.id,
      source: d.source_service_id,
      target: d.target_service_id,
      markerEnd: { type: MarkerType.ArrowClosed },
      animated: degradedEdge,
      style: {
        stroke: degradedEdge ? "var(--amber)" : "var(--purple)",
      },
    };
  });

  return (
    <div className="stack">
      <div className="panel flow">
        <ReactFlow
          className="dark"
          fitView
          nodesDraggable={false}
          nodesConnectable={false}
          nodes={nodes}
          edges={edges}
          onNodeClick={(_, n) => setSelectedId(n.id)}
        >
          <Background />
          <Controls />
        </ReactFlow>
      </div>

      {selectedService && (
        <section className="panel content-card">
          <div className="panel-head full-width">
            <div>
              <div className="eyebrow">SELECTED TOPOLOGY NODE</div>
              <h2>{selectedService.name}</h2>
            </div>
            <div className="inline">
              <StatusPill text={selectedService.status} />
              <button
                type="button"
                className="secondary"
                onClick={() => onSelectService(selectedService)}
              >
                Open Service Inspector
              </button>
            </div>
          </div>

          <div className="info-grid">
            <div>
              <small>Availability</small>
              <b>{selectedService.availability}%</b>
            </div>
            <div>
              <small>Latency</small>
              <b>{Math.round(selectedService.latency_ms)} ms</b>
            </div>
            <div>
              <small>CPU / Memory</small>
              <b>
                {Math.round(selectedService.cpu_pct)}% /{" "}
                {Math.round(selectedService.memory_pct)}%
              </b>
            </div>
            <div>
              <small>Active Release</small>
              <b className="mono">
                {selectedService.active_version} ({selectedService.replica_count} pods)
              </b>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
