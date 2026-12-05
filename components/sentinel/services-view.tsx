"use client";

import { useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  HardDrive,
  Gauge,
  AlertTriangle,
  RefreshCw,
  GitBranch,
  Server,
} from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip } from "recharts";
import { ChartContainer, ChartTooltipContent } from "@/components/ui/chart";
import { StatusPill, formatUtcTime } from "./ui-helpers";
import type {
  IncidentRecord,
  LogEntry,
  MetricSample,
  MonitoredService,
} from "@/lib/sentinel/types";

interface ServiceDetailPayload {
  service: MonitoredService;
  metrics: MetricSample[];
  incidents: IncidentRecord[];
  logs: LogEntry[];
  dependencies: Array<{
    source_service_id: string;
    target_service_id: string;
    dependency_type: string;
    criticality: string;
  }>;
}

export function ServicesView({
  services,
  selectedServiceId,
  onSelectServiceId,
  onRefreshDashboard,
  onNotify,
  onOpenIncident,
}: {
  services: MonitoredService[];
  selectedServiceId: string | null;
  onSelectServiceId: (id: string) => void;
  onRefreshDashboard: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
  onOpenIncident: (incId: string) => void;
}) {
  const activeId = selectedServiceId || services[0]?.id || "";
  const [detail, setDetail] = useState<ServiceDetailPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [probing, setProbing] = useState(false);

  async function loadDetail(id: string) {
    if (!id) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/services/${encodeURIComponent(id)}`);
      if (res.ok) {
        setDetail((await res.json()) as ServiceDetailPayload);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (!activeId) return;
    let active = true;
    (async () => {
      try {
        const res = await fetch(`/api/services/${encodeURIComponent(activeId)}`);
        if (active && res.ok) {
          const payload = (await res.json()) as ServiceDetailPayload;
          if (active) setDetail(payload);
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [activeId]);

  async function runLiveProbe(svc: MonitoredService) {
    setProbing(true);
    try {
      const res = await fetch(`/api/services/${svc.id}/probe`, {
        method: "POST",
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        probe?: { http_status: number; measured_latency_ms: number };
      };
      if (!res.ok) {
        onNotify("error", json.error || "Probe failed.");
        return;
      }
      onNotify(
        "success",
        `Live probe ${svc.name}: HTTP ${json.probe?.http_status} in ${json.probe?.measured_latency_ms}ms`,
      );
      await loadDetail(svc.id);
      await onRefreshDashboard();
    } finally {
      setProbing(false);
    }
  }

  const serviceNameById = new Map(services.map((s) => [s.id, s.name]));

  const chartData = (detail?.metrics ?? []).map((m) => ({
    time: new Date(m.recorded_at).toISOString().slice(11, 16),
    Latency: Number(m.latency_ms),
    CPU: Number(m.cpu_pct),
    Memory: Number(m.memory_pct),
    Errors: Number(m.error_rate_pct),
  }));

  return (
    <div className="stack">
      {/* Fleet Grid */}
      <div className="service-fleet-grid">
        {services.map((svc) => (
          <button
            type="button"
            key={svc.id}
            className={`panel service-card ${svc.id === activeId ? "selected-card" : ""}`}
            onClick={() => onSelectServiceId(svc.id)}
          >
            <div className="panel-head full-width">
              <div className="panel-name">
                <Server size={15} />
                <strong>{svc.name}</strong>
              </div>
              <StatusPill text={svc.status} />
            </div>
            <div className="service-card-metrics">
              <span>
                <small>Avail</small>
                <b>{svc.availability}%</b>
              </span>
              <span>
                <small>Latency</small>
                <b>{Math.round(svc.latency_ms)} ms</b>
              </span>
              <span>
                <small>CPU</small>
                <b>{Math.round(svc.cpu_pct)}%</b>
              </span>
              <span>
                <small>Mem</small>
                <b>{Math.round(svc.memory_pct)}%</b>
              </span>
              <span>
                <small>Errors</small>
                <b>{svc.error_rate_pct}%</b>
              </span>
            </div>
            <div className="service-card-foot mono">
              <span>{svc.active_version}</span>
              <span>{svc.replica_count} replicas</span>
            </div>
          </button>
        ))}
      </div>

      {/* Selected Service Detailed Inspector */}
      {detail ? (
        <section className="panel content-card">
          <div className="panel-head full-width">
            <div>
              <div className="eyebrow">SERVICE TELEMETRY INSPECTOR</div>
              <h2>{detail.service.name}</h2>
              <small className="mono">
                slug: {detail.service.slug} · tier: {detail.service.tier} · release:{" "}
                {detail.service.active_version} · checked:{" "}
                {formatUtcTime(detail.service.last_checked_at)}
              </small>
            </div>
            <div className="inline">
              <StatusPill text={detail.service.status} />
              <button
                type="button"
                className="primary"
                disabled={probing}
                onClick={() => runLiveProbe(detail.service)}
              >
                <RefreshCw size={14} className={probing ? "spin" : ""} />
                {probing ? "Probing endpoint…" : "Run Live Health Probe"}
              </button>
            </div>
          </div>

          <div className="analytics-grid full-width">
            <div className="panel content-card compact-card">
              <small>
                <Activity size={12} /> Availability
              </small>
              <strong>{detail.service.availability}%</strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <Gauge size={12} /> P95 Latency
              </small>
              <strong>{Math.round(detail.service.latency_ms)}ms</strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <Cpu size={12} /> CPU Usage
              </small>
              <strong>{Math.round(detail.service.cpu_pct)}%</strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <HardDrive size={12} /> Memory Usage
              </small>
              <strong>{Math.round(detail.service.memory_pct)}%</strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <AlertTriangle size={12} /> Error Rate
              </small>
              <strong>{detail.service.error_rate_pct}%</strong>
            </div>
          </div>

          <div className="two-col full-width">
            <div className="panel content-card">
              <h3>Latency &amp; CPU Telemetry</h3>
              <ChartContainer
                className="main-chart"
                config={{
                  Latency: { label: "Latency (ms)", color: "var(--chart-1)" },
                  CPU: { label: "CPU (%)", color: "var(--chart-2)" },
                }}
              >
                <AreaChart data={chartData} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 4" />
                  <XAxis dataKey="time" minTickGap={24} tickLine={false} axisLine={false} />
                  <YAxis tickLine={false} axisLine={false} />
                  <Tooltip content={<ChartTooltipContent />} />
                  <Area
                    type="monotone"
                    dataKey="Latency"
                    stroke="var(--chart-1)"
                    fill="var(--chart-1)"
                    fillOpacity={0.14}
                    strokeWidth={2}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="CPU"
                    stroke="var(--chart-2)"
                    fill="var(--chart-2)"
                    fillOpacity={0.12}
                    strokeWidth={2}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ChartContainer>
            </div>

            <div className="panel content-card">
              <h3>
                <GitBranch size={15} /> Dependencies &amp; Associated Incidents
              </h3>
              <div className="stack full-width">
                <small className="muted">Connected topology links:</small>
                {detail.dependencies.length ? (
                  detail.dependencies.map((d, i) => {
                    const isSrc = d.source_service_id === detail.service.id;
                    const peerId = isSrc ? d.target_service_id : d.source_service_id;
                    return (
                      <div className="code" key={i}>
                        {isSrc ? "Calls -> " : "Called by <- "}
                        {serviceNameById.get(peerId) ?? peerId} ({d.dependency_type}, {d.criticality})
                      </div>
                    );
                  })
                ) : (
                  <p className="muted">No service dependency edges registered.</p>
                )}

                <small className="muted">Associated incidents:</small>
                {detail.incidents.length ? (
                  detail.incidents.slice(0, 4).map((inc) => (
                    <button
                      type="button"
                      key={inc.id}
                      className="result"
                      onClick={() => onOpenIncident(inc.id)}
                    >
                      <span className="mono">{inc.incident_code}</span>
                      <span>{inc.title}</span>
                      <StatusPill text={inc.status} />
                    </button>
                  ))
                ) : (
                  <p className="muted">Zero incidents recorded for this service.</p>
                )}
              </div>
            </div>
          </div>

          <div className="panel content-card full-width">
            <h3>Recent Service Events &amp; Logs</h3>
            <div className="stack full-width">
              {detail.logs.slice(0, 8).map((l) => (
                <div className="log-entry" key={l.id}>
                  <div className="log-row-static">
                    <small className="mono">{formatUtcTime(l.logged_at)}</small>
                    <StatusPill text={l.level} />
                    <span>{l.message}</span>
                    <small className="mono muted">{l.request_id}</small>
                  </div>
                </div>
              ))}
              {!detail.logs.length && (
                <p className="empty">No recent events logged for {detail.service.name}.</p>
              )}
            </div>
          </div>
        </section>
      ) : (
        loading && <div className="panel content-card">Loading service telemetry…</div>
      )}
    </div>
  );
}
