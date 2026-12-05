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
  Globe,
  Trash2,
  Flame,
  ShieldCheck,
  KeyRound,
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
  onOpenConnect,
  onProbeAll,
  probingAll,
  onOpenStressTest,
}: {
  services: MonitoredService[];
  selectedServiceId: string | null;
  onSelectServiceId: (id: string) => void;
  onRefreshDashboard: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
  onOpenIncident: (incId: string) => void;
  onOpenConnect: () => void;
  onProbeAll: () => void;
  probingAll: boolean;
  onOpenStressTest?: (serviceSlug: string) => void;
}) {
  const activeId = selectedServiceId || services[0]?.id || "";
  const [detail, setDetail] = useState<ServiceDetailPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [probing, setProbing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [webhookInput, setWebhookInput] = useState("");
  const [savingWebhook, setSavingWebhook] = useState(false);
  const [vercelProjectId, setVercelProjectId] = useState("");
  const [vercelTeamId, setVercelTeamId] = useState("");
  const [vercelToken, setVercelToken] = useState("");
  const [savingCloud, setSavingCloud] = useState(false);
  const [showAllLogs, setShowAllLogs] = useState(false);
  const [verifyingDomain, setVerifyingDomain] = useState(false);
  const [generatedWebhookSecret, setGeneratedWebhookSecret] = useState<string | null>(null);

  async function loadDetail(id: string) {
    if (!id) {
      setDetail(null);
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(`/api/services/${encodeURIComponent(id)}`);
      if (res.ok) {
        const payload = (await res.json()) as ServiceDetailPayload;
        setDetail(payload);
        setWebhookInput(payload.service.recovery_webhook_url || "");
        setVercelProjectId(String(payload.service.metadata?.vercel_project_id || ""));
        setVercelTeamId(String(payload.service.metadata?.vercel_team_id || ""));
        setVercelToken("");
      } else {
        setDetail(null);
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
          if (active) {
            setDetail(payload);
            setShowAllLogs(false);
            setWebhookInput(payload.service.recovery_webhook_url || "");
            setVercelProjectId(String(payload.service.metadata?.vercel_project_id || ""));
            setVercelTeamId(String(payload.service.metadata?.vercel_team_id || ""));
            setVercelToken("");
          }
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
        probe?: { http_status: number; measured_latency_ms: number; healthy: boolean };
      };
      if (!res.ok) {
        onNotify("error", json.error || "Probe failed.");
        return;
      }
      onNotify(
        json.probe?.healthy ? "success" : "error",
        `Live probe ${svc.name}: HTTP ${json.probe?.http_status} in ${json.probe?.measured_latency_ms}ms`,
      );
      await loadDetail(svc.id);
      await onRefreshDashboard();
    } finally {
      setProbing(false);
    }
  }

  async function saveWebhook(regenerateSecret = false) {
    if (!detail) return;
    setSavingWebhook(true);
    try {
      const res = await fetch(`/api/services/${detail.service.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recoveryWebhookUrl: webhookInput.trim(),
          ...(regenerateSecret ? { regenerateWebhookSecret: true } : {}),
        }),
      });
      const json = (await res.json()) as {
        error?: string;
        generatedWebhookSecret?: string | null;
      };
      if (!res.ok) {
        onNotify("error", json.error || "Failed to save Recovery Webhook.");
        return;
      }
      if (json.generatedWebhookSecret) {
        setGeneratedWebhookSecret(json.generatedWebhookSecret);
      } else if (!webhookInput.trim()) {
        setGeneratedWebhookSecret(null);
      }
      onNotify(
        "success",
        webhookInput.trim()
          ? regenerateSecret
            ? "Rotated HMAC-SHA256 webhook signing secret."
            : "Recovery Webhook saved with HMAC-SHA256 signing."
          : "Recovery Webhook cleared.",
      );
      await loadDetail(detail.service.id);
      await onRefreshDashboard();
    } finally {
      setSavingWebhook(false);
    }
  }

  async function verifyDomain(svc: MonitoredService) {
    setVerifyingDomain(true);
    try {
      const res = await fetch(`/api/services/${svc.id}/verify-domain`, {
        method: "POST",
      });
      const json = (await res.json()) as {
        ok?: boolean;
        verified?: boolean;
        method?: string;
        error?: string;
      };
      if (!res.ok || !json.verified) {
        onNotify(
          "error",
          json.error || "Domain verification token not found in DNS TXT or /.well-known.",
        );
        return;
      }
      onNotify(
        "success",
        `Verified domain ownership for ${svc.name} (${json.method ?? "dns_txt"}). Live probing enabled!`,
      );
      await loadDetail(svc.id);
      await onRefreshDashboard();
    } finally {
      setVerifyingDomain(false);
    }
  }

  async function saveCloudControl(clearToken = false) {
    if (!detail) return;
    setSavingCloud(true);
    try {
      const res = await fetch(`/api/services/${detail.service.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          vercelProjectId: vercelProjectId.trim(),
          vercelTeamId: vercelTeamId.trim(),
          ...(clearToken
            ? { clearVercelToken: true }
            : vercelToken.trim()
              ? { vercelToken: vercelToken.trim() }
              : {}),
        }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        onNotify("error", json.error || "Failed to save Vercel Cloud Control.");
        return;
      }
      setVercelToken("");
      onNotify(
        "success",
        clearToken
          ? "Cleared encrypted Vercel Cloud Control token."
          : "Vercel Cloud Control linked (encrypted server-side). Auto-Fix can now redeploy & roll back live builds.",
      );
      await loadDetail(detail.service.id);
      await onRefreshDashboard();
    } finally {
      setSavingCloud(false);
    }
  }

  async function disconnectService(svc: MonitoredService) {
    setDeleting(true);
    try {
      const res = await fetch(`/api/services/${svc.id}`, {
        method: "DELETE",
      });
      if (!res.ok) {
        onNotify("error", "Could not disconnect service.");
        return;
      }
      onNotify("info", `Disconnected "${svc.name}".`);
      setDetail(null);
      await onRefreshDashboard();
    } finally {
      setDeleting(false);
    }
  }

  const serviceNameById = new Map(services.map((s) => [s.id, s.name]));
  const chartData = (detail?.metrics ?? []).map((m) => ({
    time: new Date(m.recorded_at).toISOString().slice(11, 16),
    Latency: Number(m.latency_ms),
    CPU: m.cpu_pct === null || m.cpu_pct === undefined ? null : Number(m.cpu_pct),
    Memory: m.memory_pct === null || m.memory_pct === undefined ? null : Number(m.memory_pct),
    Errors: Number(m.error_rate_pct),
  }));

  const isProbeOnly =
    detail?.service.telemetry_mode === "external_probe" &&
    !detail?.service.metadata?.runtime_telemetry;

  return (
    <div className="stack">
      <div className="panel content-card">
        <div className="panel-head full-width wrap">
          <div>
            <h2>Monitored Services ({services.length})</h2>
            <small className="muted">
              Connect live HTTPS websites or push runtime telemetry from Next.js APIs.
            </small>
          </div>
          <div className="inline">
            <button
              type="button"
              className="secondary"
              disabled={probingAll || services.length === 0}
              onClick={onProbeAll}
            >
              <RefreshCw size={14} className={probingAll ? "spin" : ""} />
              {probingAll ? "Probing all…" : "Probe All Live"}
            </button>
            <button type="button" className="primary" onClick={onOpenConnect}>
              <Globe size={14} /> Connect Website / Service
            </button>
          </div>
        </div>
      </div>

      {/* Fleet Grid */}
      {services.length > 0 ? (
        <div className="service-fleet-grid">
          {services.map((svc) => {
            const probeOnly =
              svc.telemetry_mode === "external_probe" &&
              !svc.metadata?.runtime_telemetry;
            return (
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
                    <b>
                      {probeOnly || svc.cpu_pct === null
                        ? "N/A"
                        : `${Math.round(svc.cpu_pct)}%`}
                    </b>
                  </span>
                  <span>
                    <small>Mem</small>
                    <b>
                      {probeOnly || svc.memory_pct === null
                        ? "N/A"
                        : `${Math.round(svc.memory_pct)}%`}
                    </b>
                  </span>
                  <span>
                    <small>Errors</small>
                    <b>{svc.error_rate_pct}%</b>
                  </span>
                </div>
                <div className="service-card-foot mono">
                  <span>
                    {svc.endpoint_url?.startsWith("https://") &&
                    svc.metadata?.domain_verified !== true
                      ? "unverified domain"
                      : svc.telemetry_mode === "seed"
                        ? "sample-seed"
                        : svc.telemetry_mode}
                  </span>
                  <span>
                    {svc.last_http_status ? `HTTP ${svc.last_http_status}` : svc.active_version}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      ) : (
        <section className="panel content-card">
          <p className="muted">
            No services registered yet. Click <strong>Connect Website / Service</strong>{" "}
            above to monitor your first live HTTPS URL.
          </p>
        </section>
      )}

      {/* Selected Service Detailed Inspector */}
      {detail ? (
        <section className="panel content-card">
          <div className="panel-head full-width wrap">
            <div>
              <div className="eyebrow">SERVICE TELEMETRY INSPECTOR</div>
              <h2>{detail.service.name}</h2>
              <small className="mono">
                slug: {detail.service.slug} · endpoint:{" "}
                {detail.service.endpoint_url || "—"} · mode:{" "}
                {detail.service.telemetry_mode || "probe"} · checked:{" "}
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
              {onOpenStressTest &&
                detail.service.endpoint_url?.startsWith("https://") && (
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => onOpenStressTest(detail.service.slug)}
                  >
                    <Flame size={14} /> Real Stress Test
                  </button>
                )}
              <button
                type="button"
                className="secondary"
                disabled={deleting}
                onClick={() => disconnectService(detail.service)}
                title="Disconnect service"
              >
                <Trash2 size={14} /> Disconnect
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
                <Gauge size={12} /> HTTP Latency
              </small>
              <strong>{Math.round(detail.service.latency_ms)}ms</strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <Cpu size={12} /> CPU Usage
              </small>
              <strong>
                {isProbeOnly || detail.service.cpu_pct === null
                  ? "Agent N/A"
                  : `${Math.round(detail.service.cpu_pct)}%`}
              </strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <HardDrive size={12} /> Memory Usage
              </small>
              <strong>
                {isProbeOnly || detail.service.memory_pct === null
                  ? "Agent N/A"
                  : `${Math.round(detail.service.memory_pct)}%`}
              </strong>
            </div>
            <div className="panel content-card compact-card">
              <small>
                <AlertTriangle size={12} /> Error Rate
              </small>
              <strong>{detail.service.error_rate_pct}%</strong>
            </div>
          </div>

          {detail.service.endpoint_url?.startsWith("https://") && (
            <div className="code full-width stack">
              <div className="panel-head full-width wrap">
                <div className="inline">
                  <ShieldCheck
                    size={15}
                    className={
                      detail.service.metadata?.domain_verified === true ? "green" : "amber"
                    }
                  />
                  <strong>
                    Domain Ownership Verification (
                    {detail.service.metadata?.domain_verified === true
                      ? `Verified via ${String(detail.service.metadata?.domain_verification_method || "dns_txt")}`
                      : "Pending Verification — Live Probing & Load Tests Blocked"}
                    )
                  </strong>
                </div>
                <button
                  type="button"
                  className={
                    detail.service.metadata?.domain_verified === true
                      ? "secondary"
                      : "primary"
                  }
                  disabled={verifyingDomain}
                  onClick={() => void verifyDomain(detail.service)}
                >
                  <ShieldCheck size={14} />
                  {verifyingDomain ? "Checking DNS / .well-known…" : "Verify Domain Now"}
                </button>
              </div>
              {(() => {
                let host = "your-domain.com";
                try {
                  host = new URL(detail.service.endpoint_url).hostname.toLowerCase();
                } catch {
                  // Fallback host label
                }
                const tok = String(
                  detail.service.metadata?.domain_verification_token ||
                    "Click Verify Domain Now to evaluate token",
                );
                return (
                  <small className="muted mono">
                    Add DNS TXT record at <strong>_sentinel-verify.{host}</strong> OR
                    serve plain text at{" "}
                    <strong>https://{host}/.well-known/sentinel-verify.txt</strong> with
                    value: <strong>{tok}</strong>
                  </small>
                );
              })()}
            </div>
          )}

          {isProbeOnly && (
            <div className="notice full-width">
              <Globe size={15} className="blue" />
              <span>
                External HTTP probe mode: Latency, HTTP status, and Availability are
                measured live via HTTPS. CPU and Memory display{" "}
                <strong>Agent N/A</strong> until your app pushes runtime metrics via{" "}
                <span className="mono">POST /api/telemetry/metrics</span>.
              </span>
            </div>
          )}

          <div className="two-col full-width">
            <div className="panel content-card">
              <h3>Latency &amp; Telemetry History</h3>
              <ChartContainer
                className="main-chart"
                config={{
                  Latency: { label: "Latency (ms)", color: "var(--chart-1)" },
                  Errors: { label: "Error Rate (%)", color: "var(--red)" },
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
                    fillOpacity={0.16}
                    strokeWidth={2}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="Errors"
                    stroke="var(--red)"
                    fill="var(--red)"
                    fillOpacity={0.14}
                    strokeWidth={2}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ChartContainer>
            </div>

            <div className="panel content-card">
              <h3>
                <GitBranch size={15} /> Webhook, Dependencies &amp; Incidents
              </h3>
              <div className="stack full-width">
                <div className="code">
                  <div className="panel-head full-width wrap">
                    <small className="muted">
                      Optional Recovery Webhook (HTTPS, signed via HMAC-SHA256):
                    </small>
                    <StatusPill
                      text={
                        detail.service.metadata?.webhook_signing_configured
                          ? "passed"
                          : "pending"
                      }
                    />
                  </div>
                  <div className="inline" style={{ marginTop: 6 }}>
                    <input
                      type="url"
                      style={{ flex: 1, minWidth: 200 }}
                      placeholder="https://api.vercel.com/v1/integrations/deploy/..."
                      value={webhookInput}
                      onChange={(e) => setWebhookInput(e.target.value)}
                    />
                    <button
                      type="button"
                      className="secondary"
                      disabled={savingWebhook}
                      onClick={() => void saveWebhook(false)}
                    >
                      {savingWebhook ? "Saving…" : "Save Hook"}
                    </button>
                    {detail.service.recovery_webhook_url && (
                      <button
                        type="button"
                        className="secondary"
                        disabled={savingWebhook}
                        onClick={() => void saveWebhook(true)}
                      >
                        <KeyRound size={13} /> Rotate Secret
                      </button>
                    )}
                  </div>
                  {generatedWebhookSecret && (
                    <div className="notice" style={{ marginTop: 8 }}>
                      <KeyRound size={14} className="purple" />
                      <span className="mono" style={{ fontSize: 11, wordBreak: "break-all" }}>
                        New HMAC Signing Secret (copy once, verify X-Sentinel-Signature-256 &amp; X-Sentinel-Timestamp):{" "}
                        <strong>{generatedWebhookSecret}</strong>
                      </span>
                    </div>
                  )}
                </div>

                <div className="code stack">
                  <div className="panel-head full-width wrap">
                    <small className="muted">
                      Vercel Cloud Control (real live redeploy, scale warmup &amp; instant rollback):
                    </small>
                    <StatusPill
                      text={
                        detail.service.metadata?.vercel_configured ? "passed" : "pending"
                      }
                    />
                  </div>
                  <div className="two-col full-width">
                    <input
                      placeholder="Vercel Project ID (prj_...)"
                      value={vercelProjectId}
                      onChange={(e) => setVercelProjectId(e.target.value)}
                    />
                    <input
                      placeholder="Vercel Team ID (optional team_...)"
                      value={vercelTeamId}
                      onChange={(e) => setVercelTeamId(e.target.value)}
                    />
                  </div>
                  <div className="inline full-width">
                    <input
                      type="password"
                      style={{ flex: 1, minWidth: 200 }}
                      placeholder={
                        detail.service.metadata?.vercel_token_hint
                          ? `Encrypted token saved (${String(detail.service.metadata.vercel_token_hint)}) — paste to rotate`
                          : "Paste Vercel Access Token (encrypted AES-256-GCM on server)"
                      }
                      value={vercelToken}
                      onChange={(e) => setVercelToken(e.target.value)}
                    />
                    <button
                      type="button"
                      className="secondary"
                      disabled={savingCloud}
                      onClick={() => void saveCloudControl(false)}
                    >
                      {savingCloud ? "Saving…" : "Link Vercel"}
                    </button>
                  </div>
                </div>

                {detail.dependencies.length > 0 && (
                  <>
                    <small className="muted">Connected topology links:</small>
                    {detail.dependencies.map((d, i) => {
                      const isSrc = d.source_service_id === detail.service.id;
                      const peerId = isSrc ? d.target_service_id : d.source_service_id;
                      return (
                        <div className="code" key={i}>
                          {isSrc ? "Calls -> " : "Called by <- "}
                          {serviceNameById.get(peerId) ?? peerId} ({d.dependency_type}, {d.criticality})
                        </div>
                      );
                    })}
                  </>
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
            <div className="panel-head full-width wrap">
              <div className="panel-name">
                <h3>Recent Service Events &amp; Probe Logs</h3>
                <span className="count">{detail.logs.length}</span>
              </div>
              {detail.logs.length > 2 && (
                <button
                  type="button"
                  className="secondary"
                  onClick={() => setShowAllLogs((v) => !v)}
                >
                  {showAllLogs
                    ? "Show less (2)"
                    : `Show all (${detail.logs.length})`}
                </button>
              )}
            </div>
            <div className="stack full-width">
              {detail.logs.slice(0, showAllLogs ? detail.logs.length : 2).map((l) => (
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
                <p className="empty">No events logged for {detail.service.name} yet.</p>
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
