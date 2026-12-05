"use client";

import { useState } from "react";
import { Check, Copy, Globe, KeyRound, ShieldCheck } from "lucide-react";
import { Modal } from "./ui-helpers";

interface ConnectResult {
  service: { id: string; slug: string; name: string; endpoint_url: string };
  probe: {
    httpStatus: number;
    measuredLatencyMs: number;
    healthy: boolean;
    pendingVerification?: boolean;
    errorMessage?: string;
  };
  generatedIngestKey: string | null;
  generatedWebhookSecret?: string | null;
  verificationChallenge?: {
    host: string;
    token: string;
    dnsTxtHost: string;
    wellKnownUrl: string;
  } | null;
  addedPaths?: number;
}

export function ConnectWebsiteModal({
  onClose,
  onConnected,
  onNotify,
}: {
  onClose: () => void;
  onConnected: (serviceId: string) => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const [name, setName] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [tier, setTier] = useState("web");
  const [description, setDescription] = useState("");
  const [activeVersion, setActiveVersion] = useState("v1.0.0");
  const [recoveryWebhookUrl, setRecoveryWebhookUrl] = useState("");
  const [vercelProjectId, setVercelProjectId] = useState("");
  const [vercelTeamId, setVercelTeamId] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<ConnectResult | null>(null);
  const [copied, setCopied] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await fetch("/api/services", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name,
          endpointUrl: endpointUrl.trim() || undefined,
          tier,
          description: description.trim() || undefined,
          activeVersion,
          recoveryWebhookUrl: recoveryWebhookUrl.trim() || undefined,
          vercelProjectId: vercelProjectId.trim() || undefined,
          vercelTeamId: vercelTeamId.trim() || undefined,
        }),
      });
      const json = (await res.json()) as ConnectResult & {
        ok?: boolean;
        error?: string;
      };
      if (!res.ok || !json.ok) {
        onNotify("error", json.error || "Failed to connect external service.");
        return;
      }
      setResult(json);
      const pathText =
        typeof json.addedPaths === "number" && json.addedPaths > 0
          ? ` Auto-wired ${json.addedPaths} topology path(s).`
          : "";
      onNotify(
        json.probe.healthy ? "success" : "info",
        json.probe.pendingVerification
          ? `Registered "${json.service.name}". Complete domain ownership verification in Services to begin probing.${pathText}`
          : `Added "${json.service.name}" — HTTP ${json.probe.httpStatus} (${json.probe.measuredLatencyMs}ms).${pathText}`,
      );
      await onConnected(json.service.id);
    } finally {
      setSubmitting(false);
    }
  }

  function copyText(label: string, text: string) {
    void navigator.clipboard.writeText(text);
    setCopied(label);
    setTimeout(() => setCopied(""), 2000);
  }

  const origin =
    typeof window !== "undefined"
      ? window.location.origin
      : "https://project-sentinel-rho.vercel.app";

  const snippet = result
    ? `// Optional: push runtime CPU, Memory & app error logs from Next.js API routes
await fetch("${origin}/api/telemetry/metrics", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "x-sentinel-ingest-token": process.env.SENTINEL_INGEST_KEY!,
  },
  body: JSON.stringify({
    serviceSlug: "${result.service.slug}",
    samples: [{
      latency_ms: measuredMs,
      cpu_pct: cpuPercent,
      memory_pct: Math.round((process.memoryUsage().rss / (512 * 1024 * 1024)) * 100),
      error_rate_pct: hasError ? 100 : 0,
      throughput_rps: reqPerSec,
    }],
  }),
});`
    : "";

  return (
    <Modal
      title={
        result
          ? `Connected: ${result.service.name}`
          : "Connect External Website or Service"
      }
      close={onClose}
      wide
    >
      {!result ? (
        <form className="stack" onSubmit={handleSubmit}>
          <p>
            Add any website, API, database, queue, or custom system component.
            If you provide a live HTTPS URL, Sentinel probes it right away and
            automatically connects it on the Topology Map.
          </p>

          <div className="two-col full-width">
            <label className="field">
              Component / Website Name
              <input
                required
                minLength={2}
                maxLength={60}
                placeholder="e.g. FixMyCampus Web, Postgres DB, Redis"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <label className="field">
              Component Type
              <select value={tier} onChange={(e) => setTier(e.target.value)}>
                <option value="web">Web App / Frontend</option>
                <option value="edge">Gateway / Load Balancer</option>
                <option value="security">Login / Auth Service</option>
                <option value="api">Backend API / Server</option>
                <option value="intelligence">AI Engine / Model</option>
                <option value="worker">Background Worker / Queue</option>
                <option value="database">Database / Storage</option>
                <option value="cache">Fast Cache (Redis)</option>
                <option value="messaging">Emails / Alerts</option>
                <option value="core">Custom Component</option>
              </select>
            </label>
          </div>

          <div className="two-col full-width">
            <label className="field">
              Live HTTPS URL (optional for internal DB/Queue)
              <input
                type="url"
                placeholder="https://your-app.vercel.app/api/health"
                value={endpointUrl}
                onChange={(e) => setEndpointUrl(e.target.value)}
              />
            </label>
            <label className="field">
              What does this do? (helps AI draw paths)
              <input
                maxLength={200}
                placeholder="e.g. Handles payments and saves orders to DB"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </label>
          </div>

          <div className="two-col full-width">
            <label className="field">
              Active Release Version
              <input
                required
                maxLength={32}
                value={activeVersion}
                onChange={(e) => setActiveVersion(e.target.value)}
              />
            </label>
            <label className="field">
              Optional Recovery Webhook / Vercel Deploy Hook (HTTPS)
              <input
                type="url"
                placeholder="https://api.vercel.com/v1/integrations/deploy/..."
                value={recoveryWebhookUrl}
                onChange={(e) => setRecoveryWebhookUrl(e.target.value)}
              />
            </label>
          </div>

          <div className="two-col full-width">
            <label className="field">
              Optional Vercel Project ID (for real cloud restart/rollback)
              <input
                placeholder="prj_..."
                value={vercelProjectId}
                onChange={(e) => setVercelProjectId(e.target.value)}
              />
            </label>
            <label className="field">
              Optional Vercel Team ID
              <input
                placeholder="team_..."
                value={vercelTeamId}
                onChange={(e) => setVercelTeamId(e.target.value)}
              />
            </label>
          </div>

          <div className="notice">
            <ShieldCheck size={15} className="green" />
            <span>
              HTTPS-only with DNS/private-IP SSRF blocking. Zero synthetic CPU or
              memory numbers will be fabricated for probe-only endpoints.
            </span>
          </div>

          <button type="submit" className="primary" disabled={submitting}>
            <Globe size={14} />
            {submitting
              ? "Registering service…"
              : endpointUrl.trim()
                ? "Connect Service & Issue Verification Token"
                : "Add Internal Component"}
          </button>
        </form>
      ) : (
        <div className="stack">
          <div className="info-grid">
            <div>
              <small>Service Slug</small>
              <b className="mono">{result.service.slug}</b>
            </div>
            <div>
              <small>Probe Status</small>
              <b className={result.probe.healthy ? "green" : "red"}>
                {result.probe.pendingVerification
                  ? "Pending Domain Verification"
                  : `HTTP ${result.probe.httpStatus} · ${result.probe.measuredLatencyMs}ms`}
              </b>
            </div>
          </div>

          {result.verificationChallenge && (
            <div className="code full-width stack">
              <div className="panel-head full-width">
                <div className="inline">
                  <ShieldCheck size={14} className="amber" />
                  <strong>Domain Ownership Proof Required Before Probing</strong>
                </div>
                <button
                  type="button"
                  className="secondary"
                  onClick={() =>
                    copyText("verifyToken", result.verificationChallenge!.token)
                  }
                >
                  {copied === "verifyToken" ? <Check size={13} /> : <Copy size={13} />}
                  {copied === "verifyToken" ? "Copied Token" : "Copy Token"}
                </button>
              </div>
              <small className="muted mono">
                Option 1 — DNS TXT record at{" "}
                <strong>{result.verificationChallenge.dnsTxtHost}</strong>
                <br />
                Option 2 — Plain text at{" "}
                <strong>{result.verificationChallenge.wellKnownUrl}</strong>
                <br />
                Value: <strong>{result.verificationChallenge.token}</strong>
              </small>
            </div>
          )}

          {result.generatedWebhookSecret && (
            <div className="code full-width stack">
              <div className="panel-head full-width">
                <div className="inline">
                  <KeyRound size={14} className="purple" />
                  <strong>Webhook HMAC-SHA256 Signing Secret (shown once)</strong>
                </div>
                <button
                  type="button"
                  className="secondary"
                  onClick={() =>
                    copyText("whSecret", result.generatedWebhookSecret!)
                  }
                >
                  {copied === "whSecret" ? <Check size={13} /> : <Copy size={13} />}
                  {copied === "whSecret" ? "Copied Secret" : "Copy Secret"}
                </button>
              </div>
              <span className="mono" style={{ wordBreak: "break-all" }}>
                {result.generatedWebhookSecret}
              </span>
            </div>
          )}

          {result.generatedIngestKey && (
            <div className="code full-width stack">
              <div className="panel-head full-width">
                <div className="inline">
                  <KeyRound size={14} className="purple" />
                  <strong>Workspace Ingest API Key (shown once — save now)</strong>
                </div>
              </div>
              <div className="row-between full-width">
                <span>
                  <small className="muted">Key Name (Env Variable): </small>
                  <strong className="mono">SENTINEL_INGEST_KEY</strong>
                </span>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => copyText("keyName", "SENTINEL_INGEST_KEY")}
                >
                  {copied === "keyName" ? <Check size={13} /> : <Copy size={13} />}
                  {copied === "keyName" ? "Copied Name" : "Copy Name"}
                </button>
              </div>
              <div className="row-between full-width">
                <span style={{ minWidth: 0, flex: 1 }}>
                  <small className="muted">Key Value: </small>
                  <span className="mono" style={{ wordBreak: "break-all" }}>
                    {result.generatedIngestKey}
                  </span>
                </span>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => copyText("key", result.generatedIngestKey!)}
                >
                  {copied === "key" ? <Check size={13} /> : <Copy size={13} />}
                  {copied === "key" ? "Copied Value" : "Copy Value"}
                </button>
              </div>
            </div>
          )}

          <div className="code full-width">
            <div className="panel-head full-width">
              <strong>Optional Next.js Push Telemetry Snippet</strong>
              <button
                type="button"
                className="secondary"
                onClick={() => copyText("snippet", snippet)}
              >
                {copied === "snippet" ? <Check size={13} /> : <Copy size={13} />}
                {copied === "snippet" ? "Copied" : "Copy Code"}
              </button>
            </div>
            <pre style={{ overflowX: "auto", fontSize: 11, margin: 0 }}>
              {snippet}
            </pre>
          </div>

          <button type="button" className="primary" onClick={onClose}>
            Done — View Live Dashboard
          </button>
        </div>
      )}
    </Modal>
  );
}
