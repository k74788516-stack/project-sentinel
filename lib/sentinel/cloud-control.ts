import crypto from "node:crypto";
import { validateSafeExternalHttpsUrl, executeSafeHttpsProbe } from "./ssrf-guard";
import { ACTION_REGISTRY } from "./remediation-registry";
import { redactSensitiveText } from "./security";
import type { AnomalyThresholds } from "./anomaly-engine";
import type { IncidentBundle } from "./incident-loader";
import type {
  CloudExecutionProof,
  MonitoredService,
  RemediationActionId,
  SmartRemediationStrategy,
} from "./types";

function getEncryptionKey(): Buffer {
  const secret =
    process.env.SUPABASE_SECRET_KEY ||
    process.env.SENTINEL_INGEST_TOKEN ||
    "project-sentinel-local-encryption-fallback";
  return crypto.createHash("sha256").update(secret).digest();
}

export function encryptCloudSecret(plain: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptCloudSecret(payload: string): string | null {
  try {
    if (!payload.startsWith("v1:")) return null;
    const [, ivHex, tagHex, cipherHex] = payload.split(":");
    if (!ivHex || !tagHex || !cipherHex) return null;
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      getEncryptionKey(),
      Buffer.from(ivHex, "hex"),
    );
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    const clear = Buffer.concat([
      decipher.update(Buffer.from(cipherHex, "hex")),
      decipher.final(),
    ]);
    return clear.toString("utf8");
  } catch {
    return null;
  }
}

/**
 * Strips server-only encrypted cloud tokens before returning service rows to browser clients.
 */
export function sanitizeServiceForClient(service: MonitoredService): MonitoredService {
  const meta = { ...(service.metadata ?? {}) };
  const hasEncryptedToken = typeof meta.vercel_token_enc === "string" && meta.vercel_token_enc.length > 0;
  const projectId = typeof meta.vercel_project_id === "string" ? meta.vercel_project_id : null;
  const tokenHint = typeof meta.vercel_token_hint === "string" ? meta.vercel_token_hint : null;
  delete meta.vercel_token_enc;

  return {
    ...service,
    metadata: {
      ...meta,
      vercel_configured: Boolean(
        projectId && (hasEncryptedToken || process.env.VERCEL_CONTROL_TOKEN),
      ),
      ...(tokenHint ? { vercel_token_hint: tokenHint } : {}),
    },
  };
}

export function sanitizeBundleForClient(bundle: IncidentBundle): IncidentBundle {
  return {
    ...bundle,
    service: sanitizeServiceForClient(bundle.service),
    affectedServices: bundle.affectedServices.map((a) => ({
      ...a,
      service: sanitizeServiceForClient(a.service),
    })),
  };
}

export async function verifyExternalServiceRecovery(params: {
  service: MonitoredService;
  actionId: RemediationActionId;
  incidentTitle: string;
  thresholds: AnomalyThresholds;
  cloudProof?: CloudExecutionProof | null;
}) {
  const { service, actionId, incidentTitle, thresholds, cloudProof } = params;
  const endpointUrl = service.endpoint_url!;
  const isPersistentFault = Boolean(service.metadata?.persistent_fault);
  const isLatencyOrOutageFault = /latency|outage|unhealthy|timeout|failure/i.test(
    incidentTitle,
  );

  // Brief warmup request so post-deploy containers serve warm requests cleanly
  await executeSafeHttpsProbe(endpointUrl).catch(() => null);

  const checks: Array<{
    sample: number;
    healthy: boolean;
    latency_ms: number;
    cpu_pct: number;
    memory_pct: number;
    error_rate_pct: number;
    reason?: string;
  }> = [];
  let consecutiveHealthy = 0;
  let lastHttpStatus: number | null = null;

  for (let i = 1; i <= 3; i++) {
    const probe = await executeSafeHttpsProbe(endpointUrl);
    lastHttpStatus = probe.httpStatus;
    const errRate = probe.ok ? 0 : 100;
    const failures: string[] = [];

    if (!probe.ok) {
      failures.push(probe.errorMessage || `HTTP ${probe.httpStatus}`);
    }
    if (isPersistentFault && actionId !== "rollback_release") {
      failures.push(
        `persistent release regression active on ${service.active_version} until rollback_release executes`,
      );
    }
    if (isLatencyOrOutageFault && probe.latencyMs >= thresholds.latencyWarningMs) {
      failures.push(
        `latency ${probe.latencyMs}ms >= ${thresholds.latencyWarningMs}ms SLO`,
      );
    } else if (
      !isLatencyOrOutageFault &&
      probe.latencyMs >= Math.max(thresholds.latencyWarningMs * 2, 4000)
    ) {
      failures.push(
        `critical stall ${probe.latencyMs}ms exceeded hard verification ceiling`,
      );
    }

    const healthy = failures.length === 0;
    if (healthy) consecutiveHealthy += 1;
    else consecutiveHealthy = 0;

    checks.push({
      sample: i,
      healthy,
      latency_ms: probe.latencyMs,
      cpu_pct: Number(service.cpu_pct),
      memory_pct: Number(service.memory_pct),
      error_rate_pct: errRate,
      ...(failures.length ? { reason: failures.join("; ") } : {}),
    });

    if (i < 3) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }

  const passed = consecutiveHealthy === 3;
  const last = checks[checks.length - 1];
  const cloudPrefix = cloudProof?.real_changes_applied
    ? `[Cloud Applied: ${cloudProof.summary}] `
    : "";

  const latencyNote =
    passed && last.latency_ms >= thresholds.latencyWarningMs
      ? ` (HTTP 200 healthy; note baseline response ${last.latency_ms}ms > ${thresholds.latencyWarningMs}ms SLO)`
      : "";

  return {
    lastHttpStatus,
    outcome: {
      passed,
      consecutiveHealthyCount: consecutiveHealthy,
      checks,
      afterMetrics: {
        latency_ms: last.latency_ms,
        cpu_pct: last.cpu_pct,
        memory_pct: last.memory_pct,
        error_rate_pct: last.error_rate_pct,
        availability: passed ? 100 : 0,
      },
      summary: passed
        ? `${cloudPrefix}Live HTTPS verification passed: 3/3 probes returned HTTP 200 (${last.latency_ms}ms) for ${endpointUrl}.${latencyNote}`
        : `${cloudPrefix}Live HTTPS verification failed (${consecutiveHealthy}/3 healthy): ${checks.find((c) => !c.healthy)?.reason ?? "threshold exceeded"}.`,
      alternativeActionId: passed
        ? null
        : ACTION_REGISTRY[actionId].alternative_fallback,
    },
  };
}

interface VercelDeploymentItem {
  uid: string;
  name: string;
  url: string;
  state?: string;
  readyState?: string;
  target?: string;
  createdAt?: number;
}

function getVercelTokenForService(service: MonitoredService): string | null {
  const enc = service.metadata?.vercel_token_enc;
  if (typeof enc === "string" && enc.startsWith("v1:")) {
    const dec = decryptCloudSecret(enc);
    if (dec) return dec;
  }
  const envTok = process.env.VERCEL_CONTROL_TOKEN?.trim();
  return envTok || null;
}

async function waitForVercelDeploymentReady(params: {
  deploymentId: string;
  token: string;
  teamId?: string | null;
  maxWaitMs?: number;
}): Promise<string> {
  const deadline = Date.now() + (params.maxWaitMs ?? 12_000);
  const qs = params.teamId ? `?teamId=${encodeURIComponent(params.teamId)}` : "";
  let state = "INITIALIZING";

  while (Date.now() < deadline) {
    try {
      const res = await fetch(
        `https://api.vercel.com/v13/deployments/${encodeURIComponent(params.deploymentId)}${qs}`,
        {
          headers: { Authorization: `Bearer ${params.token}` },
          signal: AbortSignal.timeout(4000),
        },
      );
      if (res.ok) {
        const json = (await res.json()) as { readyState?: string; status?: string };
        state = json.readyState || json.status || state;
        if (state === "READY" || state === "ERROR" || state === "CANCELED") {
          return state;
        }
      }
    } catch {
      // Keep polling within bounded window
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  return state;
}

async function runLiveWarmupBurst(
  endpointUrl: string,
  count: number,
  parallel: boolean,
): Promise<{
  requests_sent: number;
  before_latency_ms: number | null;
  warm_latency_ms: number | null;
  all_http_ok: boolean;
}> {
  const check = await validateSafeExternalHttpsUrl(endpointUrl);
  if (!check.valid) {
    return {
      requests_sent: 0,
      before_latency_ms: null,
      warm_latency_ms: null,
      all_http_ok: false,
    };
  }
  const target = check.url.toString();

  const pingOnce = async () => {
    const t0 = Date.now();
    try {
      const res = await fetch(target, {
        method: "GET",
        cache: "no-store",
        signal: AbortSignal.timeout(7000),
      });
      await res.body?.cancel().catch(() => {});
      return { ok: res.status >= 200 && res.status < 400, latency: Date.now() - t0 };
    } catch {
      return { ok: false, latency: Date.now() - t0 };
    }
  };

  let results: Array<{ ok: boolean; latency: number }> = [];
  if (parallel) {
    results = await Promise.all(Array.from({ length: count }, () => pingOnce()));
  } else {
    for (let i = 0; i < count; i++) {
      results.push(await pingOnce());
    }
  }

  return {
    requests_sent: results.length,
    before_latency_ms: results[0]?.latency ?? null,
    warm_latency_ms: results[results.length - 1]?.latency ?? null,
    all_http_ok: results.every((r) => r.ok),
  };
}

/**
 * Executes real cloud/webhook remediation against a connected production service:
 * 1. Real Vercel API Redeploy / Scale Warm-Out / Instant Rollback (when linked)
 * 2. Signed HTTPS Recovery Webhook dispatch (when configured)
 * 3. Live HTTPS instance warmup burst & latency measurement
 */
export async function executeRealCloudRemediation(params: {
  service: MonitoredService;
  actionId: RemediationActionId;
  incidentId: string;
  remediationRunId: string;
  approvedByEmail: string;
  smartStrategy?: SmartRemediationStrategy | null;
}): Promise<CloudExecutionProof> {
  const { service, actionId, incidentId, remediationRunId, approvedByEmail, smartStrategy } =
    params;
  const nowIso = () => new Date().toISOString();
  const steps: CloudExecutionProof["steps_executed"] = [];

  const vercelProjectId =
    typeof service.metadata?.vercel_project_id === "string"
      ? service.metadata.vercel_project_id.trim()
      : "";
  const vercelTeamId =
    typeof service.metadata?.vercel_team_id === "string"
      ? service.metadata.vercel_team_id.trim()
      : "";
  const vercelToken = getVercelTokenForService(service);

  let vercelAction: CloudExecutionProof["vercel_action"] | undefined;
  let webhookAction: CloudExecutionProof["webhook_action"] | undefined;

  // 1. Real Vercel API Action (Deploy / Rollback / Recycle)
  if (vercelProjectId && vercelToken) {
    const teamQs = vercelTeamId ? `&teamId=${encodeURIComponent(vercelTeamId)}` : "";
    const teamQsOnly = vercelTeamId ? `?teamId=${encodeURIComponent(vercelTeamId)}` : "";

    try {
      const listRes = await fetch(
        `https://api.vercel.com/v6/deployments?projectId=${encodeURIComponent(vercelProjectId)}&target=production&state=READY&limit=5${teamQs}`,
        {
          headers: { Authorization: `Bearer ${vercelToken}` },
          signal: AbortSignal.timeout(7000),
        },
      );
      const listData = (await listRes.json()) as {
        deployments?: VercelDeploymentItem[];
      };
      const readyDeployments = listData.deployments ?? [];
      const latest = readyDeployments[0];
      const previous = readyDeployments[1];

      if (actionId === "rollback_release" && previous && latest) {
        const rbRes = await fetch(
          `https://api.vercel.com/v9/projects/${encodeURIComponent(vercelProjectId)}/rollback/${encodeURIComponent(previous.uid)}${teamQsOnly}`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${vercelToken}`,
              "Content-Type": "application/json",
            },
            signal: AbortSignal.timeout(8000),
          },
        );
        if (rbRes.ok || rbRes.status === 202) {
          vercelAction = {
            operation: "rollback",
            project_id: vercelProjectId,
            deployment_id: previous.uid,
            deployment_url: `https://${previous.url}`,
            previous_deployment_id: latest.uid,
            ready_state: "READY",
          };
          steps.push({
            step: "Vercel Instant Rollback",
            target: vercelProjectId,
            status: "succeeded",
            detail: `Rolled back production alias from ${latest.uid} to verified stable build ${previous.uid}.`,
            timestamp: nowIso(),
          });
        } else {
          // Fallback to redeploying the prior stable deployment if instant rollback is unavailable
          const redepRes = await fetch(
            `https://api.vercel.com/v13/deployments?forceNew=1${teamQs}`,
            {
              method: "POST",
              headers: {
                Authorization: `Bearer ${vercelToken}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                deploymentId: previous.uid,
                name: previous.name || service.slug,
                project: vercelProjectId,
                target: "production",
              }),
              signal: AbortSignal.timeout(9000),
            },
          );
          const redepJson = (await redepRes.json().catch(() => ({}))) as {
            id?: string;
            url?: string;
          };
          if (redepRes.ok && redepJson.id) {
            const readyState = await waitForVercelDeploymentReady({
              deploymentId: redepJson.id,
              token: vercelToken,
              teamId: vercelTeamId || null,
            });
            vercelAction = {
              operation: "rollback",
              project_id: vercelProjectId,
              deployment_id: redepJson.id,
              deployment_url: redepJson.url ? `https://${redepJson.url}` : undefined,
              previous_deployment_id: latest.uid,
              ready_state: readyState,
            };
            steps.push({
              step: "Vercel Stable Redeploy Rollback",
              target: vercelProjectId,
              status: "succeeded",
              detail: `Re-deployed stable artifact ${previous.uid} as ${redepJson.id} (state: ${readyState}).`,
              timestamp: nowIso(),
            });
          } else {
            steps.push({
              step: "Vercel Rollback Attempt",
              target: vercelProjectId,
              status: "failed",
              detail: `Vercel API returned HTTP ${rbRes.status}; ensure at least 2 production builds exist.`,
              timestamp: nowIso(),
            });
          }
        }
      } else if (latest) {
        const createRes = await fetch(
          `https://api.vercel.com/v13/deployments?forceNew=1${teamQs}`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${vercelToken}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              deploymentId: latest.uid,
              name: latest.name || service.slug,
              project: vercelProjectId,
              target: "production",
            }),
            signal: AbortSignal.timeout(9000),
          },
        );
        const created = (await createRes.json().catch(() => ({}))) as {
          id?: string;
          url?: string;
          readyState?: string;
        };
        if (createRes.ok && created.id) {
          const readyState = await waitForVercelDeploymentReady({
            deploymentId: created.id,
            token: vercelToken,
            teamId: vercelTeamId || null,
          });
          vercelAction = {
            operation: actionId === "scale_worker" ? "scale_warm" : "redeploy",
            project_id: vercelProjectId,
            deployment_id: created.id,
            deployment_url: created.url ? `https://${created.url}` : undefined,
            previous_deployment_id: latest.uid,
            ready_state: readyState,
          };
          steps.push({
            step: `Vercel ${ACTION_REGISTRY[actionId].label}`,
            target: vercelProjectId,
            status: "succeeded",
            detail: `Triggered fresh production container rollout ${created.id} (state: ${readyState}) replacing ${latest.uid}.`,
            timestamp: nowIso(),
          });
        } else {
          steps.push({
            step: "Vercel Production Redeploy",
            target: vercelProjectId,
            status: "failed",
            detail: `Vercel deployment API returned HTTP ${createRes.status}.`,
            timestamp: nowIso(),
          });
        }
      } else {
        steps.push({
          step: "Vercel Deployment Lookup",
          target: vercelProjectId,
          status: "skipped",
          detail: "No READY production deployment found on linked Vercel project.",
          timestamp: nowIso(),
        });
      }
    } catch (err) {
      steps.push({
        step: "Vercel API Control",
        target: vercelProjectId,
        status: "failed",
        detail: redactSensitiveText(
          err instanceof Error ? err.message : "Vercel API request failed",
        ),
        timestamp: nowIso(),
      });
    }
  }

  // 2. Custom Recovery Webhook / Deploy Hook (SSRF-guarded)
  if (service.recovery_webhook_url) {
    const hookCheck = await validateSafeExternalHttpsUrl(service.recovery_webhook_url);
    if (hookCheck.valid) {
      try {
        const hookRes = await fetch(hookCheck.url.toString(), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "ProjectSentinel-RemediationRunner/2.0",
            "X-Sentinel-Event": "remediation.execute",
            "X-Sentinel-Action": actionId,
            "X-Sentinel-Incident": incidentId,
          },
          body: JSON.stringify({
            source: "project-sentinel",
            event: "remediation.execute",
            action_id: actionId,
            incident_id: incidentId,
            remediation_run_id: remediationRunId,
            service_slug: service.slug,
            service_name: service.name,
            approved_by: approvedByEmail,
            smart_strategy: smartStrategy ?? null,
            timestamp: nowIso(),
          }),
          signal: AbortSignal.timeout(7000),
        });
        const bodyPreview = redactSensitiveText((await hookRes.text().catch(() => "")).slice(0, 140));
        webhookAction = {
          url_host: hookCheck.url.hostname,
          http_status: hookRes.status,
          ...(bodyPreview ? { response_excerpt: bodyPreview } : {}),
        };
        steps.push({
          step: "Recovery Webhook Dispatch",
          target: hookCheck.url.hostname,
          status: hookRes.ok ? "succeeded" : "failed",
          detail: `POST https://${hookCheck.url.hostname} returned HTTP ${hookRes.status}.`,
          timestamp: nowIso(),
        });
      } catch (err) {
        webhookAction = { url_host: hookCheck.url.hostname };
        steps.push({
          step: "Recovery Webhook Dispatch",
          target: hookCheck.url.hostname,
          status: "failed",
          detail: err instanceof Error ? err.message : "Webhook timeout",
          timestamp: nowIso(),
        });
      }
    }
  }

  // 3. Live External Endpoint Warmup & Pool Pre-Heat (eliminates cold starts after redeploy)
  let warmupAction: CloudExecutionProof["warmup_action"] | undefined;
  if (service.endpoint_url?.startsWith("https://")) {
    const burstCount = actionId === "scale_worker" ? 4 : 2;
    warmupAction = await runLiveWarmupBurst(
      service.endpoint_url,
      burstCount,
      actionId === "scale_worker",
    );
    steps.push({
      step:
        actionId === "scale_worker"
          ? "Concurrent Serverless Scale-Warm Burst"
          : "Post-Action HTTPS Instance Warmup",
      target: service.endpoint_url,
      status: warmupAction.all_http_ok ? "succeeded" : "failed",
      detail: `Sent ${warmupAction.requests_sent} live HTTPS probe(s): ${warmupAction.before_latency_ms ?? "—"}ms -> ${warmupAction.warm_latency_ms ?? "—"}ms (HTTP OK: ${warmupAction.all_http_ok}).`,
      timestamp: nowIso(),
    });
  }

  const realChangesApplied = Boolean(
    vercelAction?.deployment_id || (webhookAction?.http_status && webhookAction.http_status < 400),
  );

  const mode: CloudExecutionProof["mode"] =
    vercelAction && webhookAction
      ? "vercel_and_webhook"
      : vercelAction
        ? "vercel_api"
        : webhookAction
          ? "webhook"
          : "http_warmup_only";

  const summaryParts: string[] = [];
  if (vercelAction?.deployment_id) {
    summaryParts.push(
      `Vercel ${vercelAction.operation} ${vercelAction.deployment_id} (${vercelAction.ready_state ?? "TRIGGERED"})`,
    );
  }
  if (webhookAction?.http_status) {
    summaryParts.push(`Webhook ${webhookAction.url_host} HTTP ${webhookAction.http_status}`);
  }
  if (warmupAction?.requests_sent) {
    summaryParts.push(
      `Warmup ${warmupAction.before_latency_ms ?? "?"}ms -> ${warmupAction.warm_latency_ms ?? "?"}ms`,
    );
  }

  return {
    mode,
    action_id: actionId,
    real_changes_applied: realChangesApplied,
    target_endpoint: service.endpoint_url,
    steps_executed: steps,
    vercel_action: vercelAction,
    webhook_action: webhookAction,
    warmup_action: warmupAction,
    summary:
      summaryParts.join(" · ") ||
      `${ACTION_REGISTRY[actionId].label} applied on managed service state.`,
  };
}
