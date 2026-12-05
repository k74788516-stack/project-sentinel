import crypto from "node:crypto";
import dns from "node:dns/promises";
import { validateSafeExternalHttpsUrl, executeSafeHttpsProbe } from "./ssrf-guard";
import {
  ACTION_REGISTRY,
  evaluateActionProviderCapability,
} from "./remediation-registry";
import { redactSensitiveText } from "./security";
import type { AnomalyThresholds } from "./anomaly-engine";
import type { IncidentBundle } from "./incident-loader";
import type {
  CloudExecutionProof,
  MonitoredService,
  RemediationActionId,
  SmartRemediationStrategy,
} from "./types";

function getCandidateEncryptionSecrets(): string[] {
  return Array.from(
    new Set(
      [
        process.env.SENTINEL_ENCRYPTION_KEY?.trim(),
        process.env.SUPABASE_SECRET_KEY?.trim(),
        process.env.SENTINEL_INGEST_TOKEN?.trim(),
        "project-sentinel-local-encryption-fallback",
      ].filter((v): v is string => Boolean(v)),
    ),
  );
}

function getEncryptionKey(secretOverride?: string): Buffer {
  const secret =
    secretOverride ||
    process.env.SENTINEL_ENCRYPTION_KEY?.trim() ||
    process.env.SUPABASE_SECRET_KEY?.trim() ||
    process.env.SENTINEL_INGEST_TOKEN?.trim() ||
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
  if (!payload.startsWith("v1:")) return null;
  const [, ivHex, tagHex, cipherHex] = payload.split(":");
  if (!ivHex || !tagHex || !cipherHex) return null;

  for (const secret of getCandidateEncryptionSecrets()) {
    try {
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        getEncryptionKey(secret),
        Buffer.from(ivHex, "hex"),
      );
      decipher.setAuthTag(Buffer.from(tagHex, "hex"));
      const clear = Buffer.concat([
        decipher.update(Buffer.from(cipherHex, "hex")),
        decipher.final(),
      ]);
      return clear.toString("utf8");
    } catch {
      // Try next rotation secret candidate for backwards compatibility
    }
  }
  return null;
}

export function generateWebhookSecret(): string {
  return `snt_whsec_${crypto.randomBytes(24).toString("hex")}`;
}

export function signWebhookPayload(params: {
  secret: string;
  rawBody: string;
  timestampSeconds?: number;
}): { timestamp: string; signature: string } {
  const timestamp = String(params.timestampSeconds ?? Math.floor(Date.now() / 1000));
  const hmac = crypto
    .createHmac("sha256", params.secret)
    .update(`${timestamp}.${params.rawBody}`)
    .digest("hex");
  return { timestamp, signature: `sha256=${hmac}` };
}

/**
 * Receiver-side HMAC-SHA256 verification helper using timing-safe comparison & replay window guard.
 */
export function verifyWebhookHmacSignature(params: {
  secret: string;
  rawBody: string;
  timestampHeader: string | null | undefined;
  signatureHeader: string | null | undefined;
  maxAgeSeconds?: number;
  nowSeconds?: number;
}): { valid: boolean; reason?: string } {
  const ts = Number(params.timestampHeader ?? "");
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const maxAge = params.maxAgeSeconds ?? 300;
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > maxAge) {
    return { valid: false, reason: "Expired or missing X-Sentinel-Timestamp." };
  }
  const sig = params.signatureHeader?.trim() || "";
  if (!sig.startsWith("sha256=")) {
    return { valid: false, reason: "Missing sha256= X-Sentinel-Signature-256 header." };
  }
  const expected = signWebhookPayload({
    secret: params.secret,
    rawBody: params.rawBody,
    timestampSeconds: ts,
  }).signature;
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: "Invalid webhook HMAC signature." };
  }
  return { valid: true };
}

export function buildDomainVerificationToken(
  workspaceId: string,
  hostname: string,
): string {
  const baseSecret =
    process.env.SENTINEL_ENCRYPTION_KEY?.trim() ||
    process.env.SUPABASE_SECRET_KEY?.trim() ||
    process.env.SENTINEL_INGEST_TOKEN?.trim() ||
    "sentinel-domain-verify";
  const digest = crypto
    .createHmac("sha256", baseSecret)
    .update(`${workspaceId}:${hostname.toLowerCase()}`)
    .digest("hex")
    .slice(0, 28);
  return `sentinel-verify=${digest}`;
}

export async function verifyDomainOwnership(params: {
  endpointUrl: string;
  expectedToken: string;
}): Promise<{
  verified: boolean;
  host: string;
  method?: "dns_txt" | "well_known";
  reason?: string;
}> {
  const urlCheck = await validateSafeExternalHttpsUrl(params.endpointUrl);
  if (!urlCheck.valid) {
    return { verified: false, host: "", reason: urlCheck.reason };
  }
  const host = urlCheck.url.hostname.toLowerCase();
  const token = params.expectedToken.trim();

  // 1. Check DNS TXT records on _sentinel-verify.<host> or <host>
  for (const txtHost of [`_sentinel-verify.${host}`, host]) {
    try {
      const records = await dns.resolveTxt(txtHost);
      const flattened = records.map((chunks) => chunks.join("").trim());
      if (flattened.some((val) => val === token || val.includes(token))) {
        return { verified: true, host, method: "dns_txt" };
      }
    } catch {
      // Fall through to HTTP well-known verification
    }
  }

  // 2. Check HTTPS well-known challenge file (SSRF-guarded, no blind cross-origin redirects)
  const challengeUrl = `https://${host}/.well-known/sentinel-verify.txt`;
  const challengeCheck = await validateSafeExternalHttpsUrl(challengeUrl);
  if (challengeCheck.valid) {
    try {
      const res = await fetch(challengeCheck.url.toString(), {
        method: "GET",
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(6000),
        headers: { "User-Agent": "ProjectSentinel-DomainVerifier/1.0" },
      });
      if (res.ok) {
        const txt = (await res.text()).trim();
        if (txt === token || txt.split(/\r?\n/).some((line) => line.trim() === token)) {
          return { verified: true, host, method: "well_known" };
        }
      }
    } catch {
      // Verification file unreachable or mismatch
    }
  }

  return {
    verified: false,
    host,
    reason: `Ownership token "${token}" was not found in DNS TXT (_sentinel-verify.${host}) or https://${host}/.well-known/sentinel-verify.txt.`,
  };
}

/**
 * Strips server-only encrypted cloud tokens before returning service rows to browser clients.
 */
export function sanitizeServiceForClient(service: MonitoredService): MonitoredService {
  const meta = { ...(service.metadata ?? {}) };
  const hasEncryptedToken = typeof meta.vercel_token_enc === "string" && meta.vercel_token_enc.length > 0;
  const hasWebhookSecret = typeof meta.webhook_secret_enc === "string" && meta.webhook_secret_enc.length > 0;
  const projectId = typeof meta.vercel_project_id === "string" ? meta.vercel_project_id : null;
  const tokenHint = typeof meta.vercel_token_hint === "string" ? meta.vercel_token_hint : null;
  delete meta.vercel_token_enc;
  delete meta.webhook_secret_enc;

  return {
    ...service,
    metadata: {
      ...meta,
      vercel_configured: Boolean(
        projectId && (hasEncryptedToken || process.env.VERCEL_CONTROL_TOKEN),
      ),
      webhook_signing_configured: Boolean(
        hasWebhookSecret || process.env.SENTINEL_WEBHOOK_SECRET || process.env.SENTINEL_INGEST_TOKEN,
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

export async function checkVercelDeploymentStatus(params: {
  deploymentId: string;
  token: string;
  teamId?: string | null;
}): Promise<string> {
  const qs = params.teamId ? `?teamId=${encodeURIComponent(params.teamId)}` : "";
  try {
    const res = await fetch(
      `https://api.vercel.com/v13/deployments/${encodeURIComponent(params.deploymentId)}${qs}`,
      {
        headers: { Authorization: `Bearer ${params.token}` },
        signal: AbortSignal.timeout(5000),
      },
    );
    if (res.ok) {
      const json = (await res.json()) as { readyState?: string; status?: string };
      return json.readyState || json.status || "UNKNOWN";
    }
  } catch {
    // Query transient failure
  }
  return "UNKNOWN";
}

export async function verifyExternalServiceRecovery(params: {
  service: MonitoredService;
  actionId: RemediationActionId;
  incidentTitle: string;
  thresholds: AnomalyThresholds;
  cloudProof?: CloudExecutionProof | null;
}) {
  const { service, actionId, thresholds, cloudProof } = params;
  const endpointUrl = service.endpoint_url!;
  const isPersistentFault = Boolean(service.metadata?.persistent_fault);

  // Guard 1: Hold verification whenever deployment rollout is still QUEUED/BUILDING
  const pendingDeploymentId = cloudProof?.vercel_action?.deployment_id;
  let currentReadyState = cloudProof?.vercel_action?.ready_state;
  if (cloudProof?.pending_rollout || (pendingDeploymentId && currentReadyState && currentReadyState !== "READY")) {
    const vTok = getVercelTokenForService(service);
    if (pendingDeploymentId && vTok) {
      const vercelTeamId =
        typeof service.metadata?.vercel_team_id === "string"
          ? service.metadata.vercel_team_id.trim()
          : null;
      currentReadyState = await checkVercelDeploymentStatus({
        deploymentId: pendingDeploymentId,
        token: vTok,
        teamId: vercelTeamId,
      });
    }

    if (currentReadyState === "ERROR" || currentReadyState === "CANCELED") {
      return {
        lastHttpStatus: null,
        outcome: {
          passed: false,
          awaitingRollout: false,
          consecutiveHealthyCount: 0,
          checks: [],
          afterMetrics: {
            latency_ms: Number(service.latency_ms),
            cpu_pct: service.cpu_pct,
            memory_pct: service.memory_pct,
            error_rate_pct: Number(service.error_rate_pct),
            availability: 0,
          },
          summary: `Verification failed: Vercel deployment ${pendingDeploymentId} ended with state "${currentReadyState}".`,
          alternativeActionId: ACTION_REGISTRY[actionId].alternative_fallback,
        },
      };
    }

    if (currentReadyState !== "READY") {
      return {
        lastHttpStatus: null,
        outcome: {
          passed: false,
          awaitingRollout: true,
          consecutiveHealthyCount: 0,
          checks: [],
          afterMetrics: {
            latency_ms: Number(service.latency_ms),
            cpu_pct: service.cpu_pct,
            memory_pct: service.memory_pct,
            error_rate_pct: Number(service.error_rate_pct),
            availability: Number(service.availability),
          },
          summary: `Verification waiting: Vercel deployment ${pendingDeploymentId ?? "rollout"} is currently ${currentReadyState || "QUEUED"}. Refusing to verify against older deployment containers.`,
          alternativeActionId: null,
        },
      };
    }
  }

  // Brief warmup request so post-deploy containers serve warm requests cleanly
  await executeSafeHttpsProbe(endpointUrl).catch(() => null);

  const hasRuntimeMetrics = Boolean(service.metadata?.runtime_telemetry);
  const checks: Array<{
    sample: number;
    healthy: boolean;
    latency_ms: number;
    cpu_pct: number | null;
    memory_pct: number | null;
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
    if (probe.latencyMs >= thresholds.latencyWarningMs) {
      failures.push(
        `latency ${probe.latencyMs}ms >= ${thresholds.latencyWarningMs}ms SLO`,
      );
    }
    if (hasRuntimeMetrics && service.cpu_pct !== null && Number(service.cpu_pct) >= thresholds.cpuWarningPct) {
      failures.push(`CPU ${service.cpu_pct}% >= ${thresholds.cpuWarningPct}%`);
    }
    if (hasRuntimeMetrics && service.memory_pct !== null && Number(service.memory_pct) >= thresholds.memoryWarningPct) {
      failures.push(`memory ${service.memory_pct}% >= ${thresholds.memoryWarningPct}%`);
    }

    const healthy = failures.length === 0;
    if (healthy) consecutiveHealthy += 1;
    else consecutiveHealthy = 0;

    checks.push({
      sample: i,
      healthy,
      latency_ms: probe.latencyMs,
      cpu_pct: hasRuntimeMetrics && service.cpu_pct !== null ? Number(service.cpu_pct) : null,
      memory_pct: hasRuntimeMetrics && service.memory_pct !== null ? Number(service.memory_pct) : null,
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

  return {
    lastHttpStatus,
    outcome: {
      passed,
      awaitingRollout: false,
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
        ? `${cloudPrefix}Live HTTPS verification passed: 3/3 probes returned HTTP 200 (${last.latency_ms}ms) for ${endpointUrl}.`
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
  const deadline = Date.now() + (params.maxWaitMs ?? 35_000);
  const qs = params.teamId ? `?teamId=${encodeURIComponent(params.teamId)}` : "";
  let state = "INITIALIZING";

  while (Date.now() < deadline) {
    try {
      const res = await fetch(
        `https://api.vercel.com/v13/deployments/${encodeURIComponent(params.deploymentId)}${qs}`,
        {
          headers: { Authorization: `Bearer ${params.token}` },
          signal: AbortSignal.timeout(5000),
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
    await new Promise((r) => setTimeout(r, 2500));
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
  vercelWaitMaxMs?: number;
}): Promise<CloudExecutionProof> {
  const {
    service,
    actionId,
    incidentId,
    remediationRunId,
    approvedByEmail,
    smartStrategy,
    vercelWaitMaxMs,
  } = params;
  const nowIso = () => new Date().toISOString();
  const steps: CloudExecutionProof["steps_executed"] = [];

  const capability = evaluateActionProviderCapability(service, actionId);
  if (!capability.supported) {
    steps.push({
      step: `Provider Capability Check (${actionId})`,
      target: service.name,
      status: "unsupported",
      detail: capability.reason,
      timestamp: nowIso(),
    });
    return {
      mode: "unsupported",
      execution_mode: "unsupported",
      pending_rollout: false,
      action_id: actionId,
      real_changes_applied: false,
      target_endpoint: service.endpoint_url,
      steps_executed: steps,
      summary: capability.reason,
    };
  }

  if (capability.executionMode === "simulated") {
    steps.push({
      step: `[SIMULATED] ${ACTION_REGISTRY[actionId].label}`,
      target: service.name,
      status: "succeeded",
      detail: capability.reason,
      timestamp: nowIso(),
    });
    return {
      mode: "simulated",
      execution_mode: "simulated",
      pending_rollout: false,
      action_id: actionId,
      real_changes_applied: false,
      target_endpoint: service.endpoint_url,
      steps_executed: steps,
      summary: capability.reason,
    };
  }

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
  let pendingRollout = false;

  // 1. Real Vercel API Action (strictly restart_service & rollback_release when linked)
  if (
    (actionId === "restart_service" || actionId === "rollback_release") &&
    vercelProjectId &&
    vercelToken
  ) {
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
            detail: `Rolled back production alias from ${latest.uid} to verified stable build ${previous.uid} (READY).`,
            timestamp: nowIso(),
          });
        } else {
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
              maxWaitMs: vercelWaitMaxMs,
            });
            const isReady = readyState === "READY";
            const isFailed = readyState === "ERROR" || readyState === "CANCELED";
            if (!isReady && !isFailed) pendingRollout = true;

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
              status: isReady ? "succeeded" : isFailed ? "failed" : "pending",
              detail: isReady
                ? `Re-deployed stable artifact ${previous.uid} as ${redepJson.id} (READY).`
                : isFailed
                  ? `Stable rollback deployment ${redepJson.id} failed (${readyState}).`
                  : `Stable rollback deployment ${redepJson.id} is ${readyState}; holding verification until READY.`,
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
            maxWaitMs: vercelWaitMaxMs,
          });
          const isReady = readyState === "READY";
          const isFailed = readyState === "ERROR" || readyState === "CANCELED";
          if (!isReady && !isFailed) pendingRollout = true;

          vercelAction = {
            operation: "redeploy",
            project_id: vercelProjectId,
            deployment_id: created.id,
            deployment_url: created.url ? `https://${created.url}` : undefined,
            previous_deployment_id: latest.uid,
            ready_state: readyState,
          };
          steps.push({
            step: `Vercel ${ACTION_REGISTRY[actionId].label}`,
            target: vercelProjectId,
            status: isReady ? "succeeded" : isFailed ? "failed" : "pending",
            detail: isReady
              ? `Fresh production container rollout ${created.id} reached READY replacing ${latest.uid}.`
              : isFailed
                ? `Production rollout ${created.id} ended in ${readyState}.`
                : `Production rollout ${created.id} is currently ${readyState}; holding verification until READY.`,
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
          status: "failed",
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

  // 2. Custom Recovery Webhook / Deploy Hook (SSRF-guarded + HMAC-SHA256 signed)
  if (service.recovery_webhook_url) {
    const hookCheck = await validateSafeExternalHttpsUrl(service.recovery_webhook_url);
    if (hookCheck.valid) {
      try {
        const rawPayload = JSON.stringify({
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
        });

        const encWebhookSecret =
          typeof service.metadata?.webhook_secret_enc === "string"
            ? decryptCloudSecret(service.metadata.webhook_secret_enc)
            : null;
        const signingSecret =
          encWebhookSecret ||
          process.env.SENTINEL_WEBHOOK_SECRET?.trim() ||
          process.env.SENTINEL_INGEST_TOKEN?.trim() ||
          "";
        const sigHeaders = signingSecret
          ? signWebhookPayload({ secret: signingSecret, rawBody: rawPayload })
          : null;

        const hookRes = await fetch(hookCheck.url.toString(), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "ProjectSentinel-RemediationRunner/2.0",
            "X-Sentinel-Event": "remediation.execute",
            "X-Sentinel-Action": actionId,
            "X-Sentinel-Incident": incidentId,
            ...(sigHeaders
              ? {
                  "X-Sentinel-Timestamp": sigHeaders.timestamp,
                  "X-Sentinel-Signature-256": sigHeaders.signature,
                }
              : {}),
          },
          body: rawPayload,
          signal: AbortSignal.timeout(7000),
        });
        const bodyPreview = redactSensitiveText((await hookRes.text().catch(() => "")).slice(0, 140));
        webhookAction = {
          url_host: hookCheck.url.hostname,
          http_status: hookRes.status,
          signed: Boolean(sigHeaders),
          ...(bodyPreview ? { response_excerpt: bodyPreview } : {}),
        };
        steps.push({
          step: "Recovery Webhook Dispatch",
          target: hookCheck.url.hostname,
          status: hookRes.ok ? "succeeded" : "failed",
          detail: `POST https://${hookCheck.url.hostname} returned HTTP ${hookRes.status}${sigHeaders ? " (HMAC-SHA256 signed)" : ""}.`,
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

  // 3. Live External Endpoint Warmup (runs only once new rollout is READY or on webhook target, never against QUEUED old containers)
  let warmupAction: CloudExecutionProof["warmup_action"] | undefined;
  if (
    service.endpoint_url?.startsWith("https://") &&
    !pendingRollout &&
    vercelAction?.ready_state !== "ERROR" &&
    vercelAction?.ready_state !== "CANCELED"
  ) {
    const burstCount = actionId === "scale_worker" ? 4 : 2;
    warmupAction = await runLiveWarmupBurst(
      service.endpoint_url,
      burstCount,
      actionId === "scale_worker",
    );
    steps.push({
      step:
        actionId === "scale_worker"
          ? "Post-Scale HTTPS Pre-Warm Burst"
          : "Post-Action HTTPS Instance Warmup",
      target: service.endpoint_url,
      status: warmupAction.all_http_ok ? "succeeded" : "failed",
      detail: `Sent ${warmupAction.requests_sent} live HTTPS probe(s): ${warmupAction.before_latency_ms ?? "—"}ms -> ${warmupAction.warm_latency_ms ?? "—"}ms (HTTP OK: ${warmupAction.all_http_ok}).`,
      timestamp: nowIso(),
    });
  }

  const vercelReady = Boolean(vercelAction?.deployment_id && vercelAction.ready_state === "READY");
  const webhookOk = Boolean(webhookAction?.http_status && webhookAction.http_status >= 200 && webhookAction.http_status < 400);
  const realChangesApplied = vercelReady || webhookOk;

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
      `Vercel ${vercelAction.operation} ${vercelAction.deployment_id} (${vercelAction.ready_state ?? "UNKNOWN"})`,
    );
  }
  if (webhookAction?.http_status) {
    summaryParts.push(
      `Webhook ${webhookAction.url_host} HTTP ${webhookAction.http_status}${webhookAction.signed ? " [signed]" : ""}`,
    );
  }
  if (warmupAction?.requests_sent) {
    summaryParts.push(
      `Warmup ${warmupAction.before_latency_ms ?? "?"}ms -> ${warmupAction.warm_latency_ms ?? "?"}ms`,
    );
  }

  return {
    mode,
    execution_mode: vercelAction ? "real_cloud" : webhookAction ? "webhook" : "unsupported",
    pending_rollout: pendingRollout,
    action_id: actionId,
    real_changes_applied: realChangesApplied,
    target_endpoint: service.endpoint_url,
    steps_executed: steps,
    vercel_action: vercelAction,
    webhook_action: webhookAction,
    warmup_action: warmupAction,
    summary:
      summaryParts.join(" · ") ||
      `${ACTION_REGISTRY[actionId].label} did not apply verified cloud changes.`,
  };
}
