import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  applyControlledRemediationEffect,
  validateActionAllowlist,
} from "@/lib/sentinel/remediation-registry";
import { validateSafeExternalHttpsUrl } from "@/lib/sentinel/ssrf-guard";
import { checkRateLimit } from "@/lib/sentinel/rate-limit";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService, RemediationActionId } from "@/lib/sentinel/types";

const ExecuteSchema = z.object({
  remediationRunId: z.string().uuid(),
});

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  const rl = checkRateLimit(`execute:${session.user.id}`, 20, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Execution rate limit exceeded.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = ExecuteSchema.safeParse(body);
  if (!parsed.success || !isValidUuid(parsed.data.remediationRunId)) {
    return safeErrorResponse(400, "Invalid remediationRunId.", "VALIDATION_ERROR");
  }

  const { supabase, workspace, member } = session;
  const { remediationRunId } = parsed.data;

  const { data: run } = await supabase
    .from("remediation_runs")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("id", remediationRunId)
    .maybeSingle();

  if (!run) {
    return safeErrorResponse(404, "Remediation run not found.", "NOT_FOUND");
  }

  if (run.approval_status !== "approved") {
    return safeErrorResponse(
      403,
      "Execution blocked: explicit human operator approval is required prior to running remediation.",
      "APPROVAL_REQUIRED",
    );
  }

  if (run.execution_status !== "pending") {
    return safeErrorResponse(
      409,
      `Idempotency guard: remediation run is already "${run.execution_status}".`,
      "DUPLICATE_EXECUTION",
    );
  }

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("id", run.service_id)
    .single();

  if (!serviceRow) {
    return safeErrorResponse(404, "Target service not found.", "NOT_FOUND");
  }

  const service = serviceRow as MonitoredService;
  const allowCheck = validateActionAllowlist(run.action_id, service);
  if (!allowCheck.valid) {
    return safeErrorResponse(403, allowCheck.reason, "ACTION_REJECTED");
  }

  // Atomic idempotent transition from pending -> running
  const { data: claimed, error: claimErr } = await supabase
    .from("remediation_runs")
    .update({
      execution_status: "running",
      before_metrics: {
        latency_ms: Number(service.latency_ms),
        cpu_pct: Number(service.cpu_pct),
        memory_pct: Number(service.memory_pct),
        error_rate_pct: Number(service.error_rate_pct),
        availability: Number(service.availability),
      },
    })
    .eq("id", run.id)
    .eq("execution_status", "pending")
    .eq("approval_status", "approved")
    .select("id")
    .maybeSingle();

  if (claimErr || !claimed) {
    return safeErrorResponse(
      409,
      "Concurrent or duplicate execution prevented by idempotency lock.",
      "IDEMPOTENCY_CONFLICT",
    );
  }

  await supabase
    .from("incidents")
    .update({ status: "EXECUTING" })
    .eq("id", run.incident_id);

  const { patch, actionSummary } = applyControlledRemediationEffect(
    service,
    run.action_id as RemediationActionId,
  );

  // If external customer service has an SSRF-validated Recovery Webhook / Vercel Deploy Hook, dispatch it!
  let webhookReport: {
    dispatched: boolean;
    httpStatus?: number;
    error?: string;
  } = { dispatched: false };

  let effectiveSummary = actionSummary;

  if (service.recovery_webhook_url) {
    const hookCheck = await validateSafeExternalHttpsUrl(
      service.recovery_webhook_url,
    );
    if (hookCheck.valid) {
      try {
        const hookRes = await fetch(hookCheck.url.toString(), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "ProjectSentinel-RemediationRunner/1.0",
            "X-Sentinel-Event": "remediation.execute",
            "X-Sentinel-Action": run.action_id,
            "X-Sentinel-Incident": run.incident_id,
          },
          body: JSON.stringify({
            source: "project-sentinel",
            event: "remediation.execute",
            action_id: run.action_id,
            incident_id: run.incident_id,
            remediation_run_id: run.id,
            service_slug: service.slug,
            service_name: service.name,
            approved_by: member.email,
            timestamp: new Date().toISOString(),
          }),
          signal: AbortSignal.timeout(7000),
        });
        await hookRes.body?.cancel().catch(() => {});
        webhookReport = { dispatched: true, httpStatus: hookRes.status };
        effectiveSummary = `${actionSummary} Dispatched recovery webhook (HTTP ${hookRes.status}).`;
      } catch (err) {
        webhookReport = {
          dispatched: true,
          error: err instanceof Error ? err.message : "Webhook timeout",
        };
        effectiveSummary = `${actionSummary} Webhook dispatch encountered error (${webhookReport.error}).`;
      }
    }
  }

  // For external probe-only services, preserve real runtime flag (do not overwrite CPU/mem with synthetic values)
  const isExternalOnly =
    service.telemetry_mode === "external_probe" &&
    !service.metadata?.runtime_telemetry;

  const finalPatch = isExternalOnly
    ? {
        status: "recovering" as const,
        last_checked_at: new Date().toISOString(),
      }
    : patch;

  await supabase
    .from("monitored_services")
    .update(finalPatch)
    .eq("id", service.id);

  const nowIso = new Date().toISOString();

  await supabase.from("log_entries").insert({
    workspace_id: workspace.id,
    service_id: service.id,
    incident_id: run.incident_id,
    level: "INFO",
    message: effectiveSummary,
    request_id: `rem-${Date.now().toString(36)}`,
    trace_id: `tr-rem-${run.id.slice(0, 8)}`,
    metadata: {
      action_id: run.action_id,
      actor: member.display_name,
      webhook: webhookReport,
    },
    logged_at: nowIso,
  });

  await supabase
    .from("remediation_runs")
    .update({
      execution_status: "succeeded",
      executed_at: nowIso,
    })
    .eq("id", run.id);

  await supabase
    .from("incidents")
    .update({ status: "VERIFYING" })
    .eq("id", run.incident_id);

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: run.incident_id,
    remediation_run_id: run.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type: "REMEDIATION_EXECUTED",
    summary: effectiveSummary,
    details: {
      action_id: run.action_id,
      webhook: webhookReport,
      before_metrics: {
        latency_ms: service.latency_ms,
        cpu_pct: service.cpu_pct,
        memory_pct: service.memory_pct,
        error_rate_pct: service.error_rate_pct,
      },
    },
  });

  return NextResponse.json({
    ok: true,
    remediation_run_id: run.id,
    action_id: run.action_id,
    summary: effectiveSummary,
    webhook: webhookReport,
    next_step: "verify",
  });
}
