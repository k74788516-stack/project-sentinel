import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { evaluateRecoveryVerification } from "@/lib/sentinel/verification-engine";
import { verifyExternalServiceRecovery } from "@/lib/sentinel/cloud-control";
import { ACTION_REGISTRY } from "@/lib/sentinel/remediation-registry";
import { MAX_AUTONOMOUS_ATTEMPTS } from "@/lib/sentinel/auto-fix";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import type { AnomalyThresholds } from "@/lib/sentinel/anomaly-engine";
import type {
  IncidentAiRawReport,
  MonitoredService,
  RemediationActionId,
} from "@/lib/sentinel/types";

export const maxDuration = 60;

const VerifySchema = z.object({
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

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = VerifySchema.safeParse(body);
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

  if (run.execution_status !== "succeeded") {
    return safeErrorResponse(
      400,
      "Verification requires an executed remediation run.",
      "EXECUTION_REQUIRED",
    );
  }

  if (run.verification_status === "passed") {
    return safeErrorResponse(
      409,
      "Remediation run has already passed recovery verification.",
      "ALREADY_VERIFIED",
    );
  }

  const { data: verifyLock } = await supabase
    .from("remediation_runs")
    .update({ verification_status: "verifying" })
    .eq("id", run.id)
    .eq("verification_status", "pending")
    .select("id")
    .maybeSingle();

  if (!verifyLock) {
    return safeErrorResponse(
      409,
      "Verification is already running or completed for this run.",
      "VERIFY_CONFLICT",
    );
  }

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("id", run.service_id)
    .single();

  const { data: incidentRow } = await supabase
    .from("incidents")
    .select("*")
    .eq("id", run.incident_id)
    .single();

  if (!serviceRow || !incidentRow) {
    await supabase
      .from("remediation_runs")
      .update({ verification_status: "pending" })
      .eq("id", run.id)
      .eq("verification_status", "verifying");
    return safeErrorResponse(404, "Service or incident not found.", "NOT_FOUND");
  }

  const service = serviceRow as MonitoredService;

  const thresholds: AnomalyThresholds = {
    cpuWarningPct: workspace.cpu_warning_threshold,
    memoryWarningPct: workspace.memory_warning_threshold,
    latencyWarningMs: workspace.latency_warning_threshold_ms,
    errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
  };

  let outcome;
  let lastHttpStatus: number | null = null;

  if (service.endpoint_url?.startsWith("https://")) {
    const rawReport = (incidentRow.ai_raw_report ?? null) as IncidentAiRawReport | null;
    const ext = await verifyExternalServiceRecovery({
      service,
      actionId: run.action_id as RemediationActionId,
      incidentTitle: String(incidentRow.title),
      thresholds,
      cloudProof: rawReport?.last_execution_proof ?? null,
    });
    outcome = ext.outcome;
    lastHttpStatus = ext.lastHttpStatus;
  } else {
    // Internal /api/health probe + state machine verification
    let liveProbeLatencyMs: number | null = null;
    let liveProbeOk: boolean | null = null;
    if (service.endpoint_url?.startsWith("/api/health")) {
      try {
        const targetUrl = new URL(service.endpoint_url, req.nextUrl.origin);
        const t0 = Date.now();
        const res = await fetch(targetUrl.toString(), {
          cache: "no-store",
          signal: AbortSignal.timeout(4000),
        });
        liveProbeLatencyMs = Math.max(4, Date.now() - t0);
        liveProbeOk = res.ok;
        lastHttpStatus = res.status;
      } catch {
        liveProbeOk = false;
        liveProbeLatencyMs = 900;
        lastHttpStatus = 503;
      }
    }

    outcome = evaluateRecoveryVerification({
      service,
      actionId: run.action_id as RemediationActionId,
      thresholds,
      liveProbeLatencyMs,
      liveProbeOk,
    });
  }

  if (outcome.awaitingRollout) {
    await supabase
      .from("remediation_runs")
      .update({
        verification_status: "pending",
        verification_summary: outcome.summary,
      })
      .eq("id", run.id);

    return NextResponse.json({
      ok: true,
      passed: false,
      awaitingRollout: true,
      outcome,
    });
  }

  const now = Date.now();
  const nowIso = new Date(now).toISOString();

  // Persist 3 verification telemetry samples to metric_samples
  if (outcome.checks.length > 0) {
    await supabase.from("metric_samples").insert(
      outcome.checks.map((c, idx) => ({
        workspace_id: workspace.id,
        service_id: service.id,
        recorded_at: new Date(now - (2 - idx) * 5000).toISOString(),
        latency_ms: c.latency_ms,
        cpu_pct: c.cpu_pct,
        memory_pct: c.memory_pct,
        error_rate_pct: c.error_rate_pct,
        throughput_rps: Number(service.throughput_rps),
        is_anomalous: !c.healthy,
        anomaly_score: c.healthy ? 0.05 : 4.2,
        source: "verification",
      })),
    );
  }

  await supabase
    .from("remediation_runs")
    .update({
      verification_status: outcome.passed ? "passed" : "failed",
      after_metrics: outcome.afterMetrics,
      verification_checks: outcome.checks,
      verification_summary: outcome.summary,
      verified_at: nowIso,
    })
    .eq("id", run.id);

  if (outcome.passed) {
    await supabase
      .from("monitored_services")
      .update({
        status: "healthy",
        latency_ms: outcome.afterMetrics.latency_ms,
        cpu_pct: outcome.afterMetrics.cpu_pct,
        memory_pct: outcome.afterMetrics.memory_pct,
        error_rate_pct: outcome.afterMetrics.error_rate_pct,
        availability: outcome.afterMetrics.availability,
        metadata: {
          ...service.metadata,
          ...(run.action_id === "rollback_release" ? { persistent_fault: false } : {}),
        },
        ...(lastHttpStatus ? { last_http_status: lastHttpStatus } : {}),
        last_checked_at: nowIso,
      })
      .eq("id", service.id);

    const detectedMs = new Date(String(incidentRow.detected_at)).getTime();
    const mttrSeconds = Math.max(15, Math.round((now - detectedMs) / 1000));

    await supabase
      .from("incidents")
      .update({
        status: "RESOLVED",
        resolved_at: nowIso,
        mttr_seconds: mttrSeconds,
        resolution_summary: outcome.summary,
      })
      .eq("id", run.incident_id);

    await supabase
      .from("alerts")
      .update({ status: "resolved", resolved_at: nowIso })
      .eq("incident_id", run.incident_id)
      .in("status", ["open", "acknowledged"]);

    // Close any stale sibling pending runs so resolved incidents never ask for approval again
    await supabase
      .from("remediation_runs")
      .update({
        approval_status: "rejected",
        execution_status: "failed",
        verification_status: "failed",
        verification_summary: "Superseded cleanly after incident resolved.",
      })
      .eq("incident_id", run.incident_id)
      .neq("id", run.id)
      .eq("execution_status", "pending");

    // Automatically record verified incident outcome into Operational Knowledge Base
    await supabase.from("knowledge_base_entries").insert({
      workspace_id: workspace.id,
      incident_id: run.incident_id,
      service_name: service.name,
      problem_pattern: String(incidentRow.title),
      root_cause: String(
        incidentRow.ai_root_cause || incidentRow.summary,
      ),
      remediation_action: run.action_id,
      verification_outcome: outcome.summary,
      resolution_seconds: mttrSeconds,
      evidence_tags: [service.slug, run.action_id, String(incidentRow.severity)],
    });

    await supabase.from("log_entries").insert({
      workspace_id: workspace.id,
      service_id: service.id,
      incident_id: run.incident_id,
      level: "INFO",
      message: outcome.summary,
      request_id: `ver-${now.toString(36)}`,
      trace_id: `tr-ver-${run.id.slice(0, 8)}`,
      logged_at: nowIso,
    });

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      incident_id: run.incident_id,
      remediation_run_id: run.id,
      actor_id: member.user_id,
      actor_name: member.display_name,
      event_type: "RECOVERY_VERIFIED",
      summary: `Verified recovery for ${incidentRow.incident_code} (${mttrSeconds}s MTTR). Incident marked RESOLVED and saved to Knowledge Base.`,
      details: {
        mttr_seconds: mttrSeconds,
        after_metrics: outcome.afterMetrics,
        checks: outcome.checks,
      },
    });

    return NextResponse.json({
      ok: true,
      passed: true,
      mttr_seconds: mttrSeconds,
      outcome,
    });
  }

  // Verification failed -> check retry cap before staging another fallback
  const { count: failedCount } = await supabase
    .from("remediation_runs")
    .select("id", { count: "exact", head: true })
    .eq("incident_id", run.incident_id)
    .eq("verification_status", "failed");

  await supabase
    .from("monitored_services")
    .update({ status: "degraded", last_checked_at: nowIso })
    .eq("id", service.id);

  if ((failedCount ?? 1) >= MAX_AUTONOMOUS_ATTEMPTS) {
    const escalatedMsg = `${outcome.summary} Stopped automatic retries after ${failedCount} failed verification cycles.`;
    await supabase
      .from("incidents")
      .update({
        status: "FAILED",
        resolution_summary: escalatedMsg,
      })
      .eq("id", run.incident_id);

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      incident_id: run.incident_id,
      remediation_run_id: run.id,
      actor_id: member.user_id,
      actor_name: member.display_name,
      event_type: "RECOVERY_ESCALATED_TO_OPERATOR",
      summary: escalatedMsg,
      details: { attempts: failedCount, checks: outcome.checks },
    });

    return NextResponse.json({
      ok: true,
      passed: false,
      exhaustedRetries: true,
      alternativeRunId: null,
      alternativeActionId: null,
      outcome: { ...outcome, summary: escalatedMsg },
    });
  }

  await supabase
    .from("incidents")
    .update({
      status: "FAILED",
      resolution_summary: outcome.summary,
    })
    .eq("id", run.incident_id);

  const altId = outcome.alternativeActionId || "rollback_release";
  const altSpec = ACTION_REGISTRY[altId];
  let alternativeRunId: string | null = null;

  const { data: altRun } = await supabase
    .from("remediation_runs")
    .insert({
      workspace_id: workspace.id,
      incident_id: run.incident_id,
      service_id: service.id,
      action_id: altId,
      reason: `Fallback recommendation after "${run.action_id}" failed recovery verification.`,
      expected_result: altSpec.expected_effect,
      risk_level: altSpec.risk_level,
      idempotency_key: `rem-alt-${run.incident_id}-${altId}-${now}`,
      approval_status: "pending",
      execution_status: "pending",
      verification_status: "pending",
      created_by: "Sentinel Verification Engine",
    })
    .select("id")
    .single();

  if (altRun) {
    alternativeRunId = String(altRun.id);
    await supabase
      .from("incidents")
      .update({ status: "AWAITING_APPROVAL" })
      .eq("id", run.incident_id);
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: run.incident_id,
    remediation_run_id: run.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type: "RECOVERY_VERIFICATION_FAILED",
    summary: `${outcome.summary} Proposed fallback "${altId}" awaiting fresh approval.`,
    details: {
      alternative_action_id: altId,
      alternative_run_id: alternativeRunId,
      checks: outcome.checks,
    },
  });

  return NextResponse.json({
    ok: true,
    passed: false,
    alternativeRunId,
    alternativeActionId: altId,
    outcome,
  });
}
