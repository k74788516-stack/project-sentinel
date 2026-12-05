import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  ACTION_REGISTRY,
  applyControlledRemediationEffect,
  evaluateActionProviderCapability,
  validateActionAllowlist,
} from "@/lib/sentinel/remediation-registry";
import { executeRealCloudRemediation } from "@/lib/sentinel/cloud-control";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import type {
  IncidentAiRawReport,
  MonitoredService,
  RemediationActionId,
} from "@/lib/sentinel/types";

export const maxDuration = 60;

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

  const rl = await checkDistributedRateLimit(`execute:${session.user.id}`, 20, 60_000);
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

  const capability = evaluateActionProviderCapability(
    service,
    run.action_id as RemediationActionId,
  );
  if (!capability.supported) {
    await supabase
      .from("remediation_runs")
      .update({
        execution_status: "failed",
        verification_status: "failed",
        verification_summary: capability.reason,
      })
      .eq("id", run.id)
      .eq("execution_status", "pending");
    return safeErrorResponse(422, capability.reason, "UNSUPPORTED_OPERATION");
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

  try {
    await supabase
      .from("incidents")
      .update({ status: "EXECUTING" })
      .eq("id", run.incident_id);

    const { patch, actionSummary } = applyControlledRemediationEffect(
      service,
      run.action_id as RemediationActionId,
    );

    const { data: incidentRow } = await supabase
      .from("incidents")
      .select("ai_raw_report")
      .eq("id", run.incident_id)
      .maybeSingle();

    const existingRawReport = (incidentRow?.ai_raw_report ?? null) as IncidentAiRawReport | null;

    const cloudProof = await executeRealCloudRemediation({
      service,
      actionId: run.action_id as RemediationActionId,
      incidentId: String(run.incident_id),
      remediationRunId: String(run.id),
      approvedByEmail: member.email,
      smartStrategy: existingRawReport?.smart_remediation_strategy ?? null,
    });

    const effectiveSummary =
      cloudProof.real_changes_applied || cloudProof.mode === "simulated"
        ? `${actionSummary} Cloud Action: ${cloudProof.summary}.`
        : `${actionSummary} (${cloudProof.summary})`;

    const isExternalOnly =
      service.telemetry_mode === "external_probe" &&
      !service.metadata?.runtime_telemetry;

    // Preserve persistent_fault strictly until verified rollback_release passes 3/3 verification
    const finalPatch = isExternalOnly
      ? {
          status: "recovering" as const,
          last_checked_at: new Date().toISOString(),
        }
      : {
          ...patch,
          metadata: {
            ...service.metadata,
            ...(patch.metadata ?? {}),
            ...(service.metadata?.persistent_fault ? { persistent_fault: true } : {}),
          },
        };

    await supabase
      .from("monitored_services")
      .update(finalPatch)
      .eq("id", service.id);

    if (existingRawReport) {
      const updatedRaw: IncidentAiRawReport = {
        ...existingRawReport,
        last_execution_proof: cloudProof,
      };
      await supabase
        .from("incidents")
        .update({ ai_raw_report: updatedRaw })
        .eq("id", run.incident_id);
    }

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
        cloud_proof: cloudProof,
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
        cloud_proof: cloudProof,
        execution_mode: capability.executionMode,
        action_label: ACTION_REGISTRY[run.action_id as RemediationActionId].label,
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
      cloud_proof: cloudProof,
      next_step: "verify",
    });
  } catch (err) {
    await supabase
      .from("remediation_runs")
      .update({
        execution_status: "failed",
        verification_status: "failed",
        verification_summary:
          err instanceof Error ? err.message : "Remediation execution failed unexpectedly.",
      })
      .eq("id", run.id)
      .eq("execution_status", "running");
    await supabase
      .from("incidents")
      .update({ status: "FAILED" })
      .eq("id", run.incident_id);
    return safeErrorResponse(
      500,
      err instanceof Error ? err.message : "Execution failed unexpectedly.",
      "EXECUTION_ERROR",
    );
  }
}
