import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  ACTION_REGISTRY,
  validateActionAllowlist,
} from "@/lib/sentinel/remediation-registry";
import { RemediationActionIdSchema, type MonitoredService } from "@/lib/sentinel/types";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";

const ApproveSchema = z.object({
  remediationRunId: z.string().uuid(),
  decision: z.enum(["approved", "rejected"]),
  comment: z.string().trim().max(400).optional(),
  alternativeActionId: RemediationActionIdSchema.optional(),
});

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(
      403,
      "Operator, SRE, or Admin authorization required to approve remediation.",
      "FORBIDDEN",
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = ApproveSchema.safeParse(body);
  if (!parsed.success || !isValidUuid(parsed.data.remediationRunId)) {
    return safeErrorResponse(400, "Invalid approval request.", "VALIDATION_ERROR");
  }

  const { supabase, workspace, member } = session;
  const { remediationRunId, decision, comment, alternativeActionId } = parsed.data;

  const { data: run, error: runErr } = await supabase
    .from("remediation_runs")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("id", remediationRunId)
    .maybeSingle();

  if (runErr || !run) {
    return safeErrorResponse(404, "Remediation run not found.", "NOT_FOUND");
  }

  if (run.execution_status !== "pending") {
    return safeErrorResponse(
      409,
      "Remediation run has already been executed and cannot change approval state.",
      "ALREADY_EXECUTED",
    );
  }

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("id", run.service_id)
    .single();

  if (!serviceRow) {
    return safeErrorResponse(404, "Target service not found.", "NOT_FOUND");
  }

  const effectiveActionId = alternativeActionId || run.action_id;
  const allowCheck = validateActionAllowlist(
    effectiveActionId,
    serviceRow as MonitoredService,
  );
  if (!allowCheck.valid) {
    return safeErrorResponse(400, allowCheck.reason, "ACTION_NOT_ALLOWED");
  }

  const now = new Date().toISOString();
  const nextStatus = decision === "approved" ? "approved" : "rejected";

  const { data: claimedApproval } = await supabase
    .from("remediation_runs")
    .update({
      approval_status: nextStatus,
      ...(decision === "approved"
        ? {
            action_id: effectiveActionId,
            risk_level:
              ACTION_REGISTRY[effectiveActionId as keyof typeof ACTION_REGISTRY].risk_level,
          }
        : {}),
    })
    .eq("id", run.id)
    .eq("approval_status", "pending")
    .eq("execution_status", "pending")
    .select("id")
    .maybeSingle();

  if (!claimedApproval) {
    return safeErrorResponse(
      409,
      "Approval state was already decided by another request.",
      "ALREADY_DECIDED",
    );
  }

  await supabase.from("approvals").insert({
    workspace_id: workspace.id,
    remediation_run_id: run.id,
    incident_id: run.incident_id,
    decision,
    operator_user_id: member.user_id,
    operator_name: member.display_name,
    operator_email: member.email,
    comment: comment || null,
    decided_at: now,
  });

  if (decision === "approved") {
    await supabase
      .from("incidents")
      .update({ status: "AWAITING_APPROVAL" })
      .eq("id", run.incident_id);
  } else {
    await supabase
      .from("incidents")
      .update({ status: "INVESTIGATING" })
      .eq("id", run.incident_id);
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: run.incident_id,
    remediation_run_id: run.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type:
      decision === "approved" ? "REMEDIATION_APPROVED" : "REMEDIATION_REJECTED",
    summary:
      decision === "approved"
        ? `${member.display_name} (${member.role}) approved "${effectiveActionId}" on ${serviceRow.name}.`
        : `${member.display_name} (${member.role}) rejected "${run.action_id}"${comment ? `: ${comment}` : "."}`,
    details: {
      decision,
      action_id: effectiveActionId,
      operator_email: member.email,
      comment: comment || null,
    },
  });

  return NextResponse.json({
    ok: true,
    decision,
    action_id: effectiveActionId,
    remediation_run_id: run.id,
  });
}
