import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { loadIncidentBundle } from "@/lib/sentinel/incident-loader";
import { sanitizeBundleForClient } from "@/lib/sentinel/cloud-control";
import { investigateIncidentWithGemini } from "@/lib/sentinel/ai-investigator";
import {
  evaluateBundleWithAdaption,
  isAdaptionConfigured,
} from "@/lib/sentinel/adaption-evaluator";
import {
  ACTION_REGISTRY,
  validateActionAllowlist,
} from "@/lib/sentinel/remediation-registry";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { IncidentAiRawReport } from "@/lib/sentinel/types";

export const maxDuration = 60;

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(
      403,
      "Operator privileges required to run AI investigations.",
      "FORBIDDEN",
    );
  }

  const rl = await checkDistributedRateLimit(`investigate:${session.user.id}`, 20, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(
      429,
      "AI investigation rate limit exceeded.",
      "RATE_LIMITED",
    );
  }

  const { id } = await context.params;
  const { supabase, workspace, member } = session;
  const bundle = await loadIncidentBundle(supabase, workspace.id, id);

  if (!bundle) {
    return safeErrorResponse(404, "Incident not found.", "NOT_FOUND");
  }

  // Transition incident into INVESTIGATING state
  if (bundle.incident.status === "DETECTED") {
    await supabase
      .from("incidents")
      .update({ status: "INVESTIGATING" })
      .eq("id", bundle.incident.id);
  }

  const dependencies = bundle.affectedServices
    .filter((a) => a.relationship !== "primary_affected")
    .map((a) => `${a.service.name} (${a.relationship})`);

  const investigation = await investigateIncidentWithGemini({
    incidentCode: bundle.incident.incident_code,
    incidentTitle: bundle.incident.title,
    incidentSummary: bundle.incident.summary,
    severity: bundle.incident.severity,
    service: bundle.service,
    dependencies,
    metrics: [...bundle.metrics].reverse(),
    logs: bundle.logs,
    evidence: bundle.evidence,
    historicalKb: bundle.historicalKb,
  });

  // Independent server-side allowlist verification of AI recommendation
  let chosenActionId = investigation.report.recommended_action.action_id;
  const allowCheck = validateActionAllowlist(chosenActionId, bundle.service);
  if (!allowCheck.valid) {
    chosenActionId = "restart_service";
  }

  const actionSpec = ACTION_REGISTRY[chosenActionId];
  const nextStatus =
    bundle.incident.status === "RESOLVED" ? "RESOLVED" : "AWAITING_APPROVAL";

  const adaptionEvaluation = isAdaptionConfigured()
    ? await evaluateBundleWithAdaption({
        bundle,
        investigation: investigation.report,
        primaryModel: investigation.model,
      }).catch(() => null)
    : null;

  const rawReportToSave: IncidentAiRawReport = adaptionEvaluation
    ? { ...investigation.report, adaption_evaluation: adaptionEvaluation }
    : investigation.report;

  await supabase
    .from("incidents")
    .update({
      status: nextStatus,
      ai_root_cause: investigation.report.likely_root_cause,
      ai_confidence: investigation.report.confidence,
      ai_alternative_causes: investigation.report.alternative_causes,
      ai_verification_plan: investigation.report.verification_plan,
      ai_raw_report: rawReportToSave,
      ai_model: investigation.model,
      ai_status: investigation.status,
    })
    .eq("id", bundle.incident.id);

  // Create or update pending remediation run (avoid duplicate pending plans)
  const existingPending = bundle.remediationRuns.find(
    (r) => r.approval_status === "pending",
  );

  let remediationRunId: string;
  if (existingPending) {
    remediationRunId = existingPending.id;
    await supabase
      .from("remediation_runs")
      .update({
        action_id: chosenActionId,
        reason: investigation.report.recommended_action.reason,
        expected_result: investigation.report.recommended_action.expected_result,
        risk_level: actionSpec.risk_level,
      })
      .eq("id", remediationRunId);
  } else {
    const idempotencyKey = `rem-${bundle.incident.id}-${chosenActionId}-${Date.now()}`;
    const { data: createdRun, error: runErr } = await supabase
      .from("remediation_runs")
      .insert({
        workspace_id: workspace.id,
        incident_id: bundle.incident.id,
        service_id: bundle.service.id,
        action_id: chosenActionId,
        reason: investigation.report.recommended_action.reason,
        expected_result: investigation.report.recommended_action.expected_result,
        risk_level: actionSpec.risk_level,
        idempotency_key: idempotencyKey,
        approval_status: "pending",
        execution_status: "pending",
        verification_status: "pending",
        created_by: `Sentinel AI (${investigation.model})`,
      })
      .select("id")
      .single();

    if (runErr || !createdRun) {
      return safeErrorResponse(
        500,
        "Failed to create remediation recommendation.",
        "REMEDIATION_CREATE_FAILED",
      );
    }
    remediationRunId = String(createdRun.id);
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: bundle.incident.id,
    remediation_run_id: remediationRunId,
    actor_id: member.user_id,
    actor_name: `${member.display_name} via ${investigation.model}`,
    event_type: "AI_INVESTIGATION_COMPLETED",
    summary: `AI RCA completed (${investigation.status}, confidence ${Math.round(investigation.report.confidence * 100)}%); proposed ${chosenActionId} awaiting operator approval.`,
    details: {
      model: investigation.model,
      ai_status: investigation.status,
      latency_ms: investigation.latencyMs,
      recommended_action: chosenActionId,
      validation_notes: investigation.validationNotes,
    },
  });

  const updated = await loadIncidentBundle(
    supabase,
    workspace.id,
    bundle.incident.id,
  );

  return NextResponse.json({
    ok: true,
    investigation,
    bundle: updated ? sanitizeBundleForClient(updated) : null,
  });
}
