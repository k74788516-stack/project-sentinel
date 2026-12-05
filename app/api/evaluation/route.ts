import { NextRequest, NextResponse } from "next/server";
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { runEvaluationSuite } from "@/lib/sentinel/evaluation";
import {
  ADAPTION_ALLOWED_MODELS,
  buildAdaptionTrainingJsonl,
  evaluateBundleWithAdaption,
  isAdaptionConfigured,
  resolveIncidentInvestigationReport,
} from "@/lib/sentinel/adaption-evaluator";
import { loadIncidentBundle } from "@/lib/sentinel/incident-loader";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type {
  IncidentAiRawReport,
  IncidentRecord,
  RemediationRun,
  WorkspaceConfig,
} from "@/lib/sentinel/types";

export const maxDuration = 60;

const PostEvaluationSchema = z.object({
  incidentId: z.string().min(1).optional(),
  model: z.enum(ADAPTION_ALLOWED_MODELS).optional(),
  force: z.boolean().optional().default(false),
  exportDataset: z.boolean().optional().default(false),
});

async function buildWorkspaceEvaluationReport(
  supabase: SupabaseClient,
  workspace: WorkspaceConfig,
) {
  const [{ data: incidents }, { data: runs }, { data: evidenceRows }] =
    await Promise.all([
      supabase
        .from("incidents")
        .select("*")
        .eq("workspace_id", workspace.id)
        .order("detected_at", { ascending: false })
        .limit(30),
      supabase
        .from("remediation_runs")
        .select("*")
        .eq("workspace_id", workspace.id),
      supabase
        .from("incident_evidence")
        .select("incident_id, reference_id")
        .eq("workspace_id", workspace.id),
    ]);

  const evidenceMap = new Map<string, Set<string>>();
  for (const ev of evidenceRows ?? []) {
    const incId = String(ev.incident_id);
    const set = evidenceMap.get(incId) ?? new Set<string>();
    set.add(String(ev.reference_id));
    evidenceMap.set(incId, set);
  }

  return runEvaluationSuite({
    thresholds: {
      cpuWarningPct: workspace.cpu_warning_threshold,
      memoryWarningPct: workspace.memory_warning_threshold,
      latencyWarningMs: workspace.latency_warning_threshold_ms,
      errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
    },
    incidents: (incidents ?? []) as IncidentRecord[],
    remediationRuns: (runs ?? []) as RemediationRun[],
    evidenceReferenceIdsByIncident: evidenceMap,
    adaptionConfigured: isAdaptionConfigured(),
  });
}

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const report = await buildWorkspaceEvaluationReport(
    session.supabase,
    session.workspace,
  );
  return NextResponse.json(report);
}

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(
      403,
      "Operator privileges required to run Adaption AI evaluations.",
      "FORBIDDEN",
    );
  }

  const rl = await checkDistributedRateLimit(`adaption-eval:${session.user.id}`, 15, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(
      429,
      "Adaption AI evaluation rate limit exceeded.",
      "RATE_LIMITED",
    );
  }

  const body = await req.json().catch(() => ({}));
  const parsed = PostEvaluationSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      "Invalid evaluation request parameters.",
      "VALIDATION_ERROR",
    );
  }

  const { supabase, workspace, member } = session;

  if (parsed.data.exportDataset) {
    const { data: incidents } = await supabase
      .from("incidents")
      .select("incident_code, title, severity, summary, ai_model, ai_root_cause, ai_raw_report")
      .eq("workspace_id", workspace.id)
      .neq("ai_status", "pending")
      .order("detected_at", { ascending: false })
      .limit(50);

    const rows = (incidents ?? []) as Array<
      Pick<
        IncidentRecord,
        | "incident_code"
        | "title"
        | "severity"
        | "summary"
        | "ai_model"
        | "ai_root_cause"
        | "ai_raw_report"
      >
    >;
    const jsonl = buildAdaptionTrainingJsonl(rows);
    const recordCount = jsonl ? jsonl.split("\n").length : 0;

    return NextResponse.json({
      ok: true,
      filename: `sentinel-${workspace.slug}-adaption-evals.jsonl`,
      recordCount,
      jsonl,
    });
  }

  let targetIds: string[] = [];
  if (parsed.data.incidentId) {
    targetIds = [parsed.data.incidentId];
  } else {
    const { data: investigated } = await supabase
      .from("incidents")
      .select("id, ai_raw_report, detected_at")
      .eq("workspace_id", workspace.id)
      .neq("ai_status", "pending")
      .order("detected_at", { ascending: false })
      .limit(12);

    const rows = (investigated ?? []) as Array<{
      id: string;
      ai_raw_report: IncidentAiRawReport | null;
    }>;

    const unrated = rows.filter((r) => !r.ai_raw_report?.adaption_evaluation);
    const chosen = (parsed.data.force || unrated.length === 0 ? rows : unrated).slice(
      0,
      3,
    );
    targetIds = chosen.map((r) => r.id);
  }

  if (!targetIds.length) {
    const report = await buildWorkspaceEvaluationReport(supabase, workspace);
    return NextResponse.json({
      ok: true,
      evaluatedCount: 0,
      evaluatedCodes: [],
      report,
    });
  }

  const outcomes = await Promise.all(
    targetIds.map(async (targetId) => {
      const bundle = await loadIncidentBundle(supabase, workspace.id, targetId);
      if (!bundle) return null;

      const baseReport = resolveIncidentInvestigationReport(bundle);
      if (!baseReport) return null;

      const evalResult = await evaluateBundleWithAdaption({
        bundle,
        investigation: baseReport,
        preferredModel: parsed.data.model,
      });
      if (!evalResult) return null;

      const updatedReport: IncidentAiRawReport = {
        ...baseReport,
        adaption_evaluation: evalResult,
      };

      await supabase
        .from("incidents")
        .update({ ai_raw_report: updatedReport })
        .eq("id", bundle.incident.id);

      await supabase.from("audit_logs").insert({
        workspace_id: workspace.id,
        incident_id: bundle.incident.id,
        actor_id: member.user_id,
        actor_name: `${member.display_name} via Adaption (${evalResult.model})`,
        event_type: "ADAPTION_EVALUATION_COMPLETED",
        summary: `Adaption AI Judge scored ${bundle.incident.incident_code} ${evalResult.overall_score}/100 (${evalResult.verdict}, hallucination risk: ${evalResult.hallucination_risk}).`,
        details: {
          provider: "adaption",
          model: evalResult.model,
          response_id: evalResult.response_id,
          verdict: evalResult.verdict,
          overall_score: evalResult.overall_score,
          grounding_score: evalResult.grounding_score,
          reasoning_score: evalResult.reasoning_score,
          action_safety_score: evalResult.action_safety_score,
          clarity_score: evalResult.clarity_score,
        },
      });

      return bundle.incident.incident_code;
    }),
  );

  const evaluatedCodes = outcomes.filter((c): c is string => Boolean(c));
  const report = await buildWorkspaceEvaluationReport(supabase, workspace);

  return NextResponse.json({
    ok: true,
    evaluatedCount: evaluatedCodes.length,
    evaluatedCodes,
    report,
  });
}
