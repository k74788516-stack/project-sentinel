import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  ADAPTION_ALLOWED_MODELS,
  analyzeIncidentHistoryWithAdaption,
} from "@/lib/sentinel/adaption-evaluator";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import type {
  IncidentAiRawReport,
  KnowledgeBaseEntry,
} from "@/lib/sentinel/types";

export const maxDuration = 60;

const HistoryAnalyzeSchema = z.object({
  model: z.enum(ADAPTION_ALLOWED_MODELS).optional(),
});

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
      "Operator privileges required for AI history persistence.",
      "FORBIDDEN",
    );
  }

  const rl = await checkDistributedRateLimit(`history-analyze:${session.user.id}`, 20, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Rate limit exceeded.", "RATE_LIMITED");
  }

  const body = await req.json().catch(() => ({}));
  const parsed = HistoryAnalyzeSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(400, "Invalid model parameter.", "VALIDATION_ERROR");
  }

  const { id } = await context.params;
  const { supabase, workspace, member } = session;
  const lookupCol = isValidUuid(id) ? "id" : "incident_code";

  const { data: incidentRow } = await supabase
    .from("incidents")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq(lookupCol, id)
    .maybeSingle();

  if (!incidentRow) {
    return safeErrorResponse(404, "Incident not found.", "NOT_FOUND");
  }

  const [{ data: svcRow }, { data: pastIncidents }, { data: pastRuns }, { data: kbRows }] =
    await Promise.all([
      supabase
        .from("monitored_services")
        .select("name")
        .eq("id", incidentRow.service_id)
        .maybeSingle(),
      supabase
        .from("incidents")
        .select("incident_code, title, status, severity, ai_root_cause, mttr_seconds, detected_at")
        .eq("workspace_id", workspace.id)
        .order("detected_at", { ascending: false })
        .limit(25),
      supabase
        .from("remediation_runs")
        .select("action_id, verification_status, verification_summary, created_at")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(30),
      supabase
        .from("knowledge_base_entries")
        .select("*")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(15),
    ]);

  const analysis = await analyzeIncidentHistoryWithAdaption({
    currentIncident: {
      incident_code: String(incidentRow.incident_code),
      title: String(incidentRow.title),
      severity: String(incidentRow.severity),
      summary: String(incidentRow.summary),
      service_name: String(svcRow?.name ?? "Monitored Service"),
    },
    pastIncidents: (pastIncidents ?? []) as Array<{
      incident_code: string;
      title: string;
      status: string;
      severity: string;
      ai_root_cause: string | null;
      mttr_seconds: number | null;
      detected_at: string;
    }>,
    pastRuns: (pastRuns ?? []) as Array<{
      action_id: string;
      verification_status: string;
      verification_summary: string | null;
      created_at: string;
    }>,
    kbEntries: (kbRows ?? []) as KnowledgeBaseEntry[],
    preferredModel: parsed.data.model,
  });

  const existingReport = incidentRow.ai_raw_report as IncidentAiRawReport | null;
  if (existingReport) {
    const updatedRaw: IncidentAiRawReport = {
      ...existingReport,
      history_analysis: analysis,
    };
    await supabase
      .from("incidents")
      .update({ ai_raw_report: updatedRaw })
      .eq("id", incidentRow.id);
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: incidentRow.id,
    actor_id: member.user_id,
    actor_name: `${member.display_name} via Adaption (${analysis.model})`,
    event_type: "ADAPTION_HISTORY_ANALYZED",
    summary: `Adaption AI synthesized ${analysis.records_analyzed.incidents} incidents & ${analysis.records_analyzed.kb_entries} KB records for ${incidentRow.incident_code}.`,
    details: { model: analysis.model, confidence: analysis.pattern_confidence },
  });

  return NextResponse.json({ ok: true, analysis });
}
