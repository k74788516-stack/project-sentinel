import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { runEvaluationSuite } from "@/lib/sentinel/evaluation";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { IncidentRecord, RemediationRun } from "@/lib/sentinel/types";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;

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

  const report = runEvaluationSuite({
    thresholds: {
      cpuWarningPct: workspace.cpu_warning_threshold,
      memoryWarningPct: workspace.memory_warning_threshold,
      latencyWarningMs: workspace.latency_warning_threshold_ms,
      errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
    },
    incidents: (incidents ?? []) as IncidentRecord[],
    remediationRuns: (runs ?? []) as RemediationRun[],
    evidenceReferenceIdsByIncident: evidenceMap,
  });

  return NextResponse.json(report);
}
