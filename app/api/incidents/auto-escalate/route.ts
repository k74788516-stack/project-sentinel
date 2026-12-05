import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { runAutoFixWorkflow, type AutoFixResult } from "@/lib/sentinel/auto-fix";
import { checkRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

export const AUTONOMOUS_ESCALATION_DELAY_MS = 30_000;

export function filterEligibleEscalationIncidents(params: {
  incidents: Array<{ id: string; status: string; detected_at: string }>;
  rejectedIncidentIds: Set<string>;
  nowMs?: number;
  delayMs?: number;
}): Array<{ id: string; status: string; detected_at: string }> {
  const nowMs = params.nowMs ?? Date.now();
  const delayMs = params.delayMs ?? AUTONOMOUS_ESCALATION_DELAY_MS;

  return params.incidents.filter((inc) => {
    if (!["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL"].includes(inc.status)) {
      return false;
    }
    if (params.rejectedIncidentIds.has(inc.id)) {
      return false;
    }
    const detectedMs = new Date(inc.detected_at).getTime();
    if (Number.isNaN(detectedMs)) return false;
    return nowMs - detectedMs >= delayMs;
  });
}

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  if (!session.workspace.autonomous_self_heal) {
    return NextResponse.json({
      ok: true,
      enabled: false,
      processed: 0,
      results: [],
    });
  }

  const rl = checkRateLimit(`auto-escalate:${session.user.id}`, 30, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Escalation rate limit exceeded.", "RATE_LIMITED");
  }

  const { supabase, workspace, member } = session;

  const { data: openRows } = await supabase
    .from("incidents")
    .select("id, status, detected_at")
    .eq("workspace_id", workspace.id)
    .in("status", ["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL"])
    .order("detected_at", { ascending: true })
    .limit(10);

  if (!openRows?.length) {
    return NextResponse.json({ ok: true, enabled: true, processed: 0, results: [] });
  }

  // Respect explicit human veto: skip any incident where an operator rejected a plan
  const { data: rejectedRuns } = await supabase
    .from("remediation_runs")
    .select("incident_id")
    .eq("workspace_id", workspace.id)
    .eq("approval_status", "rejected")
    .in(
      "incident_id",
      openRows.map((r) => r.id),
    );

  const rejectedSet = new Set(
    (rejectedRuns ?? []).map((r) => String(r.incident_id)),
  );

  const eligible = filterEligibleEscalationIncidents({
    incidents: openRows as Array<{ id: string; status: string; detected_at: string }>,
    rejectedIncidentIds: rejectedSet,
  }).slice(0, 3);

  const results: AutoFixResult[] = [];
  for (const inc of eligible) {
    try {
      const outcome = await runAutoFixWorkflow({
        supabase,
        workspace,
        member,
        incidentIdOrCode: inc.id,
        appOrigin: req.nextUrl.origin,
        authorizationComment:
          "Pre-authorized via 30s Autonomous Self-Heal Escalation Policy (no manual action within 30s)",
      });
      if (outcome) results.push(outcome);
    } catch {
      // Continue processing remaining eligible incidents
    }
  }

  return NextResponse.json({
    ok: true,
    enabled: true,
    processed: results.length,
    results,
  });
}
