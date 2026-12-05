import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { runAutoFixWorkflow, type AutoFixResult } from "@/lib/sentinel/auto-fix";
import { checkRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

export const AUTONOMOUS_ESCALATION_DELAY_MS = 30_000;
export const MAX_AUTONOMOUS_ATTEMPTS = 2;
export const maxDuration = 60;

export function filterEligibleEscalationIncidents(params: {
  incidents: Array<{ id: string; status: string; detected_at: string }>;
  rejectedIncidentIds: Set<string>;
  failedAttemptsByIncident?: Map<string, number>;
  maxFailedAttempts?: number;
  nowMs?: number;
  delayMs?: number;
}): Array<{ id: string; status: string; detected_at: string }> {
  const nowMs = params.nowMs ?? Date.now();
  const delayMs = params.delayMs ?? AUTONOMOUS_ESCALATION_DELAY_MS;
  const maxFailedAttempts = params.maxFailedAttempts ?? MAX_AUTONOMOUS_ATTEMPTS;

  return params.incidents.filter((inc) => {
    if (!["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL"].includes(inc.status)) {
      return false;
    }
    if (params.rejectedIncidentIds.has(inc.id)) {
      return false;
    }
    if ((params.failedAttemptsByIncident?.get(inc.id) ?? 0) >= maxFailedAttempts) {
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

  // Respect explicit human veto & cap max failed attempts so auto-heal never loops infinitely
  const { data: runRows } = await supabase
    .from("remediation_runs")
    .select("incident_id, approval_status, execution_status, verification_status")
    .eq("workspace_id", workspace.id)
    .in(
      "incident_id",
      openRows.map((r) => r.id),
    );

  const rejectedSet = new Set<string>();
  const failedAttemptsMap = new Map<string, number>();
  for (const r of runRows ?? []) {
    const incId = String(r.incident_id);
    if (r.approval_status === "rejected") rejectedSet.add(incId);
    if (r.verification_status === "failed" || r.execution_status === "failed") {
      failedAttemptsMap.set(incId, (failedAttemptsMap.get(incId) ?? 0) + 1);
    }
  }

  const eligible = filterEligibleEscalationIncidents({
    incidents: openRows as Array<{ id: string; status: string; detected_at: string }>,
    rejectedIncidentIds: rejectedSet,
    failedAttemptsByIncident: failedAttemptsMap,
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
