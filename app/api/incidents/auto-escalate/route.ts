import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { runWorkspaceEscalationPass } from "@/lib/sentinel/auto-fix";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

export const maxDuration = 60;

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

  const rl = await checkDistributedRateLimit(`auto-escalate:${session.user.id}`, 30, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Escalation rate limit exceeded.", "RATE_LIMITED");
  }

  const { supabase, workspace, member } = session;
  const { recoveredStale, results } = await runWorkspaceEscalationPass({
    supabase,
    workspace,
    member,
    appOrigin: req.nextUrl.origin,
  });

  return NextResponse.json({
    ok: true,
    enabled: true,
    recoveredStale,
    processed: results.length,
    results,
  });
}
