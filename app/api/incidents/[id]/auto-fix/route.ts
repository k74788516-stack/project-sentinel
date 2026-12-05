import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { runAutoFixWorkflow } from "@/lib/sentinel/auto-fix";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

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
      "Operator authorization required to run autonomous remediation.",
      "FORBIDDEN",
    );
  }

  const rl = await checkDistributedRateLimit(`autofix:${session.user.id}`, 20, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Auto-Fix rate limit exceeded.", "RATE_LIMITED");
  }

  const { id } = await context.params;

  try {
    const result = await runAutoFixWorkflow({
      supabase: session.supabase,
      workspace: session.workspace,
      member: session.member,
      incidentIdOrCode: id,
      appOrigin: req.nextUrl.origin,
    });

    if (!result) {
      return safeErrorResponse(404, "Incident not found.", "NOT_FOUND");
    }

    return NextResponse.json(result);
  } catch (err) {
    return safeErrorResponse(
      500,
      err instanceof Error ? err.message : "Auto-Fix workflow failed.",
      "AUTOFIX_ERROR",
    );
  }
}
