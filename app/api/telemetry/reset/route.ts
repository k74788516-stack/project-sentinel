import { NextRequest, NextResponse } from "next/server";
import {
  createAdminSupabaseClient,
  getWorkspaceSession,
} from "@/lib/supabase/server";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (session.member.role !== "admin" && session.member.role !== "sre") {
    return safeErrorResponse(403, "SRE or Admin role required to restore baseline.", "FORBIDDEN");
  }

  const rl = await checkDistributedRateLimit(`reset:${session.user.id}`, 10, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Reset rate limit exceeded.", "RATE_LIMITED");
  }

  const admin = createAdminSupabaseClient();
  const { error } = await admin.rpc("seed_workspace_baseline", {
    p_workspace_id: session.workspace.id,
    p_operator_name: session.member.display_name,
  });

  if (error) {
    return safeErrorResponse(500, "Failed to restore baseline state.", "RESET_FAILED");
  }

  await session.supabase.from("audit_logs").insert({
    workspace_id: session.workspace.id,
    actor_id: session.member.user_id,
    actor_name: session.member.display_name,
    event_type: "BASELINE_RESTORED",
    summary: "Workspace telemetry, services, and incident queue restored to clean operational baseline.",
    details: {},
  });

  return NextResponse.json({ ok: true });
}
