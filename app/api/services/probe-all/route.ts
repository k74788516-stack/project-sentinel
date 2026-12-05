import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService } from "@/lib/sentinel/types";

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator role required.", "FORBIDDEN");
  }

  const rl = await checkDistributedRateLimit(`probe-all:${session.user.id}`, 45, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Probe-all rate limit exceeded.", "RATE_LIMITED");
  }

  const { supabase, workspace, member } = session;
  const { data: services } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .order("name", { ascending: true });

  const list = (services ?? []) as MonitoredService[];
  const eligible = list.filter(
    (svc) => !svc.endpoint_url?.startsWith("https://") || svc.metadata?.domain_verified === true,
  );
  const results = await Promise.all(
    eligible.map((svc) =>
      probeAndIngestService({
        supabase,
        workspace,
        service: svc,
        appOrigin: req.nextUrl.origin,
        actorName: member.display_name,
      }),
    ),
  );

  return NextResponse.json({
    ok: true,
    probedCount: results.length,
    skippedUnverifiedCount: list.length - eligible.length,
    results,
  });
}
