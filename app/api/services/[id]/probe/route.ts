import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import type { MonitoredService } from "@/lib/sentinel/types";

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator role required to probe services.", "FORBIDDEN");
  }

  const rl = await checkDistributedRateLimit(`probe:${session.user.id}`, 40, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Probe rate limit exceeded.", "RATE_LIMITED");
  }

  const { id } = await context.params;
  const { supabase, workspace, member } = session;
  const lookupCol = isValidUuid(id) ? "id" : "slug";

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq(lookupCol, id)
    .maybeSingle();

  if (!serviceRow) {
    return safeErrorResponse(404, "Service not found.", "NOT_FOUND");
  }

  if (
    serviceRow.endpoint_url?.startsWith("https://") &&
    serviceRow.metadata?.domain_verified !== true
  ) {
    return safeErrorResponse(
      403,
      "Domain ownership verification is required before probing this external HTTPS domain.",
      "DOMAIN_UNVERIFIED",
    );
  }

  const probeOutcome = await probeAndIngestService({
    supabase,
    workspace,
    service: serviceRow as MonitoredService,
    appOrigin: req.nextUrl.origin,
    actorName: member.display_name,
  });

  return NextResponse.json({
    ok: true,
    probe: {
      service: probeOutcome.serviceName,
      endpoint: probeOutcome.endpoint,
      http_status: probeOutcome.httpStatus,
      measured_latency_ms: probeOutcome.measuredLatencyMs,
      healthy: probeOutcome.healthy,
      errorMessage: probeOutcome.errorMessage,
    },
  });
}
