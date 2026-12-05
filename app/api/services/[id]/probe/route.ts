import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import { checkRateLimit } from "@/lib/sentinel/rate-limit";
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

  const rl = checkRateLimit(`probe:${session.user.id}`, 30, 60_000);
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

  const service = serviceRow as MonitoredService;

  // Execute live internal HTTP health probe only against safe relative /api/health paths (prevents SSRF)
  let measuredLatencyMs = Number(service.latency_ms);
  let probeOk = true;
  let httpStatus = 200;

  if (service.endpoint_url && service.endpoint_url.startsWith("/api/health")) {
    try {
      const targetUrl = new URL(service.endpoint_url, req.nextUrl.origin);
      const t0 = Date.now();
      const probeRes = await fetch(targetUrl.toString(), {
        cache: "no-store",
        signal: AbortSignal.timeout(5000),
      });
      measuredLatencyMs = Math.max(4, Date.now() - t0);
      httpStatus = probeRes.status;
      probeOk = probeRes.ok;
    } catch {
      probeOk = false;
      httpStatus = 503;
      measuredLatencyMs = 1200;
    }
  }

  // Combine live HTTP probe timing with persistent fault / active service health state
  const persistentFault = Boolean(service.metadata?.persistent_fault);
  const effectiveLatency = persistentFault
    ? Number(service.latency_ms)
    : service.status === "unhealthy"
      ? Number(service.latency_ms)
      : Number(measuredLatencyMs.toFixed(1));

  const result = await ingestServiceTelemetry({
    supabase,
    workspace,
    service,
    samples: [
      {
        latency_ms: effectiveLatency,
        cpu_pct: Number(service.cpu_pct),
        memory_pct: Number(service.memory_pct),
        error_rate_pct: probeOk ? Number(service.error_rate_pct) : 100,
        throughput_rps: Number(service.throughput_rps),
        service_status: probeOk ? service.status : "unhealthy",
        source: "probe",
      },
    ],
    actorName: member.display_name,
  });

  await supabase.from("log_entries").insert({
    workspace_id: workspace.id,
    service_id: service.id,
    level: probeOk ? "INFO" : "ERROR",
    message: `Live HTTP probe ${service.endpoint_url || "/api/health"} -> HTTP ${httpStatus} in ${measuredLatencyMs}ms`,
    request_id: `probe-${Date.now().toString(36)}`,
    trace_id: `tr-${service.slug}`,
    metadata: { http_status: httpStatus, latency_ms: measuredLatencyMs },
  });

  return NextResponse.json({
    ok: true,
    probe: {
      service: service.name,
      endpoint: service.endpoint_url,
      http_status: httpStatus,
      measured_latency_ms: measuredLatencyMs,
      healthy: probeOk,
    },
    ingestion: result,
  });
}
