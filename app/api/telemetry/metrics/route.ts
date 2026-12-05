import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  createAdminSupabaseClient,
  getWorkspaceSession,
} from "@/lib/supabase/server";
import { resolveWorkspaceByIngestToken } from "@/lib/sentinel/api-keys";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService, WorkspaceConfig } from "@/lib/sentinel/types";

const BatchMetricsSchema = z.object({
  serviceSlug: z.string().trim().min(1).max(80),
  workspaceSlug: z.string().trim().min(1).max(80).optional(),
  samples: z
    .array(
      z.object({
        latency_ms: z.number().min(0).max(60_000),
        cpu_pct: z.number().min(0).max(100).nullable().optional().default(null),
        memory_pct: z.number().min(0).max(100).nullable().optional().default(null),
        error_rate_pct: z.number().min(0).max(100),
        throughput_rps: z.number().min(0).max(1_000_000).default(0),
        service_status: z
          .enum(["healthy", "degraded", "unhealthy", "recovering"])
          .optional(),
        recorded_at: z.string().datetime().optional(),
      }),
    )
    .min(1)
    .max(50),
});

function extractIngestToken(req: NextRequest): string | null {
  const headerToken = req.headers.get("x-sentinel-ingest-token")?.trim();
  if (headerToken) return headerToken;
  const authHeader = req.headers.get("authorization")?.trim();
  if (authHeader?.toLowerCase().startsWith("bearer ")) {
    return authHeader.slice(7).trim();
  }
  return null;
}

export async function POST(req: NextRequest) {
  const clientIp = req.headers.get("x-forwarded-for") ?? "local";
  const rl = await checkDistributedRateLimit(`metrics:${clientIp}`, 120, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Telemetry ingest rate limit exceeded.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = BatchMetricsSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      parsed.error.issues.map((i) => i.message).join("; "),
      "VALIDATION_ERROR",
    );
  }

  const rawToken = extractIngestToken(req);
  let supabase;
  let workspace: WorkspaceConfig;
  let actorName = "External App Telemetry";

  if (rawToken) {
    const admin = createAdminSupabaseClient();
    const resolved = await resolveWorkspaceByIngestToken(
      admin,
      rawToken,
      parsed.data.workspaceSlug,
    );
    if (!resolved) {
      return safeErrorResponse(401, "Invalid or revoked telemetry API key.", "UNAUTHORIZED");
    }
    supabase = admin;
    workspace = resolved.workspace;
    actorName = resolved.keyLabel;
  } else {
    const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
    if (!session) {
      return safeErrorResponse(401, "Authentication or workspace API key required.", "UNAUTHORIZED");
    }
    if (!session.canOperate) {
      return safeErrorResponse(403, "Operator role required.", "FORBIDDEN");
    }
    supabase = session.supabase;
    workspace = session.workspace;
    actorName = session.member.display_name;
  }

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("slug", parsed.data.serviceSlug)
    .maybeSingle();

  if (!serviceRow) {
    return safeErrorResponse(
      404,
      `Service "${parsed.data.serviceSlug}" not found in workspace "${workspace.slug}". Connect the service in Sentinel first.`,
      "NOT_FOUND",
    );
  }

  const result = await ingestServiceTelemetry({
    supabase,
    workspace,
    service: serviceRow as MonitoredService,
    samples: parsed.data.samples.map((s) => ({
      ...s,
      source: "telemetry_api",
      mark_runtime_telemetry: s.cpu_pct !== null || s.memory_pct !== null,
    })),
    actorName,
  });

  return NextResponse.json({
    ok: true,
    workspace: workspace.slug,
    serviceSlug: parsed.data.serviceSlug,
    ...result,
  });
}
