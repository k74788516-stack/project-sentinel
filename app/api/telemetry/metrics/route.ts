import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  createAdminSupabaseClient,
  getWorkspaceSession,
} from "@/lib/supabase/server";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { checkRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService, WorkspaceConfig } from "@/lib/sentinel/types";

const BatchMetricsSchema = z.object({
  serviceSlug: z.string().trim().min(1).max(80),
  workspaceSlug: z.string().trim().min(1).max(80).optional(),
  samples: z
    .array(
      z.object({
        latency_ms: z.number().min(0).max(60_000),
        cpu_pct: z.number().min(0).max(100),
        memory_pct: z.number().min(0).max(100),
        error_rate_pct: z.number().min(0).max(100),
        throughput_rps: z.number().min(0).max(1_000_000).default(100),
        service_status: z
          .enum(["healthy", "degraded", "unhealthy", "recovering"])
          .optional(),
        recorded_at: z.string().datetime().optional(),
      }),
    )
    .min(1)
    .max(50),
});

export async function POST(req: NextRequest) {
  const clientIp = req.headers.get("x-forwarded-for") ?? "local";
  const rl = checkRateLimit(`metrics:${clientIp}`, 120, 60_000);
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

  const ingestHeader = req.headers.get("x-sentinel-ingest-token");
  const expectedToken = process.env.SENTINEL_INGEST_TOKEN;
  const isTokenAuthed = Boolean(
    expectedToken && ingestHeader && ingestHeader === expectedToken,
  );

  let supabase;
  let workspace: WorkspaceConfig;
  let actorName = "Telemetry Webhook";

  if (isTokenAuthed) {
    supabase = createAdminSupabaseClient();
    const wsSlug = parsed.data.workspaceSlug || "platform-ops";
    const { data: ws } = await supabase
      .from("workspaces")
      .select("*")
      .eq("slug", wsSlug)
      .maybeSingle();
    if (!ws) {
      return safeErrorResponse(404, "Target workspace not found.", "NOT_FOUND");
    }
    workspace = ws as WorkspaceConfig;
  } else {
    const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
    if (!session) {
      return safeErrorResponse(401, "Authentication or ingest token required.", "UNAUTHORIZED");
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
    return safeErrorResponse(404, "Target service not found.", "NOT_FOUND");
  }

  const result = await ingestServiceTelemetry({
    supabase,
    workspace,
    service: serviceRow as MonitoredService,
    samples: parsed.data.samples.map((s) => ({ ...s, source: "telemetry_api" })),
    actorName,
  });

  return NextResponse.json({
    ok: true,
    ...result,
  });
}
