import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  createAdminSupabaseClient,
  getWorkspaceSession,
} from "@/lib/supabase/server";
import { resolveWorkspaceByIngestToken } from "@/lib/sentinel/api-keys";
import { redactSensitiveText, safeErrorResponse } from "@/lib/sentinel/security";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";

const BatchLogsSchema = z.object({
  serviceSlug: z.string().trim().min(1).max(80),
  workspaceSlug: z.string().trim().min(1).max(80).optional(),
  entries: z
    .array(
      z.object({
        level: z.enum(["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"]),
        message: z.string().trim().min(1).max(2000),
        request_id: z.string().trim().max(80).optional(),
        trace_id: z.string().trim().max(80).optional(),
        logged_at: z.string().datetime().optional(),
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

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;
  const level = req.nextUrl.searchParams.get("level");
  const serviceId = req.nextUrl.searchParams.get("serviceId");
  const hours = Number(req.nextUrl.searchParams.get("hours") ?? "24");
  const search = req.nextUrl.searchParams.get("q")?.trim().toLowerCase() ?? "";
  const limit = Math.min(100, Math.max(1, Number(req.nextUrl.searchParams.get("limit") ?? "60")));
  const offset = Math.max(0, Number(req.nextUrl.searchParams.get("offset") ?? "0"));

  const cutoff = new Date(Date.now() - (Number.isFinite(hours) ? hours : 24) * 3600_000).toISOString();

  let query = supabase
    .from("log_entries")
    .select("*, monitored_services(name, slug), incidents(incident_code)", { count: "exact" })
    .eq("workspace_id", workspace.id)
    .gte("logged_at", cutoff)
    .order("logged_at", { ascending: false })
    .range(offset, offset + limit - 1);

  if (level && level !== "all") {
    query = query.eq("level", level.toUpperCase());
  }
  if (serviceId && serviceId !== "all") {
    query = query.eq("service_id", serviceId);
  }

  const { data, count, error } = await query;
  if (error) {
    return safeErrorResponse(500, "Failed to query logs.", "DB_ERROR");
  }

  let rows = (data ?? []).map((l) => {
    const svc = l.monitored_services as { name?: string; slug?: string } | null;
    const inc = l.incidents as { incident_code?: string } | null;
    return {
      ...l,
      service_name: svc?.name ?? "Unknown",
      service_slug: svc?.slug ?? "",
      incident_code: inc?.incident_code ?? null,
    };
  });

  if (search) {
    rows = rows.filter(
      (r) =>
        String(r.message).toLowerCase().includes(search) ||
        String(r.service_name).toLowerCase().includes(search) ||
        String(r.request_id).toLowerCase().includes(search),
    );
  }

  return NextResponse.json({
    logs: rows,
    total: count ?? rows.length,
    limit,
    offset,
  });
}

export async function POST(req: NextRequest) {
  const clientIp = req.headers.get("x-forwarded-for") ?? "local";
  const rl = await checkDistributedRateLimit(`logs:${clientIp}`, 120, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Log ingest rate limit exceeded.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = BatchLogsSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(400, "Invalid log payload.", "VALIDATION_ERROR");
  }

  const rawToken = extractIngestToken(req);
  let supabase;
  let workspaceId: string;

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
    workspaceId = resolved.workspace.id;
  } else {
    const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
    if (!session) {
      return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
    }
    if (!session.canOperate) {
      return safeErrorResponse(403, "Operator role required.", "FORBIDDEN");
    }
    supabase = session.supabase;
    workspaceId = session.workspace.id;
  }

  const { data: svc } = await supabase
    .from("monitored_services")
    .select("id")
    .eq("workspace_id", workspaceId)
    .eq("slug", parsed.data.serviceSlug)
    .maybeSingle();

  if (!svc) {
    return safeErrorResponse(
      404,
      `Target service "${parsed.data.serviceSlug}" not found in workspace.`,
      "NOT_FOUND",
    );
  }

  const rowsToInsert = parsed.data.entries.map((entry, idx) => ({
    workspace_id: workspaceId,
    service_id: svc.id,
    level: entry.level,
    message: redactSensitiveText(entry.message),
    request_id: entry.request_id || `req-${Date.now().toString(36)}-${idx}`,
    trace_id: entry.trace_id || `tr-${Date.now().toString(36)}`,
    logged_at: entry.logged_at ?? new Date().toISOString(),
  }));

  const { error } = await supabase.from("log_entries").insert(rowsToInsert);
  if (error) {
    return safeErrorResponse(500, "Failed to persist log entries.", "DB_ERROR");
  }

  return NextResponse.json({ ok: true, inserted: rowsToInsert.length });
}
