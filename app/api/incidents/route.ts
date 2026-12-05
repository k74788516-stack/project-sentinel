import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;
  const severity = req.nextUrl.searchParams.get("severity");
  const status = req.nextUrl.searchParams.get("status");
  const search = req.nextUrl.searchParams.get("q")?.trim().toLowerCase() ?? "";
  const limit = Math.min(100, Math.max(1, Number(req.nextUrl.searchParams.get("limit") ?? "50")));
  const offset = Math.max(0, Number(req.nextUrl.searchParams.get("offset") ?? "0"));

  let query = supabase
    .from("incidents")
    .select("*, monitored_services(name, slug)", { count: "exact" })
    .eq("workspace_id", workspace.id)
    .order("detected_at", { ascending: false })
    .range(offset, offset + limit - 1);

  if (severity && severity !== "all") {
    query = query.eq("severity", severity.toLowerCase());
  }
  if (status && status !== "all") {
    query = query.eq("status", status.toUpperCase());
  }

  const { data, count, error } = await query;
  if (error) {
    return safeErrorResponse(500, "Failed to query incidents.", "DB_ERROR");
  }

  let rows = (data ?? []).map((row) => {
    const svc = row.monitored_services as { name?: string } | null;
    return {
      ...row,
      service_name: svc?.name ?? "Unknown Service",
    };
  });

  if (search) {
    rows = rows.filter(
      (r) =>
        String(r.title).toLowerCase().includes(search) ||
        String(r.incident_code).toLowerCase().includes(search) ||
        String(r.service_name).toLowerCase().includes(search),
    );
  }

  return NextResponse.json({
    incidents: rows,
    total: count ?? rows.length,
    limit,
    offset,
  });
}
