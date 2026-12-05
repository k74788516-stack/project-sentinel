import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;
  const limit = Math.min(100, Math.max(1, Number(req.nextUrl.searchParams.get("limit") ?? "50")));
  const offset = Math.max(0, Number(req.nextUrl.searchParams.get("offset") ?? "0"));

  const { data, count, error } = await supabase
    .from("audit_logs")
    .select("*", { count: "exact" })
    .eq("workspace_id", workspace.id)
    .order("created_at", { ascending: false })
    .range(offset, offset + limit - 1);

  if (error) {
    return safeErrorResponse(500, "Failed to query audit logs.", "DB_ERROR");
  }

  return NextResponse.json({
    auditLogs: data ?? [],
    total: count ?? 0,
    limit,
    offset,
  });
}
