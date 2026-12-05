import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;
  const search = req.nextUrl.searchParams.get("q")?.trim().toLowerCase() ?? "";

  const { data, error } = await supabase
    .from("knowledge_base_entries")
    .select("*")
    .eq("workspace_id", workspace.id)
    .order("created_at", { ascending: false })
    .limit(50);

  if (error) {
    return safeErrorResponse(500, "Failed to query Knowledge Base.", "DB_ERROR");
  }

  let entries = data ?? [];
  if (search) {
    entries = entries.filter((e) =>
      `${e.service_name} ${e.problem_pattern} ${e.root_cause} ${e.remediation_action}`
        .toLowerCase()
        .includes(search),
    );
  }

  return NextResponse.json({ entries });
}
