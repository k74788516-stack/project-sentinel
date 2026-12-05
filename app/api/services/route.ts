import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;
  const { data: services, error } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .order("name", { ascending: true });

  if (error) {
    return safeErrorResponse(500, "Failed to query monitored services.", "DB_ERROR");
  }

  return NextResponse.json({ services: services ?? [] });
}
