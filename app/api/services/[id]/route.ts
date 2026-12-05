import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { id } = await context.params;
  const { supabase, workspace } = session;
  const lookupCol = isValidUuid(id) ? "id" : "slug";

  const { data: service, error } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq(lookupCol, id)
    .maybeSingle();

  if (error || !service) {
    return safeErrorResponse(404, "Monitored service not found.", "NOT_FOUND");
  }

  const [{ data: metrics }, { data: incidents }, { data: logs }, { data: deps }] =
    await Promise.all([
      supabase
        .from("metric_samples")
        .select("*")
        .eq("workspace_id", workspace.id)
        .eq("service_id", service.id)
        .order("recorded_at", { ascending: false })
        .limit(40),
      supabase
        .from("incidents")
        .select("*")
        .eq("workspace_id", workspace.id)
        .eq("service_id", service.id)
        .order("detected_at", { ascending: false })
        .limit(15),
      supabase
        .from("log_entries")
        .select("*")
        .eq("workspace_id", workspace.id)
        .eq("service_id", service.id)
        .order("logged_at", { ascending: false })
        .limit(25),
      supabase
        .from("service_dependencies")
        .select("*")
        .eq("workspace_id", workspace.id)
        .or(`source_service_id.eq.${service.id},target_service_id.eq.${service.id}`),
    ]);

  return NextResponse.json({
    service,
    metrics: [...(metrics ?? [])].reverse(),
    incidents: incidents ?? [],
    logs: logs ?? [],
    dependencies: deps ?? [],
  });
}
