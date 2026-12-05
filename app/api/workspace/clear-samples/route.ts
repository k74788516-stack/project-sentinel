import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (session.member.role !== "admin" && session.member.role !== "sre") {
    return safeErrorResponse(403, "Admin or SRE role required.", "FORBIDDEN");
  }

  const { supabase, workspace, member } = session;

  // Delete only seeded sample services & their associated telemetry, preserving real connected websites!
  const { data: seedServices } = await supabase
    .from("monitored_services")
    .select("id")
    .eq("workspace_id", workspace.id)
    .eq("telemetry_mode", "seed");

  const seedIds = (seedServices ?? []).map((s) => String(s.id));

  if (seedIds.length > 0) {
    await supabase
      .from("incidents")
      .delete()
      .eq("workspace_id", workspace.id)
      .in("service_id", seedIds);

    await supabase
      .from("monitored_services")
      .delete()
      .eq("workspace_id", workspace.id)
      .in("id", seedIds);
  }

  await supabase
    .from("metric_samples")
    .delete()
    .eq("workspace_id", workspace.id)
    .eq("source", "baseline_seed");

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type: "SAMPLE_DATA_CLEARED",
    summary: `Removed ${seedIds.length} seeded sample service(s); workspace now tracks real connected endpoints only.`,
    details: { removed_services: seedIds.length },
  });

  return NextResponse.json({ ok: true, removedServices: seedIds.length });
}
