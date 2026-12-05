import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(
      403,
      "Operator privileges required to close failed incidents.",
      "FORBIDDEN",
    );
  }

  const { supabase, workspace, member } = session;
  const nowIso = new Date().toISOString();

  const { data: failedRows } = await supabase
    .from("incidents")
    .select("id, incident_code, service_id, detected_at")
    .eq("workspace_id", workspace.id)
    .eq("status", "FAILED");

  if (!failedRows?.length) {
    return NextResponse.json({ ok: true, clearedCount: 0 });
  }

  const failedIds = failedRows.map((r) => String(r.id));

  await Promise.all([
    ...failedRows.map((inc) => {
      const detectedMs = new Date(String(inc.detected_at)).getTime();
      const mttr = Math.max(15, Math.round((Date.now() - detectedMs) / 1000));
      return supabase
        .from("incidents")
        .update({
          status: "RESOLVED",
          resolved_at: nowIso,
          mttr_seconds: mttr,
          resolution_summary:
            "Acknowledged & cleared by operator after baseline verification.",
        })
        .eq("id", inc.id);
    }),
    supabase
      .from("alerts")
      .update({ status: "resolved", resolved_at: nowIso })
      .in("incident_id", failedIds)
      .in("status", ["open", "acknowledged"]),
  ]);

  // Restore services with zero remaining non-resolved incidents to healthy
  const { data: stillOpen } = await supabase
    .from("incidents")
    .select("service_id")
    .eq("workspace_id", workspace.id)
    .not("status", "in", '("RESOLVED","FAILED")');

  const openSvcSet = new Set((stillOpen ?? []).map((i) => String(i.service_id)));
  const touchedSvcIds = Array.from(
    new Set(failedRows.map((r) => String(r.service_id))),
  ).filter((sid) => !openSvcSet.has(sid));

  if (touchedSvcIds.length) {
    await supabase
      .from("monitored_services")
      .update({ status: "healthy", last_checked_at: nowIso })
      .in("id", touchedSvcIds);
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type: "FAILED_INCIDENTS_CLEARED",
    summary: `Operator cleared ${failedRows.length} stale FAILED incident(s): ${failedRows.map((f) => f.incident_code).join(", ")}.`,
    details: { cleared_count: failedRows.length },
  });

  return NextResponse.json({
    ok: true,
    clearedCount: failedRows.length,
  });
}
