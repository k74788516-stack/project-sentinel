import { NextRequest, NextResponse } from "next/server";
import {
  createAdminSupabaseClient,
  getWorkspaceSession,
} from "@/lib/supabase/server";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService } from "@/lib/sentinel/types";

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (session.member.role !== "admin" && session.member.role !== "sre") {
    return safeErrorResponse(403, "SRE or Admin role required to restore baseline.", "FORBIDDEN");
  }

  const rl = await checkDistributedRateLimit(`reset:${session.user.id}`, 10, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Reset rate limit exceeded.", "RATE_LIMITED");
  }

  const { supabase, workspace, member } = session;
  const admin = createAdminSupabaseClient();

  const { data: existingServices } = await admin
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id);

  const svcList = (existingServices ?? []) as MonitoredService[];
  const hasConnectedRealServices = svcList.some(
    (s) =>
      s.endpoint_url?.startsWith("https://") ||
      ["external_probe", "external_push", "hybrid"].includes(
        String(s.telemetry_mode ?? ""),
      ),
  );

  // Never wipe connected live HTTPS websites/backends when restoring healthy baseline!
  if (hasConnectedRealServices) {
    const wsId = workspace.id;
    await Promise.all([
      admin.from("approvals").delete().eq("workspace_id", wsId),
      admin.from("remediation_runs").delete().eq("workspace_id", wsId),
      admin.from("incident_evidence").delete().eq("workspace_id", wsId),
      admin.from("alerts").delete().eq("workspace_id", wsId),
      admin.from("log_entries").delete().eq("workspace_id", wsId),
      admin.from("metric_samples").delete().eq("workspace_id", wsId),
      admin.from("incidents").delete().eq("workspace_id", wsId),
    ]);

    const nowIso = new Date().toISOString();
    for (const svc of svcList) {
      const probeOnly =
        svc.telemetry_mode === "external_probe" && !svc.metadata?.runtime_telemetry;
      const nextMeta = { ...(svc.metadata ?? {}) };
      delete nextMeta.persistent_fault;

      await admin
        .from("monitored_services")
        .update({
          status: "healthy",
          availability: 100,
          error_rate_pct: 0,
          cpu_pct: probeOnly ? null : svc.telemetry_mode === "seed" ? 28 : svc.cpu_pct,
          memory_pct: probeOnly ? null : svc.telemetry_mode === "seed" ? 44 : svc.memory_pct,
          latency_ms: probeOnly ? svc.latency_ms : 32,
          metadata: nextMeta,
          last_checked_at: nowIso,
        })
        .eq("id", svc.id);

      const canAutoProbe =
        (svc.endpoint_url?.startsWith("https://") && svc.metadata?.domain_verified === true) ||
        svc.endpoint_url?.startsWith("/api/health");
      if (canAutoProbe) {
        await probeAndIngestService({
          supabase: admin,
          workspace,
          service: { ...svc, status: "healthy", metadata: nextMeta },
          appOrigin: req.nextUrl.origin,
          actorName: member.display_name,
        }).catch(() => null);
      }
    }

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      actor_id: member.user_id,
      actor_name: member.display_name,
      event_type: "BASELINE_RESTORED",
      summary: `Restored healthy baseline while preserving ${svcList.length} connected service(s) and topology/domain configurations.`,
      details: { preservedServicesCount: svcList.length },
    });

    return NextResponse.json({
      ok: true,
      preservedServices: true,
      servicesCount: svcList.length,
    });
  }

  // Seeded sandbox workspace: restore the 7 baseline microservices cleanly
  const { error } = await admin.rpc("seed_workspace_baseline", {
    p_workspace_id: workspace.id,
    p_operator_name: member.display_name,
  });

  if (error) {
    return safeErrorResponse(500, "Failed to restore baseline state.", "RESET_FAILED");
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type: "BASELINE_RESTORED",
    summary: "Workspace telemetry, services, and incident queue restored to clean operational baseline.",
    details: {},
  });

  return NextResponse.json({
    ok: true,
    preservedServices: false,
    servicesCount: 7,
  });
}
