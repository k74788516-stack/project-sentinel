import { NextRequest, NextResponse } from "next/server";
import { createAdminSupabaseClient } from "@/lib/supabase/server";
import {
  runAutoFixWorkflow,
  runWorkspaceEscalationPass,
} from "@/lib/sentinel/auto-fix";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import {
  safeErrorResponse,
  verifyCronAuthorization,
} from "@/lib/sentinel/security";
import type { MonitoredService, WorkspaceConfig } from "@/lib/sentinel/types";

export const maxDuration = 60;

async function handleCronMonitor(req: NextRequest) {
  const auth = verifyCronAuthorization(
    req.headers.get("authorization"),
    process.env.CRON_SECRET,
  );
  if (!auth.authorized) {
    if (auth.code === "CRON_NOT_CONFIGURED") {
      return safeErrorResponse(
        503,
        "CRON_SECRET is not configured on this server.",
        "CRON_NOT_CONFIGURED",
      );
    }
    return safeErrorResponse(401, "Invalid cron authorization token.", "UNAUTHORIZED");
  }

  const supabase = createAdminSupabaseClient();
  const { data: workspaceRows, error: wsErr } = await supabase
    .from("workspaces")
    .select("*")
    .order("created_at", { ascending: true });

  if (wsErr) {
    return safeErrorResponse(500, "Failed to load workspaces.", "DB_ERROR");
  }

  const workspaces = (workspaceRows ?? []) as WorkspaceConfig[];
  const summary: Array<{
    workspaceSlug: string;
    recoveredStale: number;
    probedCount: number;
    skippedUnverifiedCount: number;
    pendingRolloutsChecked: number;
    escalatedCount: number;
  }> = [];

  for (const ws of workspaces) {
    let recoveredStale = 0;
    let probedCount = 0;
    let skippedUnverifiedCount = 0;
    let pendingRolloutsChecked = 0;
    let escalatedCount = 0;

    // Resolve operator actor identity for unattended audit attribution
    const { data: opMember } = await supabase
      .from("workspace_members")
      .select("user_id, display_name, email, role")
      .eq("workspace_id", ws.id)
      .in("role", ["admin", "sre", "operator"])
      .limit(1)
      .maybeSingle();

    const actorMember = {
      user_id: opMember?.user_id ?? "00000000-0000-0000-0000-000000000000",
      display_name: "Sentinel Server Cron",
      email: opMember?.email ?? "cron@sentinel-ops.local",
      role: String(opMember?.role ?? "admin"),
    };

    // 1. Live probes for verified domains + internal endpoints when auto_probe_enabled
    if (ws.auto_probe_enabled) {
      const { data: svcRows } = await supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", ws.id);

      const svcs = (svcRows ?? []) as MonitoredService[];
      const verifiedOrInternal = svcs.filter(
        (s) => !s.endpoint_url?.startsWith("https://") || s.metadata?.domain_verified === true,
      );
      skippedUnverifiedCount = svcs.length - verifiedOrInternal.length;

      const probeResults = await Promise.all(
        verifiedOrInternal.slice(0, 8).map((svc) =>
          probeAndIngestService({
            supabase,
            workspace: ws,
            service: svc,
            appOrigin: req.nextUrl.origin,
            actorName: actorMember.display_name,
          }).catch(() => null),
        ),
      );
      probedCount = probeResults.filter(Boolean).length;
    }

    // 2. Check pending deployment rollouts waiting to turn READY for Step 4 verification
    const { data: pendingVerifyRuns } = await supabase
      .from("remediation_runs")
      .select("id, incident_id")
      .eq("workspace_id", ws.id)
      .eq("execution_status", "succeeded")
      .eq("verification_status", "pending")
      .limit(3);

    if (pendingVerifyRuns?.length) {
      for (const pRun of pendingVerifyRuns) {
        pendingRolloutsChecked += 1;
        await runAutoFixWorkflow({
          supabase,
          workspace: ws,
          member: actorMember,
          incidentIdOrCode: String(pRun.incident_id),
          appOrigin: req.nextUrl.origin,
          authorizationComment: "Server-side rollout readiness check via Sentinel Cron",
        }).catch(() => null);
      }
    }

    // 3. Autonomous 30s escalation & stale-run recovery when autonomous_self_heal is active
    if (ws.autonomous_self_heal) {
      const esc = await runWorkspaceEscalationPass({
        supabase,
        workspace: ws,
        member: actorMember,
        appOrigin: req.nextUrl.origin,
        limit: 3,
      });
      recoveredStale = esc.recoveredStale;
      escalatedCount = esc.results.length;
    }

    if (recoveredStale > 0 || pendingRolloutsChecked > 0 || escalatedCount > 0) {
      await supabase.from("audit_logs").insert({
        workspace_id: ws.id,
        actor_id: actorMember.user_id,
        actor_name: actorMember.display_name,
        event_type: "CRON_MONITOR_PASS",
        summary: `Server cron pass: probed ${probedCount} verified target(s), recovered ${recoveredStale} stale run(s), checked ${pendingRolloutsChecked} rollout(s), escalated ${escalatedCount} incident(s).`,
        details: {
          probedCount,
          skippedUnverifiedCount,
          recoveredStale,
          pendingRolloutsChecked,
          escalatedCount,
        },
      });
    }

    summary.push({
      workspaceSlug: ws.slug,
      recoveredStale,
      probedCount,
      skippedUnverifiedCount,
      pendingRolloutsChecked,
      escalatedCount,
    });
  }

  return NextResponse.json({
    ok: true,
    executedAt: new Date().toISOString(),
    workspacesProcessed: summary.length,
    summary,
  });
}

export async function GET(req: NextRequest) {
  return handleCronMonitor(req);
}

export async function POST(req: NextRequest) {
  return handleCronMonitor(req);
}
