import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";

const SettingsPatchSchema = z.object({
  displayName: z.string().trim().min(2).max(48).optional(),
  environment: z.enum(["production", "staging"]).optional(),
  cpuWarningThreshold: z.number().int().min(20).max(99).optional(),
  memoryWarningThreshold: z.number().int().min(20).max(99).optional(),
  latencyWarningThresholdMs: z.number().int().min(20).max(5000).optional(),
  errorRateWarningThreshold: z.number().min(0.1).max(50).optional(),
  autoInvestigate: z.boolean().optional(),
  autoProbeEnabled: z.boolean().optional(),
  autonomousSelfHeal: z.boolean().optional(),
});

export async function PATCH(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = SettingsPatchSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      parsed.error.issues.map((i) => i.message).join("; "),
      "VALIDATION_ERROR",
    );
  }

  const { supabase, workspace, member } = session;
  const d = parsed.data;

  if (d.displayName) {
    await supabase
      .from("workspace_members")
      .update({ display_name: d.displayName })
      .eq("id", member.id);
  }

  const wsPatch: Record<string, unknown> = {};
  if (d.environment !== undefined) wsPatch.environment = d.environment;
  if (d.cpuWarningThreshold !== undefined)
    wsPatch.cpu_warning_threshold = d.cpuWarningThreshold;
  if (d.memoryWarningThreshold !== undefined)
    wsPatch.memory_warning_threshold = d.memoryWarningThreshold;
  if (d.latencyWarningThresholdMs !== undefined)
    wsPatch.latency_warning_threshold_ms = d.latencyWarningThresholdMs;
  if (d.errorRateWarningThreshold !== undefined)
    wsPatch.error_rate_warning_threshold = d.errorRateWarningThreshold;
  if (d.autoInvestigate !== undefined)
    wsPatch.auto_investigate = d.autoInvestigate;
  if (d.autoProbeEnabled !== undefined)
    wsPatch.auto_probe_enabled = d.autoProbeEnabled;
  if (d.autonomousSelfHeal !== undefined)
    wsPatch.autonomous_self_heal = d.autonomousSelfHeal;

  if (Object.keys(wsPatch).length > 0) {
    const { error } = await supabase
      .from("workspaces")
      .update(wsPatch)
      .eq("id", workspace.id);
    if (error) {
      return safeErrorResponse(500, "Failed to update workspace settings.", "DB_ERROR");
    }
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: member.user_id,
    actor_name: d.displayName || member.display_name,
    event_type: "SETTINGS_UPDATED",
    summary: "Updated workspace SLO thresholds and operator preferences.",
    details: wsPatch,
  });

  const { data: updatedWs } = await supabase
    .from("workspaces")
    .select("*")
    .eq("id", workspace.id)
    .single();

  return NextResponse.json({
    ok: true,
    workspace: updatedWs,
    displayName: d.displayName || member.display_name,
  });
}
