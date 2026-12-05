import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { validateSafeExternalHttpsUrl } from "@/lib/sentinel/ssrf-guard";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { generateWorkspaceIngestKey } from "@/lib/sentinel/api-keys";
import {
  encryptCloudSecret,
  sanitizeServiceForClient,
} from "@/lib/sentinel/cloud-control";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService } from "@/lib/sentinel/types";

const CreateServiceSchema = z.object({
  name: z.string().trim().min(2).max(60),
  endpointUrl: z.string().trim().min(10).max(500),
  tier: z
    .enum(["web", "api", "core", "database", "worker", "messaging", "security"])
    .default("web"),
  activeVersion: z.string().trim().min(1).max(32).default("v1.0.0"),
  recoveryWebhookUrl: z
    .string()
    .trim()
    .max(500)
    .optional()
    .or(z.literal("")),
  vercelProjectId: z.string().trim().max(80).optional().or(z.literal("")),
  vercelTeamId: z.string().trim().max(80).optional().or(z.literal("")),
  vercelToken: z.string().trim().max(240).optional().or(z.literal("")),
});

function toSlug(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return `${base || "service"}-${Date.now().toString(36).slice(-4)}`;
}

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

  return NextResponse.json({
    services: ((services ?? []) as MonitoredService[]).map(sanitizeServiceForClient),
  });
}

export async function POST(req: NextRequest) {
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

  const parsed = CreateServiceSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      parsed.error.issues.map((i) => i.message).join("; "),
      "VALIDATION_ERROR",
    );
  }

  const {
    name,
    endpointUrl,
    tier,
    activeVersion,
    recoveryWebhookUrl,
    vercelProjectId,
    vercelTeamId,
    vercelToken,
  } = parsed.data;

  // SSRF validation on website URL
  const endpointCheck = await validateSafeExternalHttpsUrl(endpointUrl);
  if (!endpointCheck.valid) {
    return safeErrorResponse(400, endpointCheck.reason, "INVALID_ENDPOINT_URL");
  }

  let cleanWebhook: string | null = null;
  if (recoveryWebhookUrl) {
    const hookCheck = await validateSafeExternalHttpsUrl(recoveryWebhookUrl);
    if (!hookCheck.valid) {
      return safeErrorResponse(
        400,
        `Recovery webhook blocked: ${hookCheck.reason}`,
        "INVALID_WEBHOOK_URL",
      );
    }
    cleanWebhook = hookCheck.url.toString();
  }

  const { supabase, workspace, member, user } = session;
  const slug = toSlug(name);

  const { data: created, error } = await supabase
    .from("monitored_services")
    .insert({
      workspace_id: workspace.id,
      slug,
      name,
      tier,
      endpoint_url: endpointCheck.url.toString(),
      recovery_webhook_url: cleanWebhook,
      telemetry_mode: "external_probe",
      status: "healthy",
      availability: 100,
      latency_ms: 0,
      cpu_pct: 0,
      memory_pct: 0,
      error_rate_pct: 0,
      throughput_rps: 0,
      replica_count: 1,
      active_version: activeVersion,
      previous_stable_version: activeVersion,
      metadata: {
        runtime_telemetry: false,
        connected_by: member.email,
        ...(vercelProjectId ? { vercel_project_id: vercelProjectId } : {}),
        ...(vercelTeamId ? { vercel_team_id: vercelTeamId } : {}),
        ...(vercelToken
          ? {
              vercel_token_enc: encryptCloudSecret(vercelToken),
              vercel_token_hint: `••••${vercelToken.slice(-4)}`,
            }
          : {}),
      },
    })
    .select("*")
    .single();

  if (error || !created) {
    return safeErrorResponse(
      500,
      `Failed to register service: ${error?.message ?? "unknown"}`,
      "CREATE_FAILED",
    );
  }

  // Ensure workspace has an active ingest key (generate one automatically if none exists)
  let newIngestKey: string | null = null;
  const { data: existingKeys } = await supabase
    .from("workspace_api_keys")
    .select("id")
    .eq("workspace_id", workspace.id)
    .is("revoked_at", null)
    .limit(1);

  if (!existingKeys?.length) {
    const { rawKey, keyPrefix, keyHash } = generateWorkspaceIngestKey();
    const { error: keyErr } = await supabase.from("workspace_api_keys").insert({
      workspace_id: workspace.id,
      label: `${name} Telemetry Key`,
      key_prefix: keyPrefix,
      key_hash: keyHash,
      created_by: user.id,
    });
    if (!keyErr) {
      newIngestKey = rawKey;
    }
  }

  // Immediately run real live HTTPS probe against customer's URL
  const probeOutcome = await probeAndIngestService({
    supabase,
    workspace,
    service: created as MonitoredService,
    appOrigin: req.nextUrl.origin,
    actorName: member.display_name,
  });

  // Auto-calibrate latency SLO if the newly connected healthy endpoint naturally exceeds default threshold
  if (
    probeOutcome.healthy &&
    probeOutcome.measuredLatencyMs >= workspace.latency_warning_threshold_ms &&
    probeOutcome.measuredLatencyMs < 4000
  ) {
    const calibratedMs = Math.min(
      5000,
      Math.max(
        workspace.latency_warning_threshold_ms,
        Math.ceil((probeOutcome.measuredLatencyMs * 1.45) / 100) * 100,
      ),
    );
    await supabase
      .from("workspaces")
      .update({ latency_warning_threshold_ms: calibratedMs })
      .eq("id", workspace.id);
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: user.id,
    actor_name: member.display_name,
    event_type: "EXTERNAL_SERVICE_CONNECTED",
    summary: `Connected external website "${name}" (${endpointCheck.url.toString()}); initial probe HTTP ${probeOutcome.httpStatus} (${probeOutcome.measuredLatencyMs}ms).`,
    details: {
      service_id: created.id,
      slug,
      http_status: probeOutcome.httpStatus,
      latency_ms: probeOutcome.measuredLatencyMs,
    },
  });

  const { data: refreshed } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("id", created.id)
    .single();

  return NextResponse.json({
    ok: true,
    service: sanitizeServiceForClient((refreshed ?? created) as MonitoredService),
    probe: probeOutcome,
    generatedIngestKey: newIngestKey,
  });
}
