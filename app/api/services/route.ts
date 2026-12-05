import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { validateSafeExternalHttpsUrl } from "@/lib/sentinel/ssrf-guard";
import { generateWorkspaceIngestKey } from "@/lib/sentinel/api-keys";
import {
  buildDomainVerificationToken,
  encryptCloudSecret,
  generateWebhookSecret,
  sanitizeServiceForClient,
} from "@/lib/sentinel/cloud-control";
import { safeErrorResponse } from "@/lib/sentinel/security";
import {
  analyzeTopologyWithAI,
  applyTopologyPlanToWorkspace,
  classifyComponentRole,
} from "@/lib/sentinel/topology-intelligence";
import type { MonitoredService, ServiceDependency } from "@/lib/sentinel/types";

const CreateServiceSchema = z.object({
  name: z.string().trim().min(2).max(60),
  endpointUrl: z.string().trim().max(500).optional().or(z.literal("")),
  tier: z.string().trim().min(2).max(24).default("web"),
  description: z.string().trim().max(240).optional().or(z.literal("")),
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
    description,
    activeVersion,
    recoveryWebhookUrl,
    vercelProjectId,
    vercelTeamId,
    vercelToken,
  } = parsed.data;

  // SSRF validation when an external website URL is provided
  let validEndpointUrl: string | null = null;
  if (endpointUrl?.trim()) {
    const endpointCheck = await validateSafeExternalHttpsUrl(endpointUrl.trim());
    if (!endpointCheck.valid) {
      return safeErrorResponse(400, endpointCheck.reason, "INVALID_ENDPOINT_URL");
    }
    validEndpointUrl = endpointCheck.url.toString();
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
  const validHost = validEndpointUrl ? new URL(validEndpointUrl).hostname.toLowerCase() : null;
  const domainVerificationToken = validHost
    ? buildDomainVerificationToken(workspace.id, validHost)
    : null;
  const webhookSecret = cleanWebhook ? generateWebhookSecret() : null;

  const slug = toSlug(name);
  const roleClass = classifyComponentRole({
    name,
    tier,
    endpointUrl: validEndpointUrl,
    description: description || undefined,
  });

  const { data: created, error } = await supabase
    .from("monitored_services")
    .insert({
      workspace_id: workspace.id,
      slug,
      name,
      tier: tier || roleClass.defaultTier,
      endpoint_url: validEndpointUrl,
      recovery_webhook_url: cleanWebhook,
      telemetry_mode: validEndpointUrl ? "external_probe" : "external_push",
      status: "healthy",
      availability: 100,
      latency_ms: validEndpointUrl ? 0 : 12,
      cpu_pct: validEndpointUrl ? null : 10,
      memory_pct: validEndpointUrl ? null : 20,
      error_rate_pct: 0,
      throughput_rps: validEndpointUrl ? 0 : 40,
      replica_count: 1,
      active_version: activeVersion,
      previous_stable_version: activeVersion,
      metadata: {
        runtime_telemetry: false,
        virtual_topology_node: !validEndpointUrl,
        component_role: roleClass.role,
        friendly_role_label: roleClass.friendlyRoleLabel,
        architecture_summary: description?.trim() || roleClass.summary,
        connected_by: member.email,
        ...(validHost && domainVerificationToken
          ? {
              domain_verified: false,
              domain_verification_host: validHost,
              domain_verification_token: domainVerificationToken,
            }
          : {}),
        ...(webhookSecret
          ? {
              webhook_secret_enc: encryptCloudSecret(webhookSecret),
            }
          : {}),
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

  // Require DNS TXT / /.well-known ownership proof before probing external domains (SSRF / abuse safety)
  const probeOutcome = validEndpointUrl
    ? {
        serviceId: created.id,
        serviceName: name,
        endpoint: validEndpointUrl,
        httpStatus: 0,
        measuredLatencyMs: 0,
        healthy: true,
        pendingVerification: true,
      }
    : {
        serviceId: created.id,
        serviceName: name,
        endpoint: "internal-component",
        httpStatus: 200,
        measuredLatencyMs: 12,
        healthy: true,
        pendingVerification: false,
      };

  // Auto-calibrate latency SLO only after live HTTPS HTTP response measurement
  if (
    validEndpointUrl &&
    probeOutcome.httpStatus > 0 &&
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

  // Automatically understand this new service and connect topology paths with existing components
  let addedPaths = 0;
  try {
    const [{ data: allSvcs }, { data: allDeps }] = await Promise.all([
      supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .order("name", { ascending: true }),
      supabase
        .from("service_dependencies")
        .select("*")
        .eq("workspace_id", workspace.id),
    ]);
    const topoPlan = await analyzeTopologyWithAI({
      existingServices: (allSvcs ?? []) as MonitoredService[],
      existingDependencies: (allDeps ?? []) as ServiceDependency[],
      newItemContext: {
        name,
        tier: roleClass.defaultTier,
        description: description?.trim() || roleClass.summary,
        endpointUrl: validEndpointUrl,
      },
      allowCreateNewNodes: false,
    });
    const applied = await applyTopologyPlanToWorkspace({
      supabase,
      workspaceId: workspace.id,
      actorId: user.id,
      actorName: member.display_name,
      origin: "ai",
      allowCreateNewNodes: false,
      focusServiceIds: [created.id],
      plan: topoPlan.plan,
      providerModel: topoPlan.providerModel,
    });
    addedPaths = applied.addedDependenciesCount;
  } catch {
    // Non-blocking: service creation still succeeds cleanly even if AI topology times out
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: user.id,
    actor_name: member.display_name,
    event_type: "EXTERNAL_SERVICE_CONNECTED",
    summary: validEndpointUrl
      ? `Registered "${name}" (${validEndpointUrl}); pending DNS TXT / .well-known domain verification; mapped ${addedPaths} path(s).`
      : `Added component "${name}" (${roleClass.friendlyRoleLabel}); auto-wired ${addedPaths} path(s).`,
    details: {
      service_id: created.id,
      slug,
      domain_verified: !validEndpointUrl,
      added_paths: addedPaths,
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
    generatedWebhookSecret: webhookSecret,
    verificationChallenge:
      validHost && domainVerificationToken
        ? {
            host: validHost,
            token: domainVerificationToken,
            dnsTxtHost: `_sentinel-verify.${validHost}`,
            wellKnownUrl: `https://${validHost}/.well-known/sentinel-verify.txt`,
          }
        : null,
    addedPaths,
  });
}
