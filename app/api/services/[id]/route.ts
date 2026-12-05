import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { validateSafeExternalHttpsUrl } from "@/lib/sentinel/ssrf-guard";
import {
  buildDomainVerificationToken,
  encryptCloudSecret,
  generateWebhookSecret,
  sanitizeServiceForClient,
} from "@/lib/sentinel/cloud-control";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService } from "@/lib/sentinel/types";

const UpdateServiceSchema = z.object({
  endpointUrl: z.string().trim().min(10).max(500).optional(),
  recoveryWebhookUrl: z
    .string()
    .trim()
    .max(500)
    .optional()
    .or(z.literal("")),
  vercelProjectId: z.string().trim().max(80).optional().or(z.literal("")),
  vercelTeamId: z.string().trim().max(80).optional().or(z.literal("")),
  vercelToken: z.string().trim().max(240).optional().or(z.literal("")),
  clearVercelToken: z.boolean().optional(),
  regenerateWebhookSecret: z.boolean().optional(),
});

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
    service: sanitizeServiceForClient(service as MonitoredService),
    metrics: [...(metrics ?? [])].reverse(),
    incidents: incidents ?? [],
    logs: logs ?? [],
    dependencies: deps ?? [],
  });
}

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  const { id } = await context.params;
  if (!isValidUuid(id)) {
    return safeErrorResponse(400, "Invalid service id.", "VALIDATION_ERROR");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = UpdateServiceSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(400, "Invalid update fields.", "VALIDATION_ERROR");
  }

  const { data: existingSvc } = await session.supabase
    .from("monitored_services")
    .select("id, endpoint_url, recovery_webhook_url, metadata")
    .eq("workspace_id", session.workspace.id)
    .eq("id", id)
    .maybeSingle();

  if (!existingSvc) {
    return safeErrorResponse(404, "Service not found.", "NOT_FOUND");
  }

  const nextMeta: Record<string, unknown> = {
    ...((existingSvc.metadata as Record<string, unknown> | null) ?? {}),
  };
  let metadataDirty = false;
  let generatedWebhookSecret: string | null = null;

  const patch: Record<string, unknown> = {};
  if (parsed.data.endpointUrl) {
    const check = await validateSafeExternalHttpsUrl(parsed.data.endpointUrl);
    if (!check.valid) return safeErrorResponse(400, check.reason, "INVALID_URL");
    const nextUrl = check.url.toString();
    patch.endpoint_url = nextUrl;
    if (nextUrl !== existingSvc.endpoint_url) {
      const host = check.url.hostname.toLowerCase();
      nextMeta.domain_verified = false;
      nextMeta.domain_verification_host = host;
      nextMeta.domain_verification_token = buildDomainVerificationToken(
        session.workspace.id,
        host,
      );
      delete nextMeta.domain_verification_method;
      delete nextMeta.domain_verified_at;
      metadataDirty = true;
    }
  }
  if (parsed.data.recoveryWebhookUrl !== undefined) {
    if (!parsed.data.recoveryWebhookUrl) {
      patch.recovery_webhook_url = null;
      if (nextMeta.webhook_secret_enc !== undefined) {
        delete nextMeta.webhook_secret_enc;
        metadataDirty = true;
      }
    } else {
      const check = await validateSafeExternalHttpsUrl(
        parsed.data.recoveryWebhookUrl,
      );
      if (!check.valid) return safeErrorResponse(400, check.reason, "INVALID_URL");
      patch.recovery_webhook_url = check.url.toString();
      if (!nextMeta.webhook_secret_enc || parsed.data.regenerateWebhookSecret) {
        generatedWebhookSecret = generateWebhookSecret();
        nextMeta.webhook_secret_enc = encryptCloudSecret(generatedWebhookSecret);
        metadataDirty = true;
      }
    }
  } else if (parsed.data.regenerateWebhookSecret && existingSvc.recovery_webhook_url) {
    generatedWebhookSecret = generateWebhookSecret();
    nextMeta.webhook_secret_enc = encryptCloudSecret(generatedWebhookSecret);
    metadataDirty = true;
  }

  if (
    parsed.data.vercelProjectId !== undefined ||
    parsed.data.vercelTeamId !== undefined ||
    parsed.data.vercelToken !== undefined ||
    parsed.data.clearVercelToken
  ) {
    if (parsed.data.vercelProjectId !== undefined) {
      if (parsed.data.vercelProjectId) nextMeta.vercel_project_id = parsed.data.vercelProjectId;
      else delete nextMeta.vercel_project_id;
    }
    if (parsed.data.vercelTeamId !== undefined) {
      if (parsed.data.vercelTeamId) nextMeta.vercel_team_id = parsed.data.vercelTeamId;
      else delete nextMeta.vercel_team_id;
    }
    if (parsed.data.clearVercelToken) {
      delete nextMeta.vercel_token_enc;
      delete nextMeta.vercel_token_hint;
    } else if (parsed.data.vercelToken) {
      nextMeta.vercel_token_enc = encryptCloudSecret(parsed.data.vercelToken);
      nextMeta.vercel_token_hint = `••••${parsed.data.vercelToken.slice(-4)}`;
    }
    metadataDirty = true;
  }

  if (metadataDirty) {
    patch.metadata = nextMeta;
  }

  if (Object.keys(patch).length === 0) {
    return safeErrorResponse(400, "No valid fields to update.", "VALIDATION_ERROR");
  }

  const { data, error } = await session.supabase
    .from("monitored_services")
    .update(patch)
    .eq("workspace_id", session.workspace.id)
    .eq("id", id)
    .select("*")
    .maybeSingle();

  if (error || !data) {
    return safeErrorResponse(404, "Service not found.", "NOT_FOUND");
  }

  return NextResponse.json({
    ok: true,
    service: sanitizeServiceForClient(data as MonitoredService),
    generatedWebhookSecret,
  });
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  const { id } = await context.params;
  if (!isValidUuid(id)) {
    return safeErrorResponse(400, "Invalid service id.", "VALIDATION_ERROR");
  }

  const { error } = await session.supabase
    .from("monitored_services")
    .delete()
    .eq("workspace_id", session.workspace.id)
    .eq("id", id);

  if (error) {
    return safeErrorResponse(500, "Failed to delete service.", "DB_ERROR");
  }

  await session.supabase.from("audit_logs").insert({
    workspace_id: session.workspace.id,
    actor_id: session.member.user_id,
    actor_name: session.member.display_name,
    event_type: "SERVICE_DISCONNECTED",
    summary: `Disconnected service ${id} from workspace monitoring.`,
    details: { service_id: id },
  });

  return NextResponse.json({ ok: true });
}
