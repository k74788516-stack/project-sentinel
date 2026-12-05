import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  buildDomainVerificationToken,
  sanitizeServiceForClient,
  verifyDomainOwnership,
} from "@/lib/sentinel/cloud-control";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService } from "@/lib/sentinel/types";

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(
      403,
      "Operator privileges required to verify domain ownership.",
      "FORBIDDEN",
    );
  }

  const rl = await checkDistributedRateLimit(`verify-domain:${session.user.id}`, 20, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Domain verification rate limit exceeded.", "RATE_LIMITED");
  }

  const { id } = await context.params;
  const { supabase, workspace, member, user } = session;
  const lookupCol = isValidUuid(id) ? "id" : "slug";

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq(lookupCol, id)
    .maybeSingle();

  if (!serviceRow) {
    return safeErrorResponse(404, "Service not found.", "NOT_FOUND");
  }

  const service = serviceRow as MonitoredService;
  if (!service.endpoint_url?.startsWith("https://")) {
    return safeErrorResponse(
      400,
      "Only external HTTPS endpoints require DNS/well-known domain verification.",
      "NOT_EXTERNAL_HTTPS",
    );
  }

  const hostname = new URL(service.endpoint_url).hostname.toLowerCase();
  const expectedToken =
    typeof service.metadata?.domain_verification_token === "string" &&
    service.metadata.domain_verification_token.startsWith("sentinel-verify=")
      ? service.metadata.domain_verification_token
      : buildDomainVerificationToken(workspace.id, hostname);

  const check = await verifyDomainOwnership({
    endpointUrl: service.endpoint_url,
    expectedToken,
  });

  const challenge = {
    host: hostname,
    token: expectedToken,
    dnsTxtHost: `_sentinel-verify.${hostname}`,
    wellKnownUrl: `https://${hostname}/.well-known/sentinel-verify.txt`,
  };

  if (!check.verified) {
    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      actor_id: user.id,
      actor_name: member.display_name,
      event_type: "DOMAIN_VERIFICATION_FAILED",
      summary: `Domain verification failed for ${service.name} (${hostname}).`,
      details: {
        service_id: service.id,
        host: hostname,
        reason: check.reason ?? "Token mismatch",
      },
    });

    return NextResponse.json(
      {
        ok: false,
        verified: false,
        code: "DOMAIN_VERIFICATION_FAILED",
        error: check.reason ?? "Domain ownership token not detected.",
        challenge,
      },
      { status: 422 },
    );
  }

  const verifiedAt = new Date().toISOString();
  const nextMeta = {
    ...(service.metadata ?? {}),
    domain_verified: true,
    domain_verification_host: hostname,
    domain_verification_token: expectedToken,
    domain_verification_method: check.method ?? "dns_txt",
    domain_verified_at: verifiedAt,
  };

  const { data: updatedRow, error: updateErr } = await supabase
    .from("monitored_services")
    .update({ metadata: nextMeta })
    .eq("id", service.id)
    .select("*")
    .single();

  if (updateErr || !updatedRow) {
    return safeErrorResponse(500, "Failed to save domain verification state.", "DB_ERROR");
  }

  const updatedService = updatedRow as MonitoredService;

  const probe = await probeAndIngestService({
    supabase,
    workspace,
    service: updatedService,
    appOrigin: req.nextUrl.origin,
    actorName: member.display_name,
  });

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: user.id,
    actor_name: member.display_name,
    event_type: "DOMAIN_OWNERSHIP_VERIFIED",
    summary: `Verified domain ownership for ${updatedService.name} (${hostname}) via ${check.method}. Live probe HTTP ${probe.httpStatus} (${probe.measuredLatencyMs}ms).`,
    details: {
      service_id: updatedService.id,
      host: hostname,
      method: check.method,
      http_status: probe.httpStatus,
    },
  });

  const { data: latest } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("id", updatedService.id)
    .single();

  return NextResponse.json({
    ok: true,
    verified: true,
    method: check.method,
    challenge,
    service: sanitizeServiceForClient((latest ?? updatedService) as MonitoredService),
    probe,
  });
}
