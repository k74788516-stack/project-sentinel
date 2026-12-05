import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { generateWorkspaceIngestKey } from "@/lib/sentinel/api-keys";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";

const CreateKeySchema = z.object({
  label: z.string().trim().min(2).max(48).default("Website Telemetry Key"),
});

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { data, error } = await session.supabase
    .from("workspace_api_keys")
    .select("id, label, key_prefix, last_used_at, created_at")
    .eq("workspace_id", session.workspace.id)
    .is("revoked_at", null)
    .order("created_at", { ascending: false });

  if (error) {
    return safeErrorResponse(500, "Failed to load API keys.", "DB_ERROR");
  }

  return NextResponse.json({ keys: data ?? [] });
}

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator role required.", "FORBIDDEN");
  }

  let body: unknown = {};
  try {
    body = await req.json();
  } catch {
    body = {};
  }
  const parsed = CreateKeySchema.safeParse(body);
  const label = parsed.success ? parsed.data.label : "Website Telemetry Key";

  const { rawKey, keyPrefix, keyHash } = generateWorkspaceIngestKey();

  const { data: created, error } = await session.supabase
    .from("workspace_api_keys")
    .insert({
      workspace_id: session.workspace.id,
      label,
      key_prefix: keyPrefix,
      key_hash: keyHash,
      created_by: session.user.id,
    })
    .select("id, label, key_prefix, created_at")
    .single();

  if (error || !created) {
    return safeErrorResponse(500, "Failed to create workspace API key.", "DB_ERROR");
  }

  await session.supabase.from("audit_logs").insert({
    workspace_id: session.workspace.id,
    actor_id: session.member.user_id,
    actor_name: session.member.display_name,
    event_type: "INGEST_KEY_CREATED",
    summary: `Generated workspace ingest API key "${label}" (${keyPrefix}…).`,
    details: { key_id: created.id, key_prefix: keyPrefix },
  });

  return NextResponse.json({
    ok: true,
    key: {
      ...created,
      rawKey,
    },
  });
}

export async function DELETE(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator role required.", "FORBIDDEN");
  }

  const keyId = req.nextUrl.searchParams.get("id") ?? "";
  if (!isValidUuid(keyId)) {
    return safeErrorResponse(400, "Invalid API key id.", "VALIDATION_ERROR");
  }

  const { error } = await session.supabase
    .from("workspace_api_keys")
    .update({ revoked_at: new Date().toISOString() })
    .eq("workspace_id", session.workspace.id)
    .eq("id", keyId);

  if (error) {
    return safeErrorResponse(500, "Failed to revoke API key.", "DB_ERROR");
  }

  return NextResponse.json({ ok: true });
}
