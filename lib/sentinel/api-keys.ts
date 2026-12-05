import crypto from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { WorkspaceConfig } from "./types";

export function hashIngestKey(rawKey: string): string {
  return crypto.createHash("sha256").update(rawKey).digest("hex");
}

export function generateWorkspaceIngestKey(): {
  rawKey: string;
  keyPrefix: string;
  keyHash: string;
} {
  const randomPart = crypto.randomBytes(24).toString("hex");
  const rawKey = `snt_live_${randomPart}`;
  const keyPrefix = rawKey.slice(0, 16);
  const keyHash = hashIngestKey(rawKey);
  return { rawKey, keyPrefix, keyHash };
}

export async function resolveWorkspaceByIngestToken(
  adminSupabase: SupabaseClient,
  rawToken: string,
  fallbackWorkspaceSlug?: string,
): Promise<{ workspace: WorkspaceConfig; keyLabel: string } | null> {
  const trimmed = rawToken.trim();
  if (!trimmed) return null;

  // 1. Check per-workspace SHA-256 hashed key
  const keyHash = hashIngestKey(trimmed);
  const { data: keyRow } = await adminSupabase
    .from("workspace_api_keys")
    .select("id, workspace_id, label, revoked_at")
    .eq("key_hash", keyHash)
    .is("revoked_at", null)
    .maybeSingle();

  if (keyRow) {
    const { data: ws } = await adminSupabase
      .from("workspaces")
      .select("*")
      .eq("id", keyRow.workspace_id)
      .maybeSingle();

    if (ws) {
      await adminSupabase
        .from("workspace_api_keys")
        .update({ last_used_at: new Date().toISOString() })
        .eq("id", keyRow.id);

      return {
        workspace: ws as WorkspaceConfig,
        keyLabel: `API Key (${keyRow.label})`,
      };
    }
  }

  // 2. Check server-level ingest token if configured
  const globalToken = process.env.SENTINEL_INGEST_TOKEN;
  if (globalToken && trimmed === globalToken) {
    const slug = fallbackWorkspaceSlug || "platform-ops";
    const { data: ws } = await adminSupabase
      .from("workspaces")
      .select("*")
      .eq("slug", slug)
      .maybeSingle();

    if (ws) {
      return {
        workspace: ws as WorkspaceConfig,
        keyLabel: "Global Telemetry Token",
      };
    }
  }

  return null;
}
