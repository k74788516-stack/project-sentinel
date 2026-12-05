import { createServerClient } from "@supabase/ssr";
import { createClient, type SupabaseClient, type User } from "@supabase/supabase-js";
import { cookies } from "next/headers";
import type { WorkspaceConfig } from "@/lib/sentinel/types";

function getSupabasePublicConfig() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
  if (!url || !key) {
    throw new Error("Supabase public environment configuration is incomplete.");
  }
  return { url, key };
}

export async function createUserSupabaseClient(): Promise<SupabaseClient> {
  const { url, key } = getSupabasePublicConfig();
  const cookieStore = await cookies();

  return createServerClient(url, key, {
    cookies: {
      getAll() {
        return cookieStore.getAll();
      },
      setAll(cookiesToSet) {
        try {
          cookiesToSet.forEach(({ name, value, options }) => {
            cookieStore.set(name, value, options);
          });
        } catch {
          // Called from a Server Component where setting cookies is not permitted
        }
      },
    },
  });
}

export function createAdminSupabaseClient(): SupabaseClient {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const secretKey = process.env.SUPABASE_SECRET_KEY;
  if (!url || !secretKey) {
    throw new Error("Server-side SUPABASE_SECRET_KEY is not configured.");
  }
  return createClient(url, secretKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });
}

export interface WorkspaceSessionContext {
  supabase: SupabaseClient;
  user: User;
  workspace: WorkspaceConfig;
  member: {
    id: string;
    workspace_id: string;
    user_id: string;
    email: string;
    display_name: string;
    role: "admin" | "sre" | "operator" | "viewer";
  };
  canOperate: boolean;
}

export async function getWorkspaceSession(
  preferredWorkspaceId?: string | null,
): Promise<WorkspaceSessionContext | null> {
  const supabase = await createUserSupabaseClient();
  const {
    data: { user },
    error: userError,
  } = await supabase.auth.getUser();

  if (userError || !user) {
    return null;
  }

  let memberQuery = supabase
    .from("workspace_members")
    .select("id, workspace_id, user_id, email, display_name, role")
    .eq("user_id", user.id);

  if (preferredWorkspaceId) {
    memberQuery = memberQuery.eq("workspace_id", preferredWorkspaceId);
  }

  const { data: members, error: memberError } = await memberQuery.limit(1);
  if (memberError || !members?.length) {
    return null;
  }

  const member = members[0] as WorkspaceSessionContext["member"];
  const { data: workspace, error: wsError } = await supabase
    .from("workspaces")
    .select(
      "id, slug, name, environment, cpu_warning_threshold, memory_warning_threshold, latency_warning_threshold_ms, error_rate_warning_threshold, auto_investigate, auto_probe_enabled, autonomous_self_heal",
    )
    .eq("id", member.workspace_id)
    .single();

  if (wsError || !workspace) {
    return null;
  }

  return {
    supabase,
    user,
    workspace: workspace as WorkspaceConfig,
    member,
    canOperate: ["admin", "sre", "operator"].includes(member.role),
  };
}
