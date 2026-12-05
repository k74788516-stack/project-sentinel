import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  createAdminSupabaseClient,
  createUserSupabaseClient,
  getWorkspaceSession,
} from "@/lib/supabase/server";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

const AuthRequestSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("signin"),
    email: z.string().email(),
    password: z.string().min(6).max(128),
  }),
  z.object({
    mode: z.literal("signup"),
    email: z.string().email(),
    password: z.string().min(8).max(128),
    displayName: z.string().trim().min(2).max(48),
    workspaceName: z.string().trim().min(2).max(48).optional(),
    includeSampleData: z.boolean().optional().default(false),
  }),
  z.object({
    mode: z.literal("operator_sso"),
  }),
  z.object({
    mode: z.literal("demo_viewer"),
  }),
  z.object({
    mode: z.literal("signout"),
  }),
]);

export async function GET() {
  const session = await getWorkspaceSession();
  if (!session) {
    return NextResponse.json({ authenticated: false }, { status: 200 });
  }
  return NextResponse.json({
    authenticated: true,
    user: {
      id: session.user.id,
      email: session.member.email,
      displayName: session.member.display_name,
      role: session.member.role,
    },
    workspace: session.workspace,
  });
}

export async function POST(req: NextRequest) {
  const clientIp = req.headers.get("x-forwarded-for") ?? "local";
  const rl = await checkDistributedRateLimit(`auth:${clientIp}`, 25, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Too many authentication requests.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = AuthRequestSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      parsed.error.issues.map((i) => i.message).join("; "),
      "VALIDATION_ERROR",
    );
  }

  const supabase = await createUserSupabaseClient();
  const data = parsed.data;

  if (data.mode === "signout") {
    await supabase.auth.signOut();
    return NextResponse.json({ ok: true, authenticated: false });
  }

  if (data.mode === "operator_sso") {
    return safeErrorResponse(
      403,
      "Unauthenticated 1-click administrator SSO has been disabled. Authenticate with your operator email/password or launch the isolated Read-Only Demo Sandbox.",
      "OPERATOR_SSO_DISABLED",
    );
  }

  if (data.mode === "demo_viewer") {
    const demoEmail = process.env.SENTINEL_DEMO_EMAIL?.trim();
    const demoPassword = process.env.SENTINEL_DEMO_PASSWORD?.trim();
    if (!demoEmail || !demoPassword) {
      return safeErrorResponse(
        503,
        "Read-only Demo Sandbox credentials are not configured on the server.",
        "DEMO_UNCONFIGURED",
      );
    }

    const { error } = await supabase.auth.signInWithPassword({
      email: demoEmail,
      password: demoPassword,
    });
    if (error) {
      return safeErrorResponse(401, "Demo Sandbox authentication failed.", "AUTH_FAILED");
    }

    const session = await getWorkspaceSession();
    // Defense-in-depth: guarantee isolated demo mode NEVER grants admin/sre/operator privileges
    if (!session || session.member.role !== "viewer" || session.canOperate) {
      await supabase.auth.signOut();
      return safeErrorResponse(
        403,
        "Demo Sandbox isolation guard blocked elevated role session.",
        "DEMO_PRIVILEGE_BLOCKED",
      );
    }

    return NextResponse.json({
      ok: true,
      authenticated: true,
      demoMode: true,
      user: {
        id: session.user.id,
        email: session.member.email,
        displayName: session.member.display_name,
        role: session.member.role,
      },
      workspace: session.workspace,
    });
  }

  if (data.mode === "signin") {
    const { error } = await supabase.auth.signInWithPassword({
      email: data.email,
      password: data.password,
    });
    if (error) {
      return safeErrorResponse(401, "Invalid email or password.", "AUTH_FAILED");
    }
    const session = await getWorkspaceSession();
    if (!session) {
      return safeErrorResponse(
        403,
        "Authenticated user does not belong to an active Sentinel workspace.",
        "NO_WORKSPACE",
      );
    }
    return NextResponse.json({
      ok: true,
      authenticated: true,
      user: {
        id: session.user.id,
        email: session.member.email,
        displayName: session.member.display_name,
        role: session.member.role,
      },
      workspace: session.workspace,
    });
  }

  // Signup: create confirmed user via Admin API so operators immediately get an isolated RLS workspace
  try {
    const admin = createAdminSupabaseClient();
    const { data: createdUser, error: createErr } =
      await admin.auth.admin.createUser({
        email: data.email,
        password: data.password,
        email_confirm: true,
        user_metadata: { display_name: data.displayName },
      });

    if (createErr || !createdUser.user) {
      return safeErrorResponse(
        400,
        createErr?.message || "Could not create operator account.",
        "SIGNUP_FAILED",
      );
    }

    const wsSlug = `ws-${createdUser.user.id.slice(0, 8)}`;
    const wsName = data.workspaceName || `${data.displayName.split(" ")[0]}'s Operations`;
    const { data: ws, error: wsErr } = await admin
      .from("workspaces")
      .insert({
        slug: wsSlug,
        name: wsName,
        environment: "production",
      })
      .select("id")
      .single();

    if (wsErr || !ws) {
      return safeErrorResponse(500, "Failed to provision workspace.", "WORKSPACE_PROVISION_FAILED");
    }

    await admin.from("workspace_members").insert({
      workspace_id: ws.id,
      user_id: createdUser.user.id,
      email: data.email,
      display_name: data.displayName,
      role: "admin",
    });

    if (data.includeSampleData) {
      await admin.rpc("seed_workspace_baseline", {
        p_workspace_id: ws.id,
        p_operator_name: data.displayName,
      });
    } else {
      await admin.from("audit_logs").insert({
        workspace_id: ws.id,
        actor_id: createdUser.user.id,
        actor_name: data.displayName,
        event_type: "WORKSPACE_CREATED",
        summary: `Created isolated production workspace "${wsName}" (ready for live website onboarding).`,
        details: { workspace_slug: wsSlug },
      });
    }

    // Establish cookie-backed SSR session for the new operator
    await supabase.auth.signInWithPassword({
      email: data.email,
      password: data.password,
    });

    const session = await getWorkspaceSession(String(ws.id));
    return NextResponse.json({
      ok: true,
      authenticated: true,
      user: session
        ? {
            id: session.user.id,
            email: session.member.email,
            displayName: session.member.display_name,
            role: session.member.role,
          }
        : null,
      workspace: session?.workspace ?? null,
    });
  } catch (err) {
    return safeErrorResponse(
      500,
      err instanceof Error ? err.message : "Signup failed.",
      "SIGNUP_ERROR",
    );
  }
}
