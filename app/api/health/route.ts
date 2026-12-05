import { NextRequest, NextResponse } from "next/server";
import { createAdminSupabaseClient } from "@/lib/supabase/server";

export async function GET(req: NextRequest) {
  const started = Date.now();
  const serviceParam = req.nextUrl.searchParams.get("service") ?? "api-gateway";

  let databaseHealthy = false;
  let databaseLatencyMs = 0;

  try {
    const admin = createAdminSupabaseClient();
    const dbStart = Date.now();
    const { error } = await admin.from("workspaces").select("id").limit(1);
    databaseLatencyMs = Date.now() - dbStart;
    databaseHealthy = !error;
  } catch {
    databaseHealthy = false;
  }

  const geminiConfigured = Boolean(process.env.GEMINI_API_KEY);
  const status = databaseHealthy ? "healthy" : "degraded";

  return NextResponse.json(
    {
      status,
      service: serviceParam,
      timestamp: new Date().toISOString(),
      latency_ms: Date.now() - started,
      checks: {
        database: {
          connected: databaseHealthy,
          latency_ms: databaseLatencyMs,
        },
        ai_provider: {
          configured: geminiConfigured,
          model: process.env.GEMINI_MODEL || "gemini-3.5-flash-lite",
        },
        adaption_evaluator: {
          configured: Boolean(process.env.ADAPTION_API_KEY?.trim()),
          model: process.env.ADAPTION_MODEL || "qwen3.8-27b",
        },
      },
    },
    { status: databaseHealthy ? 200 : 503 },
  );
}
