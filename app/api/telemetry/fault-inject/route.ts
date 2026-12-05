import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  FAULT_SCENARIOS,
  FaultScenarioIdSchema,
} from "@/lib/sentinel/fault-scenarios";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { MonitoredService } from "@/lib/sentinel/types";

const FaultInjectSchema = z.object({
  scenarioId: FaultScenarioIdSchema,
  serviceSlug: z.string().trim().min(1).max(80).optional(),
  persistentFault: z.boolean().optional().default(false),
});

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator role required for fault injection.", "FORBIDDEN");
  }

  const rl = await checkDistributedRateLimit(`fault:${session.user.id}`, 30, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Fault injection rate limit exceeded.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = FaultInjectSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(400, "Invalid fault scenario parameters.", "VALIDATION_ERROR");
  }

  const scenario = FAULT_SCENARIOS[parsed.data.scenarioId];
  const targetSlug = parsed.data.serviceSlug || scenario.defaultServiceSlug;
  const { supabase, workspace, member } = session;

  const { data: serviceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("slug", targetSlug)
    .maybeSingle();

  if (!serviceRow) {
    return safeErrorResponse(404, "Target service not found in workspace.", "NOT_FOUND");
  }

  const service = serviceRow as MonitoredService;

  if (parsed.data.persistentFault) {
    const bumpedVersion =
      service.active_version === "v4.1.0" ? "v4.1.2-canary" : `${service.active_version}-rc1`;
    await supabase
      .from("monitored_services")
      .update({
        previous_stable_version: service.active_version,
        active_version: bumpedVersion,
        metadata: {
          ...service.metadata,
          persistent_fault: true,
        },
      })
      .eq("id", service.id);

    service.previous_stable_version = service.active_version;
    service.active_version = bumpedVersion;
    service.metadata = { ...service.metadata, persistent_fault: true };
  }

  // Record structured error logs matching the fault signature BEFORE telemetry evaluation
  const now = Date.now();
  await supabase.from("log_entries").insert([
    {
      workspace_id: workspace.id,
      service_id: service.id,
      level: scenario.logLevel,
      message: scenario.logMessage(service.name, service.active_version),
      request_id: `req-${now.toString(36)}-a`,
      trace_id: `tr-${scenario.id}-${now.toString(36)}`,
      metadata: {
        scenario: scenario.id,
        persistent_fault: parsed.data.persistentFault,
      },
      logged_at: new Date(now - 10_000).toISOString(),
    },
    {
      workspace_id: workspace.id,
      service_id: service.id,
      level: "WARN",
      message: `${service.name}: Consecutive SLO deviation observed during resilience test (${scenario.label})`,
      request_id: `req-${now.toString(36)}-b`,
      trace_id: `tr-${scenario.id}-${now.toString(36)}`,
      metadata: { scenario: scenario.id },
      logged_at: new Date(now).toISOString(),
    },
  ]);

  // Build a clear 3-step rising ramp across 20s so Live Performance charts climb sharply
  const firstSample = scenario.samples[0];
  const lastSample = scenario.samples[scenario.samples.length - 1];
  const rampSample = {
    latency_ms: Math.round((firstSample.latency_ms + lastSample.latency_ms) / 2),
    cpu_pct: Math.round((firstSample.cpu_pct + lastSample.cpu_pct) / 2),
    memory_pct: Math.round((firstSample.memory_pct + lastSample.memory_pct) / 2),
    error_rate_pct: Number(
      ((firstSample.error_rate_pct + lastSample.error_rate_pct) / 2).toFixed(2),
    ),
    throughput_rps: Math.round((firstSample.throughput_rps + lastSample.throughput_rps) / 2),
    service_status: lastSample.service_status,
  };
  const timelineSamples = [
    { ...firstSample, recorded_at: new Date(now - 20_000).toISOString(), source: "fault_injection" as const },
    { ...rampSample, recorded_at: new Date(now - 10_000).toISOString(), source: "fault_injection" as const },
    { ...lastSample, recorded_at: new Date(now).toISOString(), source: "fault_injection" as const },
  ];

  const result = await ingestServiceTelemetry({
    supabase,
    workspace,
    service,
    samples: timelineSamples,
    actorName: `${member.display_name} (Chaos Engine)`,
    allowNewAfterFailed: true,
  });

  return NextResponse.json({
    ok: true,
    scenario: scenario.id,
    serviceName: service.name,
    ...result,
  });
}
