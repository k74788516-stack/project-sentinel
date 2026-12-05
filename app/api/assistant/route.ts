import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { askServerAssistant } from "@/lib/sentinel/ai-investigator";
import { ADAPTION_ALLOWED_MODELS } from "@/lib/sentinel/adaption-evaluator";
import { sanitizeServiceForClient } from "@/lib/sentinel/cloud-control";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type {
  IncidentRecord,
  KnowledgeBaseEntry,
  LogEntry,
  MonitoredService,
  ServiceDependency,
} from "@/lib/sentinel/types";

export const maxDuration = 60;

const ServerChatSchema = z.object({
  question: z.string().trim().min(1).max(700),
  model: z.enum(ADAPTION_ALLOWED_MODELS).optional(),
  history: z
    .array(
      z.object({
        role: z.enum(["user", "assistant"]),
        text: z.string().max(800),
      }),
    )
    .max(8)
    .optional(),
});

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const rl = await checkDistributedRateLimit(`server-chat:${session.user.id}`, 35, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Chat rate limit exceeded. Wait a few seconds.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = ServerChatSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(400, "Enter a question between 1 and 700 characters.", "VALIDATION_ERROR");
  }

  const { supabase, workspace } = session;

  const [
    { data: svcRows },
    { data: depRows },
    { data: incRows },
    { data: logRows },
    { data: kbRows },
  ] = await Promise.all([
    supabase
      .from("monitored_services")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("name", { ascending: true }),
    supabase
      .from("service_dependencies")
      .select("*")
      .eq("workspace_id", workspace.id),
    supabase
      .from("incidents")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("detected_at", { ascending: false })
      .limit(10),
    supabase
      .from("log_entries")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("logged_at", { ascending: false })
      .limit(12),
    supabase
      .from("knowledge_base_entries")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(6),
  ]);

  const services = ((svcRows ?? []) as MonitoredService[]).map(sanitizeServiceForClient);
  const serviceNameMap = new Map(services.map((s) => [s.id, s.name]));
  const dependencies = (depRows ?? []) as ServiceDependency[];
  const incidents = (incRows ?? []) as IncidentRecord[];
  const logs = (logRows ?? []) as LogEntry[];
  const kbEntries = (kbRows ?? []) as KnowledgeBaseEntry[];

  const reply = await askServerAssistant({
    question: parsed.data.question,
    preferredModel: parsed.data.model,
    ctx: {
      workspaceName: workspace.name,
      environment: workspace.environment,
      autonomousSelfHeal: workspace.autonomous_self_heal !== false,
      thresholds: {
        cpuWarningPct: workspace.cpu_warning_threshold,
        memoryWarningPct: workspace.memory_warning_threshold,
        latencyWarningMs: workspace.latency_warning_threshold_ms,
        errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
      },
      services: services.map((s) => ({
        name: s.name,
        tier: s.tier,
        status: s.status,
        endpointUrl: s.endpoint_url,
        latencyMs: Number(s.latency_ms),
        cpuPct: Number(s.cpu_pct),
        memoryPct: Number(s.memory_pct),
        errorRatePct: Number(s.error_rate_pct),
        availability: Number(s.availability),
        activeVersion: s.active_version,
        telemetryMode: s.telemetry_mode ?? "seed",
      })),
      topologyPaths: dependencies.map((d) => ({
        source: serviceNameMap.get(d.source_service_id) ?? d.source_service_id,
        target: serviceNameMap.get(d.target_service_id) ?? d.target_service_id,
        type: d.dependency_type,
        criticality: d.criticality,
      })),
      incidents: incidents.map((i) => ({
        code: i.incident_code,
        service: serviceNameMap.get(i.service_id) ?? "Service",
        title: i.title,
        severity: i.severity,
        status: i.status,
        mttrSeconds: i.mttr_seconds,
        rootCause: i.ai_root_cause,
        detectedAt: i.detected_at,
      })),
      recentLogs: logs.map((l) => ({
        level: l.level,
        service: serviceNameMap.get(l.service_id) ?? "Service",
        message: l.message,
        loggedAt: l.logged_at,
      })),
      kbEntries: kbEntries.map((k) => ({
        service: k.service_name,
        pattern: k.problem_pattern,
        action: k.remediation_action,
        seconds: k.resolution_seconds,
      })),
      historyMessages: parsed.data.history,
    },
  });

  return NextResponse.json({
    ok: true,
    answer: reply.answer,
    model: reply.model,
    status: reply.status,
  });
}
