import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import {
  executeLiveHttpStressWaves,
  type StressPresetId,
} from "@/lib/sentinel/stress-test";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { loadIncidentBundle } from "@/lib/sentinel/incident-loader";
import { investigateIncidentWithGemini } from "@/lib/sentinel/ai-investigator";
import {
  evaluateBundleWithAdaption,
  isAdaptionConfigured,
} from "@/lib/sentinel/adaption-evaluator";
import { ACTION_REGISTRY, validateActionAllowlist } from "@/lib/sentinel/remediation-registry";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type { IncidentAiRawReport, MonitoredService } from "@/lib/sentinel/types";

export const maxDuration = 60;

const StressTestRequestSchema = z.object({
  serviceSlug: z.string().trim().min(1).max(80).optional(),
  preset: z.enum(["light", "medium", "heavy"]).default("medium"),
  grafanaStackId: z.string().trim().max(32).optional().or(z.literal("")),
  strictLatencyThresholdMs: z.number().int().min(150).max(5000).optional(),
  autoInvestigateNow: z.boolean().optional().default(true),
});

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(
      403,
      "Operator privileges required to run live stress tests.",
      "FORBIDDEN",
    );
  }

  const rl = await checkDistributedRateLimit(`stress:${session.user.id}`, 10, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(
      429,
      "Stress test rate limit exceeded. Wait a moment before running again.",
      "RATE_LIMITED",
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = StressTestRequestSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      parsed.error.issues.map((i) => i.message).join("; "),
      "VALIDATION_ERROR",
    );
  }

  const { supabase, workspace, member, user } = session;
  const { data: services } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("workspace_id", workspace.id)
    .order("name", { ascending: true });

  const serviceList = (services ?? []) as MonitoredService[];
  const httpsServices = serviceList.filter((s) =>
    s.endpoint_url?.startsWith("https://"),
  );
  const verifiedHttpsServices = httpsServices.filter(
    (s) => s.metadata?.domain_verified === true,
  );
  const baselineHealthServices = serviceList.filter((s) =>
    s.endpoint_url?.startsWith("/api/health"),
  );

  const requestedTarget = parsed.data.serviceSlug
    ? serviceList.find((s) => s.slug === parsed.data.serviceSlug)
    : undefined;

  if (requestedTarget?.endpoint_url?.startsWith("https://") && requestedTarget.metadata?.domain_verified !== true) {
    return safeErrorResponse(
      403,
      `Domain ownership verification is required before running load tests against "${requestedTarget.name}". Complete DNS TXT or /.well-known/sentinel-verify.txt verification in Services first.`,
      "DOMAIN_UNVERIFIED",
    );
  }

  const eligibleTargets = [...verifiedHttpsServices, ...baselineHealthServices];
  if (eligibleTargets.length === 0) {
    if (httpsServices.length > 0) {
      return safeErrorResponse(
        403,
        "None of your registered HTTPS domains have completed ownership verification yet. Verify domain ownership in Services before running external stress tests.",
        "DOMAIN_UNVERIFIED",
      );
    }
    return safeErrorResponse(
      400,
      "No testable HTTPS website or baseline /api/health service exists in this workspace yet.",
      "NO_LIVE_TARGET",
    );
  }

  const targetService =
    requestedTarget &&
    ((requestedTarget.endpoint_url?.startsWith("https://") &&
      requestedTarget.metadata?.domain_verified === true) ||
      requestedTarget.endpoint_url?.startsWith("/api/health"))
      ? requestedTarget
      : eligibleTargets[0];

  let summary;
  try {
    summary = await executeLiveHttpStressWaves({
      service: targetService,
      preset: parsed.data.preset as StressPresetId,
      grafanaStackId: parsed.data.grafanaStackId || undefined,
      appOrigin: req.nextUrl.origin,
      internalCookieHeader: req.headers.get("cookie") || undefined,
    });
  } catch (err) {
    return safeErrorResponse(
      400,
      err instanceof Error ? err.message : "Live stress test failed.",
      "STRESS_TEST_ERROR",
    );
  }

  // Re-fetch service to capture any runtime telemetry pushed by the target backend during load waves
  const { data: latestRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("id", targetService.id)
    .maybeSingle();
  const latestService = (latestRow as MonitoredService | null) ?? targetService;

  const isExternalOnly =
    latestService.telemetry_mode === "external_probe" &&
    !latestService.metadata?.runtime_telemetry;

  const evalThresholdMs =
    parsed.data.strictLatencyThresholdMs ?? workspace.latency_warning_threshold_ms;
  const evalWorkspace =
    parsed.data.strictLatencyThresholdMs !== undefined
      ? { ...workspace, latency_warning_threshold_ms: parsed.data.strictLatencyThresholdMs }
      : workspace;

  // Record authentic wave logs BEFORE ingestion so AI RCA sees real observed HTTP codes & timings
  const nowMs = Date.now();
  await supabase.from("log_entries").insert(
    summary.waves.map((w, idx) => ({
      workspace_id: workspace.id,
      service_id: targetService.id,
      level:
        w.errorRatePct >= 20
          ? "ERROR"
          : w.errorRatePct > 0 || w.p95LatencyMs >= evalThresholdMs
            ? "WARN"
            : "INFO",
      message: `[Live Stress Wave ${w.wave}/${summary.waves.length}] ${w.requestsSent} concurrent HTTPS requests -> p95=${w.p95LatencyMs}ms, avg=${w.avgLatencyMs}ms, err=${w.errorRatePct}%, RPS=${w.throughputRps}, codes=${JSON.stringify(w.statusBreakdown)}`,
      request_id: `stress-${nowMs.toString(36)}-w${w.wave}`,
      trace_id: `tr-stress-${summary.preset}-${nowMs.toString(36)}`,
      metadata: {
        real_stress_test: true,
        preset: summary.preset,
        target_url: summary.targetUrl,
        wave: w,
      },
      logged_at: new Date(
        nowMs - (summary.waves.length - 1 - idx) * 2000,
      ).toISOString(),
    })),
  );

  const telemetrySamples = summary.waves.map((w, idx) => {
    const waveStatus =
      w.errorRatePct >= 50
        ? ("unhealthy" as const)
        : w.errorRatePct >= workspace.error_rate_warning_threshold ||
            w.p95LatencyMs >= evalThresholdMs
          ? ("degraded" as const)
          : ("healthy" as const);
    return {
      latency_ms: w.p95LatencyMs,
      cpu_pct:
        w.observedCpuPct !== null
          ? w.observedCpuPct
          : isExternalOnly
            ? null
            : latestService.cpu_pct === null
              ? null
              : Number(latestService.cpu_pct),
      memory_pct:
        w.observedMemoryPct !== null
          ? w.observedMemoryPct
          : isExternalOnly
            ? null
            : latestService.memory_pct === null
              ? null
              : Number(latestService.memory_pct),
      error_rate_pct: w.errorRatePct,
      throughput_rps: w.throughputRps,
      service_status: waveStatus,
      http_status: w.okCount > 0 ? 200 : 503,
      recorded_at: new Date(
        nowMs - (summary.waves.length - 1 - idx) * 2500,
      ).toISOString(),
      source: "probe" as const,
    };
  });

  const ingestResult = await ingestServiceTelemetry({
    supabase,
    workspace: evalWorkspace,
    service: latestService,
    samples: telemetrySamples,
    actorName: `${member.display_name} (Live Stress Engine)`,
    allowNewAfterFailed: true,
  });

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: ingestResult.incident?.incidentId ?? null,
    actor_id: user.id,
    actor_name: member.display_name,
    event_type: "LIVE_STRESS_TEST_EXECUTED",
    summary: `Executed ${summary.totalRequests} live HTTPS requests (${summary.preset}) on ${targetService.name}: p95=${summary.overallP95LatencyMs}ms, err=${summary.overallErrorRatePct}%, peak=${summary.peakRps} RPS.${ingestResult.incident ? ` Triggered real incident ${ingestResult.incident.incidentCode}.` : " Target stayed within SLO."}`,
    details: {
      target_url: summary.targetUrl,
      preset: summary.preset,
      total_requests: summary.totalRequests,
      p95_latency_ms: summary.overallP95LatencyMs,
      error_rate_pct: summary.overallErrorRatePct,
      peak_rps: summary.peakRps,
      grafana_k6_triggered: summary.grafanaK6.triggered,
      incident_code: ingestResult.incident?.incidentCode ?? null,
    },
  });

  // Automatically trigger Gemini AI Investigation + Adaption Judge if stress caused a real incident
  let aiDiagnosis: {
    model: string;
    rootCause: string;
    recommendedAction: string;
    strategyTitle: string | null;
    adaptionVerdict: string | null;
    adaptionScore: number | null;
  } | null = null;

  if (ingestResult.incident && parsed.data.autoInvestigateNow) {
    const bundle = await loadIncidentBundle(
      supabase,
      workspace.id,
      ingestResult.incident.incidentId,
    );
    if (bundle && bundle.incident.ai_status === "pending") {
      try {
        const dependencies = bundle.affectedServices
          .filter((a) => a.relationship !== "primary_affected")
          .map((a) => `${a.service.name} (${a.relationship})`);

        const investigation = await investigateIncidentWithGemini({
          incidentCode: bundle.incident.incident_code,
          incidentTitle: bundle.incident.title,
          incidentSummary: bundle.incident.summary,
          severity: bundle.incident.severity,
          service: bundle.service,
          dependencies,
          metrics: [...bundle.metrics].reverse(),
          logs: bundle.logs,
          evidence: bundle.evidence,
          historicalKb: bundle.historicalKb,
        });

        let chosenActionId = investigation.report.recommended_action.action_id;
        if (!validateActionAllowlist(chosenActionId, bundle.service).valid) {
          chosenActionId = "restart_service";
        }
        const spec = ACTION_REGISTRY[chosenActionId];

        const adaptionEval = isAdaptionConfigured()
          ? await evaluateBundleWithAdaption({
              bundle,
              investigation: investigation.report,
              primaryModel: investigation.model,
            }).catch(() => null)
          : null;

        const rawReport: IncidentAiRawReport = adaptionEval
          ? { ...investigation.report, adaption_evaluation: adaptionEval }
          : investigation.report;

        await supabase
          .from("incidents")
          .update({
            status: "AWAITING_APPROVAL",
            ai_root_cause: investigation.report.likely_root_cause,
            ai_confidence: investigation.report.confidence,
            ai_alternative_causes: investigation.report.alternative_causes,
            ai_verification_plan: investigation.report.verification_plan,
            ai_raw_report: rawReport,
            ai_model: investigation.model,
            ai_status: investigation.status,
          })
          .eq("id", bundle.incident.id);

        await supabase.from("remediation_runs").insert({
          workspace_id: workspace.id,
          incident_id: bundle.incident.id,
          service_id: bundle.service.id,
          action_id: chosenActionId,
          reason: investigation.report.recommended_action.reason,
          expected_result: investigation.report.recommended_action.expected_result,
          risk_level: spec.risk_level,
          idempotency_key: `stress-rca-${bundle.incident.id}-${Date.now()}`,
          approval_status: "pending",
          execution_status: "pending",
          verification_status: "pending",
          created_by: `Sentinel Stress RCA (${investigation.model})`,
        });

        aiDiagnosis = {
          model: investigation.model,
          rootCause: investigation.report.likely_root_cause,
          recommendedAction: chosenActionId,
          strategyTitle:
            investigation.report.smart_remediation_strategy?.strategy_title ?? null,
          adaptionVerdict: adaptionEval?.verdict ?? null,
          adaptionScore: adaptionEval?.overall_score ?? null,
        };
      } catch {
        // Non-blocking: stress incident still remains tracked cleanly for operator/Auto-Heal
      }
    }
  }

  return NextResponse.json({
    ok: true,
    summary,
    incident: ingestResult.incident,
    aiDiagnosis,
    strictThresholdUsedMs: evalThresholdMs,
  });
}
