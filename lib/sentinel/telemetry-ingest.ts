import type { SupabaseClient } from "@supabase/supabase-js";
import {
  evaluateSampleAnomalies,
  type AnomalyThresholds,
  type TelemetrySampleInput,
} from "./anomaly-engine";
import { correlateAndCreateIncident } from "./correlation-engine";
import type { MonitoredService, WorkspaceConfig } from "./types";

export interface IngestSamplePayload extends TelemetrySampleInput {
  recorded_at?: string;
  source?: "probe" | "telemetry_api" | "fault_injection" | "verification";
  http_status?: number;
  mark_runtime_telemetry?: boolean;
}

export async function ingestServiceTelemetry(params: {
  supabase: SupabaseClient;
  workspace: WorkspaceConfig;
  service: MonitoredService;
  samples: IngestSamplePayload[];
  actorName?: string;
  allowNewAfterFailed?: boolean;
}) {
  const {
    supabase,
    workspace,
    service,
    samples,
    actorName,
    allowNewAfterFailed = false,
  } = params;

  const thresholds: AnomalyThresholds = {
    cpuWarningPct: workspace.cpu_warning_threshold,
    memoryWarningPct: workspace.memory_warning_threshold,
    latencyWarningMs: workspace.latency_warning_threshold_ms,
    errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
  };

  // Load trailing 24-hour samples (bounded) for rolling baseline statistics & accurate SLA availability
  const since24h = new Date(Date.now() - 24 * 3600_000).toISOString();
  const { data: historyRows } = await supabase
    .from("metric_samples")
    .select("latency_ms, cpu_pct, memory_pct, error_rate_pct, throughput_rps, is_anomalous")
    .eq("workspace_id", workspace.id)
    .eq("service_id", service.id)
    .gte("recorded_at", since24h)
    .order("recorded_at", { ascending: false })
    .limit(200);

  const historyChronological = [...(historyRows ?? [])].reverse();
  const baselineWindow: TelemetrySampleInput[] = historyChronological
    .slice(-25)
    .map((r) => ({
      latency_ms: Number(r.latency_ms),
      cpu_pct: r.cpu_pct === null || r.cpu_pct === undefined ? null : Number(r.cpu_pct),
      memory_pct: r.memory_pct === null || r.memory_pct === undefined ? null : Number(r.memory_pct),
      error_rate_pct: Number(r.error_rate_pct),
      throughput_rps: Number(r.throughput_rps),
    }));

  let consecutiveAnomalies = 0;
  for (let i = historyChronological.length - 1; i >= 0; i--) {
    if (historyChronological[i].is_anomalous) {
      consecutiveAnomalies += 1;
    } else {
      break;
    }
  }

  // Success-weighted availability: failed/error percentages and outage states deduct proportionally across samples
  let availabilitySum = historyChronological.reduce((acc, r) => {
    const err = Number(r.error_rate_pct ?? 0);
    const sampleSuccess = err >= 90 ? 0 : Math.max(0, 100 - err);
    return acc + sampleSuccess;
  }, 0);
  let totalSampleCount = historyChronological.length;

  let latestResult = null;
  let lastCorrelatedIncident: {
    incidentId: string;
    incidentCode: string;
    created: boolean;
    alertsCreated: number;
  } | null = null;
  let insertedCount = 0;

  for (const item of samples) {
    const evaluation = evaluateSampleAnomalies({
      serviceName: service.name,
      sample: item,
      recentBaseline: baselineWindow,
      recentConsecutiveAnomalies: consecutiveAnomalies,
      thresholds,
      consecutiveRequired: 2,
    });

    consecutiveAnomalies = evaluation.isAnomalous ? consecutiveAnomalies + 1 : 0;
    totalSampleCount += 1;
    const itemSuccess =
      item.service_status === "unhealthy"
        ? 0
        : Math.max(0, 100 - Number(item.error_rate_pct ?? 0));
    availabilitySum += itemSuccess;

    baselineWindow.push(item);
    if (baselineWindow.length > 25) {
      baselineWindow.shift();
    }

    const recordedAt = item.recorded_at ?? new Date().toISOString();
    const { data: insertedMetric, error: metricErr } = await supabase
      .from("metric_samples")
      .insert({
        workspace_id: workspace.id,
        service_id: service.id,
        recorded_at: recordedAt,
        latency_ms: item.latency_ms,
        cpu_pct: item.cpu_pct,
        memory_pct: item.memory_pct,
        error_rate_pct: item.error_rate_pct,
        throughput_rps: item.throughput_rps,
        is_anomalous: evaluation.isAnomalous,
        anomaly_score: evaluation.anomalyScore,
        source: item.source ?? "telemetry_api",
      })
      .select("id")
      .single();

    if (metricErr) {
      throw new Error(`Failed to persist metric sample: ${metricErr.message}`);
    }

    insertedCount += 1;
    latestResult = evaluation;

    if (evaluation.triggerAlerts.length > 0) {
      lastCorrelatedIncident = await correlateAndCreateIncident({
        supabase,
        workspaceId: workspace.id,
        service,
        deviations: evaluation.triggerAlerts,
        metricSampleId: String(insertedMetric.id),
        actorName,
        allowNewAfterFailed,
      });
    }
  }

  // Update current snapshot on monitored_services from last sample & real sample availability
  const lastSample = samples[samples.length - 1];
  if (lastSample && latestResult) {
    const computedAvailability =
      totalSampleCount > 0
        ? Number((availabilitySum / totalSampleCount).toFixed(2))
        : 100;

    const nextTelemetryMode =
      lastSample.mark_runtime_telemetry
        ? service.telemetry_mode === "external_probe" || service.telemetry_mode === "hybrid"
          ? "hybrid"
          : "external_push"
        : service.telemetry_mode;

    const nextMeta = lastSample.mark_runtime_telemetry
      ? { ...service.metadata, runtime_telemetry: true }
      : service.metadata;

    await supabase
      .from("monitored_services")
      .update({
        latency_ms: lastSample.latency_ms,
        cpu_pct: lastSample.cpu_pct,
        memory_pct: lastSample.memory_pct,
        error_rate_pct: lastSample.error_rate_pct,
        throughput_rps: lastSample.throughput_rps,
        status: latestResult.recommendedServiceStatus,
        availability: computedAvailability,
        ...(typeof lastSample.http_status === "number"
          ? { last_http_status: lastSample.http_status }
          : {}),
        ...(nextTelemetryMode ? { telemetry_mode: nextTelemetryMode } : {}),
        metadata: nextMeta,
        last_checked_at: new Date().toISOString(),
      })
      .eq("id", service.id);
  }

  return {
    insertedCount,
    evaluation: latestResult,
    incident: lastCorrelatedIncident,
  };
}
