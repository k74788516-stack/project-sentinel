import type { SupabaseClient } from "@supabase/supabase-js";
import { executeSafeHttpsProbe } from "./ssrf-guard";
import { ingestServiceTelemetry } from "./telemetry-ingest";
import type { MonitoredService, WorkspaceConfig } from "./types";

export interface ServiceProbeOutcome {
  serviceId: string;
  serviceName: string;
  endpoint: string;
  httpStatus: number;
  measuredLatencyMs: number;
  healthy: boolean;
  errorMessage?: string;
}

/**
 * Executes a real HTTP/HTTPS health probe for either:
 * - an external HTTPS website registered by a customer (SSRF-guarded)
 * - an internal /api/health endpoint on the Sentinel origin
 */
export async function probeAndIngestService(params: {
  supabase: SupabaseClient;
  workspace: WorkspaceConfig;
  service: MonitoredService;
  appOrigin: string;
  actorName: string;
}): Promise<ServiceProbeOutcome> {
  const { supabase, workspace, service, appOrigin, actorName } = params;

  let measuredLatencyMs = 0;
  let probeOk = true;
  let httpStatus = 200;
  let errorMessage: string | undefined;

  const endpoint = service.endpoint_url?.trim() || "/api/health";

  if (endpoint.startsWith("https://")) {
    const res = await executeSafeHttpsProbe(endpoint);
    measuredLatencyMs = res.latencyMs;
    httpStatus = res.httpStatus;
    probeOk = res.ok;
    errorMessage = res.errorMessage;
  } else if (endpoint.startsWith("/api/health")) {
    try {
      const targetUrl = new URL(endpoint, appOrigin);
      const t0 = Date.now();
      const probeRes = await fetch(targetUrl.toString(), {
        cache: "no-store",
        signal: AbortSignal.timeout(5000),
      });
      measuredLatencyMs = Math.max(4, Date.now() - t0);
      httpStatus = probeRes.status;
      probeOk = probeRes.ok;
      if (!probeOk) errorMessage = `HTTP ${httpStatus}`;
    } catch (err) {
      probeOk = false;
      httpStatus = 503;
      measuredLatencyMs = 1200;
      errorMessage = err instanceof Error ? err.message : "Internal probe failed";
    }
  } else {
    probeOk = false;
    httpStatus = 400;
    errorMessage = "Unsupported endpoint protocol";
  }

  // Re-fetch service after the HTTP probe in case the probed backend pushed runtime metrics during the request
  const { data: latestServiceRow } = await supabase
    .from("monitored_services")
    .select("*")
    .eq("id", service.id)
    .maybeSingle();
  const currentService = (latestServiceRow as MonitoredService | null) ?? service;

  const isExternalOnly =
    currentService.telemetry_mode === "external_probe" &&
    !currentService.metadata?.runtime_telemetry;

  const persistentFault = Boolean(currentService.metadata?.persistent_fault);
  const effectiveLatency = persistentFault
    ? Number(currentService.latency_ms)
    : Number(measuredLatencyMs.toFixed(1));

  // If probe-only external service, never fabricate CPU/memory numbers; keep 0 unless agent pushed real runtime metrics
  const effectiveCpu = isExternalOnly ? 0 : Number(currentService.cpu_pct);
  const effectiveMem = isExternalOnly ? 0 : Number(currentService.memory_pct);
  const effectiveRps = isExternalOnly ? 0 : Number(currentService.throughput_rps);
  const effectiveErr = probeOk
    ? isExternalOnly
      ? 0
      : Number(currentService.error_rate_pct)
    : 100;

  await ingestServiceTelemetry({
    supabase,
    workspace,
    service: currentService,
    samples: [
      {
        latency_ms: effectiveLatency,
        cpu_pct: effectiveCpu,
        memory_pct: effectiveMem,
        error_rate_pct: effectiveErr,
        throughput_rps: effectiveRps,
        service_status: probeOk ? "healthy" : "unhealthy",
        http_status: httpStatus,
        source: "probe",
      },
    ],
    actorName,
  });

  await supabase.from("log_entries").insert({
    workspace_id: workspace.id,
    service_id: service.id,
    level: probeOk ? "INFO" : "ERROR",
    message: probeOk
      ? `Live HTTP probe ${endpoint} -> HTTP ${httpStatus} in ${measuredLatencyMs}ms`
      : `Live HTTP probe ${endpoint} FAILED -> HTTP ${httpStatus}${errorMessage ? ` (${errorMessage})` : ""}`,
    request_id: `probe-${Date.now().toString(36)}`,
    trace_id: `tr-${service.slug}`,
    metadata: { http_status: httpStatus, latency_ms: measuredLatencyMs, external: endpoint.startsWith("https://") },
  });

  return {
    serviceId: service.id,
    serviceName: service.name,
    endpoint,
    httpStatus,
    measuredLatencyMs,
    healthy: probeOk,
    ...(errorMessage ? { errorMessage } : {}),
  };
}
