import { redactSensitiveText } from "./security";
import { validateSafeExternalHttpsUrl } from "./ssrf-guard";
import type { MonitoredService } from "./types";

export type StressPresetId = "light" | "medium" | "heavy";

export const STRESS_PRESETS: Record<
  StressPresetId,
  {
    id: StressPresetId;
    label: string;
    concurrency: number;
    waves: number;
    totalRequests: number;
    waveGapMs: number;
    description: string;
  }
> = {
  light: {
    id: "light",
    label: "Warmup Stress (45 Live Requests)",
    concurrency: 15,
    waves: 3,
    totalRequests: 45,
    waveGapMs: 700,
    description:
      "Sends 3 waves of 15 simultaneous real HTTP requests to test baseline responsiveness without overwhelming your app.",
  },
  medium: {
    id: "medium",
    label: "Traffic Spike (90 Live Requests)",
    concurrency: 30,
    waves: 3,
    totalRequests: 90,
    waveGapMs: 800,
    description:
      "Simulates a sudden burst of 30 concurrent users hitting your live FixMyCampus URLs at the exact same millisecond.",
  },
  heavy: {
    id: "heavy",
    label: "Heavy Load Stress (150 Live Requests)",
    concurrency: 50,
    waves: 3,
    totalRequests: 150,
    waveGapMs: 900,
    description:
      "Pushes 50 concurrent live connections per wave to expose real slowdowns, rate limits, or timeout failures.",
  },
};

export interface StressWaveSummary {
  wave: number;
  requestsSent: number;
  okCount: number;
  failedCount: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  minLatencyMs: number;
  maxLatencyMs: number;
  errorRatePct: number;
  throughputRps: number;
  statusBreakdown: Record<string, number>;
  observedCpuPct: number | null;
  observedMemoryPct: number | null;
}

export interface GrafanaK6DispatchOutcome {
  tokenConfigured: boolean;
  triggered: boolean;
  stackId: string | null;
  projectId: string | null;
  loadTestId: string | null;
  testRunId: string | null;
  dashboardUrl: string | null;
  reason: string;
}

export interface RealStressTestSummary {
  targetServiceId: string;
  targetServiceName: string;
  targetUrl: string;
  preset: StressPresetId;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  totalRequests: number;
  okRequests: number;
  failedRequests: number;
  overallErrorRatePct: number;
  overallAvgLatencyMs: number;
  overallP95LatencyMs: number;
  peakLatencyMs: number;
  peakRps: number;
  statusBreakdown: Record<string, number>;
  waves: StressWaveSummary[];
  grafanaK6: GrafanaK6DispatchOutcome;
}

export function percentile95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return Math.round(sorted[idx]);
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Dispatches an optional Grafana Cloud k6 script run using the server-side GRAFANA_K6_TOKEN
 * (`glsa_...`) when a Stack ID is also supplied (via .env or operator input).
 * Never exposes tokens in responses and degrades gracefully when only `glsa_` is configured.
 */
export async function triggerGrafanaK6CloudRun(params: {
  targetUrl: string;
  serviceName: string;
  preset: StressPresetId;
  stackIdOverride?: string;
}): Promise<GrafanaK6DispatchOutcome> {
  const token = process.env.GRAFANA_K6_TOKEN?.trim();
  const stackId =
    params.stackIdOverride?.trim() || process.env.GRAFANA_K6_STACK_ID?.trim() || "";

  if (!token) {
    return {
      tokenConfigured: false,
      triggered: false,
      stackId: null,
      projectId: null,
      loadTestId: null,
      testRunId: null,
      dashboardUrl: null,
      reason:
        "GRAFANA_K6_TOKEN is not configured; executed direct Sentinel HTTPS concurrent load runner.",
    };
  }

  if (!stackId) {
    return {
      tokenConfigured: true,
      triggered: false,
      stackId: null,
      projectId: null,
      loadTestId: null,
      testRunId: null,
      dashboardUrl: null,
      reason:
        "Grafana k6 glsa_ token is loaded on server, but X-Stack-Id is missing. Executed built-in live concurrent HTTPS stress waves directly; add numeric Stack ID to also mirror runs in Grafana Cloud.",
    };
  }

  const presetCfg = STRESS_PRESETS[params.preset];
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    "X-Stack-Id": stackId,
  };

  try {
    // 1. Discover Grafana Cloud k6 Project ID
    const projRes = await fetch("https://api.k6.io/cloud/v6/projects", {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(8000),
    });
    if (!projRes.ok) {
      const txt = redactSensitiveText((await projRes.text().catch(() => "")).slice(0, 180));
      return {
        tokenConfigured: true,
        triggered: false,
        stackId,
        projectId: null,
        loadTestId: null,
        testRunId: null,
        dashboardUrl: null,
        reason: `Grafana k6 API rejected Stack ID ${stackId} (HTTP ${projRes.status}${txt ? `: ${txt}` : ""}). Ran direct real HTTPS load engine instead.`,
      };
    }

    const projJson = (await projRes.json()) as {
      value?: Array<{ id?: number | string; name?: string }>;
      projects?: Array<{ id?: number | string; name?: string }>;
    };
    const projectList = projJson.value ?? projJson.projects ?? [];
    const targetProject = projectList[0];
    const projectId =
      targetProject?.id !== undefined ? String(targetProject.id) : process.env.GRAFANA_K6_PROJECT_ID || "";

    if (!projectId) {
      return {
        tokenConfigured: true,
        triggered: false,
        stackId,
        projectId: null,
        loadTestId: null,
        testRunId: null,
        dashboardUrl: null,
        reason:
          "No Grafana k6 project found for this stack; executed built-in live HTTPS load engine directly.",
      };
    }

    // 2. Upload lightweight k6 script & trigger cloud test run
    const k6Script = `import http from 'k6/http';
import { check } from 'k6';
export const options = {
  vus: ${Math.min(20, presetCfg.concurrency)},
  duration: '15s',
  thresholds: { http_req_failed: ['rate<0.05'] },
};
export default function () {
  const res = http.get(${JSON.stringify(params.targetUrl)});
  check(res, { 'status is 2xx': (r) => r.status >= 200 && r.status < 300 });
}
`;
    const formData = new FormData();
    formData.append("name", `Sentinel Stress - ${params.serviceName.slice(0, 32)}`);
    formData.append(
      "script",
      new Blob([k6Script], { type: "application/javascript" }),
      "sentinel-stress.js",
    );

    const createTestRes = await fetch(
      `https://api.k6.io/cloud/v6/projects/${encodeURIComponent(projectId)}/load_tests`,
      {
        method: "POST",
        headers,
        body: formData,
        signal: AbortSignal.timeout(8000),
      },
    );

    if (!createTestRes.ok) {
      return {
        tokenConfigured: true,
        triggered: false,
        stackId,
        projectId,
        loadTestId: null,
        testRunId: null,
        dashboardUrl: null,
        reason: `Grafana k6 load_tests creation HTTP ${createTestRes.status}; executed direct real HTTPS load engine.`,
      };
    }

    const loadTestObj = (await createTestRes.json()) as { id?: number | string };
    const loadTestId = loadTestObj.id !== undefined ? String(loadTestObj.id) : null;
    if (!loadTestId) {
      return {
        tokenConfigured: true,
        triggered: false,
        stackId,
        projectId,
        loadTestId: null,
        testRunId: null,
        dashboardUrl: null,
        reason: "Grafana k6 returned no load_test id; direct real HTTPS load executed.",
      };
    }

    const triggerRes = await fetch(
      `https://api.k6.io/cloud/v6/load_tests/${encodeURIComponent(loadTestId)}/start`,
      {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({}),
        signal: AbortSignal.timeout(8000),
      },
    );

    const runObj = triggerRes.ok
      ? ((await triggerRes.json()) as { id?: number | string })
      : null;
    const testRunId = runObj?.id !== undefined ? String(runObj.id) : null;

    return {
      tokenConfigured: true,
      triggered: Boolean(testRunId),
      stackId,
      projectId,
      loadTestId,
      testRunId,
      dashboardUrl: testRunId
        ? `https://app.k6.io/runs/${encodeURIComponent(testRunId)}`
        : null,
      reason: testRunId
        ? `Dispatched real Grafana Cloud k6 run #${testRunId} + direct concurrent HTTP waves.`
        : `Grafana k6 run trigger returned HTTP ${triggerRes.status}; direct HTTP waves completed.`,
    };
  } catch (err) {
    return {
      tokenConfigured: true,
      triggered: false,
      stackId: stackId || null,
      projectId: null,
      loadTestId: null,
      testRunId: null,
      dashboardUrl: null,
      reason: `Grafana k6 reachability error (${err instanceof Error ? redactSensitiveText(err.message) : "timeout"}); direct real HTTPS load waves executed cleanly.`,
    };
  }
}

/**
 * Executes genuine concurrent HTTPS traffic waves against an SSRF-validated
 * registered customer endpoint (`FixMyCampus`, `Backend-FixMyCmapus`, etc.)
 * and measures real latencies, HTTP status codes, RPS, and server slowdown.
 */
export async function executeLiveHttpStressWaves(params: {
  service: MonitoredService;
  preset: StressPresetId;
  grafanaStackId?: string;
  appOrigin?: string;
  internalCookieHeader?: string;
}): Promise<RealStressTestSummary> {
  const endpointRaw = params.service.endpoint_url?.trim();
  if (!endpointRaw) {
    throw new Error(
      `Service "${params.service.name}" has no HTTP/HTTPS endpoint configured to stress test.`,
    );
  }

  let isInternalBaseline = false;
  let targetUrl: string;
  let k6Promise: Promise<GrafanaK6DispatchOutcome>;

  if (endpointRaw.startsWith("/api/health") && params.appOrigin) {
    const originUrl = new URL(params.appOrigin);
    const resolvedInternal = new URL(endpointRaw, originUrl);
    if (
      resolvedInternal.origin !== originUrl.origin ||
      !resolvedInternal.pathname.startsWith("/api/health")
    ) {
      throw new Error("Internal baseline stress target must remain strictly same-origin /api/health.");
    }
    isInternalBaseline = true;
    targetUrl = resolvedInternal.toString();
    const isLoopback =
      originUrl.hostname === "localhost" || originUrl.hostname === "127.0.0.1";
    k6Promise = isLoopback
      ? Promise.resolve({
          tokenConfigured: Boolean(process.env.GRAFANA_K6_TOKEN?.trim()),
          triggered: false,
          stackId: null,
          projectId: null,
          loadTestId: null,
          testRunId: null,
          dashboardUrl: null,
          reason:
            "Skipped external Grafana Cloud k6 trigger on local loopback origin; executed live concurrent HTTP stress waves directly against baseline health endpoint.",
        })
      : triggerGrafanaK6CloudRun({
          targetUrl,
          serviceName: params.service.name,
          preset: params.preset,
          stackIdOverride: params.grafanaStackId,
        });
  } else {
    const ssrfCheck = await validateSafeExternalHttpsUrl(endpointRaw);
    if (!ssrfCheck.valid) {
      throw new Error(`Stress test blocked by SSRF guard: ${ssrfCheck.reason}`);
    }
    targetUrl = ssrfCheck.url.toString();
    k6Promise = triggerGrafanaK6CloudRun({
      targetUrl,
      serviceName: params.service.name,
      preset: params.preset,
      stackIdOverride: params.grafanaStackId,
    });
  }

  const cfg = STRESS_PRESETS[params.preset];
  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();

  const waves: StressWaveSummary[] = [];
  const overallLatencies: number[] = [];
  const overallStatuses: Record<string, number> = {};
  let totalOk = 0;
  let totalFailed = 0;
  let peakRps = 0;

  for (let w = 1; w <= cfg.waves; w++) {
    const waveStart = Date.now();
    const waveLatencies: number[] = [];
    const waveStatuses: Record<string, number> = {};
    let waveOk = 0;
    let waveFailed = 0;
    let lastObservedCpu: number | null = null;
    let lastObservedMem: number | null = null;

    const batch = Array.from({ length: cfg.concurrency }, async (_, idx) => {
      const reqUrl = new URL(targetUrl);
      reqUrl.searchParams.set("sentinel_stress", `${w}-${idx}-${waveStart}`);
      const t0 = Date.now();
      try {
        const res = await fetch(reqUrl.toString(), {
          method: "GET",
          cache: "no-store",
          headers: {
            "user-agent": "Project-Sentinel-Live-Stress/1.0",
            "x-sentinel-stress-wave": String(w),
            ...(isInternalBaseline && params.internalCookieHeader
              ? { cookie: params.internalCookieHeader }
              : {}),
          },
          signal: AbortSignal.timeout(8000),
        });
        const lat = Math.max(1, Date.now() - t0);
        waveLatencies.push(lat);
        overallLatencies.push(lat);

        const codeKey = String(res.status);
        waveStatuses[codeKey] = (waveStatuses[codeKey] ?? 0) + 1;
        overallStatuses[codeKey] = (overallStatuses[codeKey] ?? 0) + 1;

        if (res.ok) {
          waveOk += 1;
          totalOk += 1;
          // Opportunistically read runtime CPU/Memory if JSON health payload returns them
          if (idx === cfg.concurrency - 1) {
            const ctype = res.headers.get("content-type") || "";
            if (ctype.includes("json")) {
              const body = (await res.json().catch(() => null)) as
                | { cpu_pct?: unknown; memory_pct?: unknown }
                | null;
              if (body && typeof body.cpu_pct === "number") {
                lastObservedCpu = Math.min(100, Math.max(0, body.cpu_pct));
              }
              if (body && typeof body.memory_pct === "number") {
                lastObservedMem = Math.min(100, Math.max(0, body.memory_pct));
              }
            }
          }
        } else {
          waveFailed += 1;
          totalFailed += 1;
        }
      } catch {
        const lat = Math.max(1, Date.now() - t0);
        waveLatencies.push(lat);
        overallLatencies.push(lat);
        waveStatuses.timeout = (waveStatuses.timeout ?? 0) + 1;
        overallStatuses.timeout = (overallStatuses.timeout ?? 0) + 1;
        waveFailed += 1;
        totalFailed += 1;
      }
    });

    await Promise.all(batch);
    const elapsedMs = Math.max(150, Date.now() - waveStart);
    const totalInWave = waveOk + waveFailed;
    const avgLat = waveLatencies.length
      ? Math.round(
          waveLatencies.reduce((acc, v) => acc + v, 0) / waveLatencies.length,
        )
      : 0;
    const p95Lat = percentile95(waveLatencies);
    const minLat = waveLatencies.length ? Math.min(...waveLatencies) : 0;
    const maxLat = waveLatencies.length ? Math.max(...waveLatencies) : 0;
    const errRate = totalInWave
      ? Number(((waveFailed / totalInWave) * 100).toFixed(2))
      : 0;
    const rps = Number(((totalInWave / elapsedMs) * 1000).toFixed(1));
    peakRps = Math.max(peakRps, rps);

    waves.push({
      wave: w,
      requestsSent: totalInWave,
      okCount: waveOk,
      failedCount: waveFailed,
      avgLatencyMs: avgLat,
      p95LatencyMs: p95Lat,
      minLatencyMs: minLat,
      maxLatencyMs: maxLat,
      errorRatePct: errRate,
      throughputRps: rps,
      statusBreakdown: waveStatuses,
      observedCpuPct: lastObservedCpu,
      observedMemoryPct: lastObservedMem,
    });

    if (w < cfg.waves) {
      await sleep(cfg.waveGapMs);
    }
  }

  const grafanaK6 = await k6Promise;
  const finishedAtMs = Date.now();
  const totalRequests = totalOk + totalFailed;
  const overallAvg = overallLatencies.length
    ? Math.round(
        overallLatencies.reduce((acc, v) => acc + v, 0) / overallLatencies.length,
      )
    : 0;

  return {
    targetServiceId: params.service.id,
    targetServiceName: params.service.name,
    targetUrl,
    preset: params.preset,
    startedAt,
    finishedAt: new Date(finishedAtMs).toISOString(),
    durationMs: finishedAtMs - startedAtMs,
    totalRequests,
    okRequests: totalOk,
    failedRequests: totalFailed,
    overallErrorRatePct: totalRequests
      ? Number(((totalFailed / totalRequests) * 100).toFixed(2))
      : 0,
    overallAvgLatencyMs: overallAvg,
    overallP95LatencyMs: percentile95(overallLatencies),
    peakLatencyMs: overallLatencies.length ? Math.max(...overallLatencies) : 0,
    peakRps,
    statusBreakdown: overallStatuses,
    waves,
    grafanaK6,
  };
}
