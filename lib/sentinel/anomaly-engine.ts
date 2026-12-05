import type { ServiceStatus, Severity } from "./types";

export interface AnomalyThresholds {
  cpuWarningPct: number;
  memoryWarningPct: number;
  latencyWarningMs: number;
  errorRateWarningPct: number;
}

export interface TelemetrySampleInput {
  latency_ms: number;
  cpu_pct: number | null;
  memory_pct: number | null;
  error_rate_pct: number;
  throughput_rps: number;
  service_status?: ServiceStatus;
}

export interface MetricBaseline {
  mean: number;
  stdDev: number;
}

export interface DetectedDeviation {
  metric_name: "latency_ms" | "cpu_pct" | "memory_pct" | "error_rate_pct" | "service_health";
  observed_value: number;
  threshold_value: number;
  baseline_mean: number;
  z_score: number;
  severity: Severity;
  title: string;
}

export interface AnomalyEvaluationResult {
  isAnomalous: boolean;
  anomalyScore: number;
  deviations: DetectedDeviation[];
  triggerAlerts: DetectedDeviation[];
  recommendedServiceStatus: ServiceStatus;
}

export function computeMetricStats(values: number[], fallbackFloor = 1): MetricBaseline {
  if (!values.length) {
    return { mean: 0, stdDev: fallbackFloor };
  }
  const mean = values.reduce((acc, v) => acc + v, 0) / values.length;
  const variance =
    values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length;
  const stdDev = Math.max(fallbackFloor, Math.sqrt(variance));
  return { mean: Number(mean.toFixed(3)), stdDev: Number(stdDev.toFixed(3)) };
}

function classifySeverity(
  ratioToThreshold: number,
  zScore: number,
  isCriticalSignal = false,
): Severity {
  if (isCriticalSignal || ratioToThreshold >= 2.0) {
    return "critical";
  }
  if (ratioToThreshold >= 1.25 || zScore >= 3.5) {
    return "high";
  }
  if (ratioToThreshold >= 1.0 || zScore >= 2.5) {
    return "medium";
  }
  return "low";
}

/**
 * Evaluates a single telemetry sample against rolling baseline statistics
 * and configurable operational thresholds, applying consecutive-sample gating
 * to reject transient single-sample noise unless severity is critical.
 */
export function evaluateSampleAnomalies(params: {
  serviceName: string;
  sample: TelemetrySampleInput;
  recentBaseline: TelemetrySampleInput[];
  recentConsecutiveAnomalies: number;
  thresholds: AnomalyThresholds;
  consecutiveRequired?: number;
}): AnomalyEvaluationResult {
  const {
    serviceName,
    sample,
    recentBaseline,
    recentConsecutiveAnomalies,
    thresholds,
    consecutiveRequired = 2,
  } = params;

  const latStats = computeMetricStats(
    recentBaseline.map((s) => s.latency_ms),
    8,
  );
  const cpuStats = computeMetricStats(
    recentBaseline
      .map((s) => s.cpu_pct)
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v)),
    4,
  );
  const memStats = computeMetricStats(
    recentBaseline
      .map((s) => s.memory_pct)
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v)),
    4,
  );
  const errStats = computeMetricStats(
    recentBaseline.map((s) => s.error_rate_pct),
    0.05,
  );

  const deviations: DetectedDeviation[] = [];

  if (sample.service_status === "unhealthy") {
    deviations.push({
      metric_name: "service_health",
      observed_value: 0,
      threshold_value: 1,
      baseline_mean: 1,
      z_score: 10,
      severity: "critical",
      title: `${serviceName} health probe failed (service unreachable/unhealthy)`,
    });
  }

  const checks: Array<{
    metric_name: DetectedDeviation["metric_name"];
    observed: number | null;
    threshold: number;
    stats: MetricBaseline;
    label: string;
    unit: string;
  }> = [
    {
      metric_name: "latency_ms",
      observed: sample.latency_ms,
      threshold: thresholds.latencyWarningMs,
      stats: latStats,
      label: "response latency",
      unit: "ms",
    },
    ...(sample.cpu_pct !== null && sample.cpu_pct !== undefined
      ? [
          {
            metric_name: "cpu_pct" as const,
            observed: sample.cpu_pct,
            threshold: thresholds.cpuWarningPct,
            stats: cpuStats,
            label: "CPU utilization",
            unit: "%",
          },
        ]
      : []),
    ...(sample.memory_pct !== null && sample.memory_pct !== undefined
      ? [
          {
            metric_name: "memory_pct" as const,
            observed: sample.memory_pct,
            threshold: thresholds.memoryWarningPct,
            stats: memStats,
            label: "memory utilization",
            unit: "%",
          },
        ]
      : []),
    {
      metric_name: "error_rate_pct",
      observed: sample.error_rate_pct,
      threshold: thresholds.errorRateWarningPct,
      stats: errStats,
      label: "error rate",
      unit: "%",
    },
  ];

  for (const c of checks) {
    if (c.observed === null || c.observed === undefined) continue;
    const zScore = Number(
      ((c.observed - c.stats.mean) / Math.max(0.01, c.stats.stdDev)).toFixed(3),
    );
    const ratio = c.threshold > 0 ? c.observed / c.threshold : 0;
    // Require threshold breach OR strong statistical deviation (>= 3.5 stdDev above baseline AND meaningfully above normal noise)
    const thresholdBreached = c.observed >= c.threshold;
    const statisticalSpike =
      recentBaseline.length >= 5 && zScore >= 4.0 && ratio >= 0.85;

    if (thresholdBreached || statisticalSpike) {
      const severity = classifySeverity(ratio, zScore);
      deviations.push({
        metric_name: c.metric_name,
        observed_value: Number(c.observed.toFixed(3)),
        threshold_value: Number(c.threshold.toFixed(3)),
        baseline_mean: c.stats.mean,
        z_score: zScore,
        severity,
        title: `${serviceName} ${c.label} abnormal (${c.observed}${c.unit} vs ${c.threshold}${c.unit} threshold, z=${zScore})`,
      });
    }
  }

  const isAnomalous = deviations.length > 0;
  const maxZ = deviations.reduce((m, d) => Math.max(m, d.z_score), 0);
  const anomalyScore = Number(Math.min(25, Math.max(0, maxZ)).toFixed(3));

  const nextConsecutive = isAnomalous ? recentConsecutiveAnomalies + 1 : 0;
  const hasImmediateCritical =
    sample.service_status === "unhealthy" ||
    deviations.some((d) => d.severity === "critical");

  const triggerAlerts =
    isAnomalous &&
    (hasImmediateCritical || nextConsecutive >= consecutiveRequired)
      ? deviations
      : [];

  let recommendedServiceStatus: ServiceStatus = "healthy";
  if (sample.service_status === "unhealthy" || deviations.some((d) => d.severity === "critical")) {
    recommendedServiceStatus = sample.service_status === "unhealthy" ? "unhealthy" : "degraded";
  } else if (isAnomalous) {
    recommendedServiceStatus = "degraded";
  }

  return {
    isAnomalous,
    anomalyScore,
    deviations,
    triggerAlerts,
    recommendedServiceStatus,
  };
}

/**
 * Suppresses duplicate open alerts sharing the same fingerprint within a time window.
 */
export function filterSuppressedDeviations(
  deviations: DetectedDeviation[],
  serviceSlug: string,
  activeFingerprints: Set<string>,
): { fresh: DetectedDeviation[]; suppressedCount: number } {
  const fresh: DetectedDeviation[] = [];
  let suppressedCount = 0;

  for (const dev of deviations) {
    const fp = `${serviceSlug}:${dev.metric_name}`;
    if (activeFingerprints.has(fp)) {
      suppressedCount += 1;
    } else {
      fresh.push(dev);
      activeFingerprints.add(fp);
    }
  }

  return { fresh, suppressedCount };
}
