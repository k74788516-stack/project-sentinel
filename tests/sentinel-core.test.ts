import { describe, expect, it } from "vitest";
import {
  computeMetricStats,
  evaluateSampleAnomalies,
  filterSuppressedDeviations,
  type AnomalyThresholds,
  type TelemetrySampleInput,
} from "@/lib/sentinel/anomaly-engine";
import {
  applyControlledRemediationEffect,
  validateActionAllowlist,
} from "@/lib/sentinel/remediation-registry";
import { evaluateRecoveryVerification } from "@/lib/sentinel/verification-engine";
import { runEvaluationSuite } from "@/lib/sentinel/evaluation";
import {
  AIInvestigationOutputSchema,
  type MonitoredService,
} from "@/lib/sentinel/types";
import { investigateIncidentWithGemini } from "@/lib/sentinel/ai-investigator";
import { redactSensitiveText } from "@/lib/sentinel/security";
import {
  isPrivateOrReservedIp,
  validateSafeExternalHttpsUrl,
} from "@/lib/sentinel/ssrf-guard";
import {
  generateWorkspaceIngestKey,
  hashIngestKey,
} from "@/lib/sentinel/api-keys";
import { filterEligibleEscalationIncidents } from "@/app/api/incidents/auto-escalate/route";

const THRESHOLDS: AnomalyThresholds = {
  cpuWarningPct: 80,
  memoryWarningPct: 85,
  latencyWarningMs: 150,
  errorRateWarningPct: 1.0,
};

const BASELINE: TelemetrySampleInput[] = Array.from({ length: 10 }, () => ({
  latency_ms: 28,
  cpu_pct: 35,
  memory_pct: 48,
  error_rate_pct: 0.03,
  throughput_rps: 400,
}));

const SAMPLE_SERVICE: MonitoredService = {
  id: "11111111-1111-4111-8111-111111111111",
  workspace_id: "22222222-2222-4222-8222-222222222222",
  slug: "notification-service",
  name: "Notification Service",
  tier: "messaging",
  endpoint_url: "/api/health?service=notifications",
  status: "degraded",
  availability: 99.1,
  latency_ms: 240,
  cpu_pct: 92,
  memory_pct: 64,
  error_rate_pct: 2.5,
  throughput_rps: 180,
  replica_count: 2,
  active_version: "v1.9.4",
  previous_stable_version: "v1.9.3",
  last_checked_at: new Date().toISOString(),
  metadata: {},
};

describe("Anomaly Detection & Duplicate Alert Suppression", () => {
  it("computes rolling mean and standard deviation accurately", () => {
    const stats = computeMetricStats([20, 30, 40], 1);
    expect(stats.mean).toBe(30);
    expect(stats.stdDev).toBeGreaterThan(8);
  });

  it("gates single non-critical spike until consecutive sample threshold is met", () => {
    const first = evaluateSampleAnomalies({
      serviceName: "API Gateway",
      sample: {
        latency_ms: 172,
        cpu_pct: 52,
        memory_pct: 58,
        error_rate_pct: 0.1,
        throughput_rps: 700,
      },
      recentBaseline: BASELINE,
      recentConsecutiveAnomalies: 0,
      thresholds: THRESHOLDS,
      consecutiveRequired: 2,
    });
    expect(first.isAnomalous).toBe(true);
    expect(first.triggerAlerts).toHaveLength(0);

    const second = evaluateSampleAnomalies({
      serviceName: "API Gateway",
      sample: {
        latency_ms: 184,
        cpu_pct: 54,
        memory_pct: 59,
        error_rate_pct: 0.2,
        throughput_rps: 690,
      },
      recentBaseline: BASELINE,
      recentConsecutiveAnomalies: 1,
      thresholds: THRESHOLDS,
      consecutiveRequired: 2,
    });
    expect(second.triggerAlerts.length).toBeGreaterThan(0);
    expect(second.triggerAlerts[0].metric_name).toBe("latency_ms");
  });

  it("triggers immediate critical alert on service outage", () => {
    const res = evaluateSampleAnomalies({
      serviceName: "Payment Service",
      sample: {
        latency_ms: 1500,
        cpu_pct: 10,
        memory_pct: 30,
        error_rate_pct: 95,
        throughput_rps: 2,
        service_status: "unhealthy",
      },
      recentBaseline: BASELINE,
      recentConsecutiveAnomalies: 0,
      thresholds: THRESHOLDS,
    });
    expect(res.triggerAlerts.some((d) => d.severity === "critical")).toBe(true);
    expect(res.recommendedServiceStatus).toBe("unhealthy");
  });

  it("suppresses duplicate open alert fingerprints", () => {
    const active = new Set(["api-gateway:latency_ms"]);
    const { fresh, suppressedCount } = filterSuppressedDeviations(
      [
        {
          metric_name: "latency_ms",
          observed_value: 210,
          threshold_value: 150,
          baseline_mean: 28,
          z_score: 12,
          severity: "high",
          title: "Latency spike",
        },
        {
          metric_name: "cpu_pct",
          observed_value: 92,
          threshold_value: 80,
          baseline_mean: 35,
          z_score: 11,
          severity: "high",
          title: "CPU spike",
        },
      ],
      "api-gateway",
      active,
    );
    expect(suppressedCount).toBe(1);
    expect(fresh).toHaveLength(1);
    expect(fresh[0].metric_name).toBe("cpu_pct");
  });
});

describe("AI Output Validation & Safe Fallback", () => {
  it("rejects arbitrary shell or unallowlisted actions in AI output schema", () => {
    const malicious = {
      incident_summary: "High latency observed across edge ingress.",
      likely_root_cause: "Connection pool saturation.",
      confidence: 0.91,
      supporting_evidence: [
        { evidence_type: "metric", evidence_id: "m-1", explanation: "Latency > 200ms" },
      ],
      alternative_causes: [],
      recommended_action: {
        action_id: "rm -rf / && reboot",
        reason: "Force reset",
        expected_result: "Resets host",
        requires_approval: false,
      },
      verification_plan: ["Check health", "Check latency"],
    };
    const parsed = AIInvestigationOutputSchema.safeParse(malicious);
    expect(parsed.success).toBe(false);
  });

  it("falls back cleanly to deterministic allowlisted RCA if Gemini key is unavailable", async () => {
    const orig = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    try {
      const res = await investigateIncidentWithGemini({
        incidentCode: "INC-9001",
        incidentTitle: "Database pool saturation",
        incidentSummary: "Pool occupancy reached 96%",
        severity: "high",
        service: SAMPLE_SERVICE,
        dependencies: ["Payment Service"],
        metrics: [],
        logs: [],
        evidence: [],
        historicalKb: [],
      });
      expect(res.status).toBe("fallback");
      expect(res.report.recommended_action.requires_approval).toBe(true);
    } finally {
      if (orig) process.env.GEMINI_API_KEY = orig;
    }
  });
});

describe("Remediation Allowlist & Recovery Verification State Machine", () => {
  it("rejects actions outside the allowlist or targeting unauthorized services", () => {
    const badAction = validateActionAllowlist("exec_arbitrary_bash", SAMPLE_SERVICE);
    expect(badAction.valid).toBe(false);

    const wrongSvc = validateActionAllowlist("recycle_connection_pool", SAMPLE_SERVICE);
    expect(wrongSvc.valid).toBe(false);

    const allowed = validateActionAllowlist("restart_service", SAMPLE_SERVICE);
    expect(allowed.valid).toBe(true);
  });

  it("passes 3-sample verification when controlled remediation restores healthy telemetry", () => {
    const { patch } = applyControlledRemediationEffect(
      SAMPLE_SERVICE,
      "restart_service",
    );
    const updatedService: MonitoredService = { ...SAMPLE_SERVICE, ...patch };
    const outcome = evaluateRecoveryVerification({
      service: updatedService,
      actionId: "restart_service",
      thresholds: THRESHOLDS,
      liveProbeLatencyMs: 22,
      liveProbeOk: true,
    });
    expect(outcome.passed).toBe(true);
    expect(outcome.consecutiveHealthyCount).toBe(3);
  });

  it("keeps incident open and recommends rollback fallback when persistent fault fails verification", () => {
    const persistentSvc: MonitoredService = {
      ...SAMPLE_SERVICE,
      metadata: { persistent_fault: true },
    };
    const { patch } = applyControlledRemediationEffect(
      persistentSvc,
      "restart_service",
    );
    const postRestart = { ...persistentSvc, ...patch };
    const outcome = evaluateRecoveryVerification({
      service: postRestart,
      actionId: "restart_service",
      thresholds: THRESHOLDS,
    });
    expect(outcome.passed).toBe(false);
    expect(outcome.alternativeActionId).toBe("rollback_release");
  });
});

describe("Evaluation Suite & Security Redaction", () => {
  it("computes Precision, Recall, and F1 without false positives on transient spikes", () => {
    const report = runEvaluationSuite({
      thresholds: THRESHOLDS,
      incidents: [],
      remediationRuns: [],
      evidenceReferenceIdsByIncident: new Map(),
    });
    expect(report.confusion_matrix.fp).toBe(0);
    expect(report.confusion_matrix.fn).toBe(0);
    expect(report.metrics.f1_score).toBe(1);
  });

  it("redacts sensitive API tokens from log strings", () => {
    const raw = "Authorization: Bearer abcdef1234567890 and key=sbp_secret1234567890";
    const clean = redactSensitiveText(raw);
    expect(clean).not.toContain("abcdef1234567890");
    expect(clean).not.toContain("sbp_secret1234567890");
  });

  it("blocks private, loopback, metadata, and non-HTTPS URLs via SSRF guard", async () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("10.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("8.8.8.8")).toBe(false);

    const httpUrl = await validateSafeExternalHttpsUrl("http://example.com", {
      skipDnsLookup: true,
    });
    expect(httpUrl.valid).toBe(false);

    const localUrl = await validateSafeExternalHttpsUrl("https://localhost/api/health", {
      skipDnsLookup: true,
    });
    expect(localUrl.valid).toBe(false);

    const metaUrl = await validateSafeExternalHttpsUrl("https://169.254.169.254/latest", {
      skipDnsLookup: true,
    });
    expect(metaUrl.valid).toBe(false);

    const validHttps = await validateSafeExternalHttpsUrl(
      "https://mycampusfix.vercel.app/api/health",
      { skipDnsLookup: true },
    );
    expect(validHttps.valid).toBe(true);
  });

  it("generates prefixed ingest keys and deterministic SHA-256 hashes", () => {
    const k = generateWorkspaceIngestKey();
    expect(k.rawKey.startsWith("snt_live_")).toBe(true);
    expect(k.keyHash).toBe(hashIngestKey(k.rawKey));
  });

  it("enforces 30s delay and human-rejection veto in autonomous escalation filter", () => {
    const now = Date.UTC(2026, 11, 5, 12, 0, 35);
    const eligible = filterEligibleEscalationIncidents({
      nowMs: now,
      rejectedIncidentIds: new Set(["inc-rejected"]),
      incidents: [
        { id: "inc-fresh", status: "DETECTED", detected_at: new Date(now - 12_000).toISOString() },
        { id: "inc-rejected", status: "DETECTED", detected_at: new Date(now - 45_000).toISOString() },
        { id: "inc-resolved", status: "RESOLVED", detected_at: new Date(now - 60_000).toISOString() },
        { id: "inc-ready", status: "AWAITING_APPROVAL", detected_at: new Date(now - 31_000).toISOString() },
      ],
    });
    expect(eligible.map((i) => i.id)).toEqual(["inc-ready"]);
  });
});
