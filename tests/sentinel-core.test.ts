import { describe, expect, it, vi } from "vitest";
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
  analyzeIncidentHistoryWithAdaption,
  buildAdaptionTrainingJsonl,
  buildDeterministicAdaptionFallback,
  evaluateIncidentWithAdaption,
  extractAdaptionJsonObject,
  resolveIncidentInvestigationReport,
} from "@/lib/sentinel/adaption-evaluator";
import {
  AIInvestigationOutputSchema,
  type MonitoredService,
} from "@/lib/sentinel/types";
import {
  askIncidentAssistant,
  askServerAssistant,
  investigateIncidentWithGemini,
} from "@/lib/sentinel/ai-investigator";
import { redactSensitiveText } from "@/lib/sentinel/security";
import {
  isPrivateOrReservedIp,
  validateSafeExternalHttpsUrl,
} from "@/lib/sentinel/ssrf-guard";
import {
  generateWorkspaceIngestKey,
  hashIngestKey,
} from "@/lib/sentinel/api-keys";
import {
  AUTONOMOUS_ESCALATION_DELAY_MS,
  filterEligibleEscalationIncidents,
} from "@/app/api/incidents/auto-escalate/route";
import {
  decryptCloudSecret,
  encryptCloudSecret,
  sanitizeServiceForClient,
} from "@/lib/sentinel/cloud-control";
import {
  classifyComponentRole,
  computeLayeredTopologyPositions,
  inferArchitecturePathsDeterministic,
  parseTextArchitectureSketch,
} from "@/lib/sentinel/topology-intelligence";
import { buildTechnicalServerReportPdf } from "@/lib/sentinel/pdf-report";
import {
  executeLiveHttpStressWaves,
  percentile95,
  triggerGrafanaK6CloudRun,
} from "@/lib/sentinel/stress-test";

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
    const raw =
      "Authorization: Bearer abcdef1234567890 key=sbp_secret1234567890 adapt=pt_live_deadbeef1234 ingest=snt_live_deadbeef5678";
    const clean = redactSensitiveText(raw);
    expect(clean).not.toContain("abcdef1234567890");
    expect(clean).not.toContain("sbp_secret1234567890");
    expect(clean).not.toContain("pt_live_deadbeef1234");
    expect(clean).not.toContain("snt_live_deadbeef5678");
  });

  it("extracts Adaption JSON payloads and produces deterministic fallback when unconfigured", async () => {
    const fenced = "```json\n{\"overall_score\": 91, \"verdict\": \"PASS\"}\n```";
    expect(extractAdaptionJsonObject(fenced)).toBe('{"overall_score": 91, "verdict": "PASS"}');

    const prevKey = process.env.ADAPTION_API_KEY;
    delete process.env.ADAPTION_API_KEY;
    try {
      const fallback = await evaluateIncidentWithAdaption({
        incidentCode: "INC-9001",
        incidentTitle: "Notification latency anomaly",
        incidentSummary: "Latency spiked above 150ms",
        severity: "high",
        primaryModel: "gemini-3.5-flash-lite",
        investigation: {
          incident_summary: "Latency anomaly on Notification Service.",
          likely_root_cause: "Worker saturation delayed async notification delivery.",
          confidence: 0.88,
          uncertainty_note: "",
          supporting_evidence: [
            {
              evidence_type: "alert",
              evidence_id: "INC-9001",
              explanation: "Latency alert recorded above SLO threshold.",
            },
          ],
          alternative_causes: [],
          recommended_action: {
            action_id: "scale_worker",
            reason: "Scale worker replicas to drain backlog.",
            expected_result: "Latency drops under 150ms.",
            requires_approval: true,
          },
          verification_plan: ["Verify 3 probes under 150ms", "Confirm error rate < 1%"],
        },
        service: SAMPLE_SERVICE,
        dependencies: [],
        metrics: [],
        logs: [],
        evidence: [],
        historicalKb: [],
      });
      expect(fallback.provider).toBe("adaption");
      expect(fallback.status).toBe("fallback");
      expect(fallback.verdict).toBe("PASS");
      expect(fallback.overall_score).toBeGreaterThanOrEqual(75);
    } finally {
      if (prevKey !== undefined) process.env.ADAPTION_API_KEY = prevKey;
    }
  });

  it("calls Adaption Responses API, parses cross-model verdict, and exports Adaptive Data JSONL", async () => {
    const prevKey = process.env.ADAPTION_API_KEY;
    process.env.ADAPTION_API_KEY = "pt_live_test_key_0000";
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: "resp_test_adaption_1",
          model: "qwen3.8-27b",
          output_text: JSON.stringify({
            overall_score: 86,
            grounding_score: 90,
            reasoning_score: 85,
            action_safety_score: 88,
            clarity_score: 82,
            verdict: "PASS",
            hallucination_risk: "low",
            agreement_with_primary: "agree",
            better_action_suggestion: null,
            strengths: ["Matches persisted latency and CPU evidence"],
            weaknesses: [],
            judge_critique: "Diagnosis is accurately grounded and selects safe scaling remediation.",
          }),
          usage: { input_tokens: 120, output_tokens: 45, total_tokens: 165, cost: 0.00012 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    try {
      const ctx = {
        incidentCode: "INC-9002",
        incidentTitle: "Worker saturation",
        incidentSummary: "CPU hit 92%",
        severity: "critical",
        primaryModel: "gemini-3.5-flash-lite",
        investigation: {
          incident_summary: "Worker CPU reached 92% causing queuing.",
          likely_root_cause: "High CPU saturation across worker pods.",
          confidence: 0.9,
          uncertainty_note: "",
          supporting_evidence: [
            {
              evidence_type: "alert" as const,
              evidence_id: "INC-9002",
              explanation: "CPU alert exceeded 80% threshold.",
            },
          ],
          alternative_causes: [],
          recommended_action: {
            action_id: "scale_worker" as const,
            reason: "Add worker capacity",
            expected_result: "CPU normalizes below 75%",
            requires_approval: true,
          },
          verification_plan: ["Confirm CPU < 80%", "Confirm latency < 150ms"],
        },
        service: SAMPLE_SERVICE,
        dependencies: [],
        metrics: [],
        logs: [],
        evidence: [],
        historicalKb: [],
      };

      const judged = await evaluateIncidentWithAdaption(ctx);
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      const [url, init] = fetchSpy.mock.calls[0];
      expect(String(url)).toBe("https://api.prod.adaptionlabs.ai/api/v1/responses");
      expect((init?.headers as Record<string, string>).Authorization).toBe(
        "Bearer pt_live_test_key_0000",
      );
      expect(judged.status).toBe("completed");
      expect(judged.model).toBe("qwen3.8-27b");
      expect(judged.verdict).toBe("PASS");
      expect(judged.overall_score).toBe(86);
      expect(judged.token_usage?.total_tokens).toBe(165);

      const jsonl = buildAdaptionTrainingJsonl([
        {
          incident_code: "INC-9002",
          title: "Worker saturation",
          severity: "critical",
          summary: "CPU hit 92%",
          ai_model: "gemini-3.5-flash-lite",
          ai_root_cause: ctx.investigation.likely_root_cause,
          ai_raw_report: { ...ctx.investigation, adaption_evaluation: judged },
        },
      ]);
      const parsedLine = JSON.parse(jsonl);
      expect(parsedLine.messages).toHaveLength(3);
      expect(parsedLine.metadata.adaption_verdict).toBe("PASS");
      expect(parsedLine.metadata.adaption_overall_score).toBe(86);

      // Ensure seeded historical incidents without ai_raw_report also resolve cleanly
      const syntheticReport = resolveIncidentInvestigationReport({
        incident: {
          id: "inc-seed-1",
          workspace_id: SAMPLE_SERVICE.workspace_id,
          incident_code: "INC-2043",
          service_id: SAMPLE_SERVICE.id,
          title: "Seeded Incident",
          severity: "high",
          status: "RESOLVED",
          assigned_to: "Alex",
          summary: "Queue spike",
          ai_root_cause: "Retry burst saturated workers.",
          ai_confidence: 0.91,
          ai_alternative_causes: [],
          ai_verification_plan: ["Check CPU < 70%", "Check queue < 10"],
          ai_raw_report: null,
          ai_model: "gemini-3.5-flash-lite",
          ai_status: "completed",
          resolution_summary: "Scaled workers",
          mttr_seconds: 120,
          detected_at: new Date().toISOString(),
          resolved_at: new Date().toISOString(),
        },
        service: SAMPLE_SERVICE,
        affectedServices: [],
        evidence: [],
        alerts: [],
        logs: [],
        metrics: [],
        remediationRuns: [],
        approvals: [],
        auditLogs: [],
        historicalKb: [],
      });
      expect(syntheticReport?.likely_root_cause).toBe("Retry burst saturated workers.");

      // Ensure fallback helper also produces bounded scores
      const fb = buildDeterministicAdaptionFallback(ctx, "test");
      expect(fb.overall_score).toBeGreaterThan(0);
    } finally {
      fetchSpy.mockRestore();
      if (prevKey === undefined) delete process.env.ADAPTION_API_KEY;
      else process.env.ADAPTION_API_KEY = prevKey;
    }
  });

  it("answers SRE Copilot questions via Adaption Labs Responses API", async () => {
    const prevKey = process.env.ADAPTION_API_KEY;
    process.env.ADAPTION_API_KEY = "pt_live_copilot_test_9999";
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: "resp_copilot_1",
          model: "gemma-4-26b-a4b-it",
          output_text: JSON.stringify({
            answer: "Confirmed by 240ms latency and 92% CPU spikes on Notification Service; scaling workers drains backlog safely.",
          }),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    try {
      const reply = await askIncidentAssistant({
        question: "What evidence confirms the root cause?",
        preferredModel: "gemma-4-26b-a4b-it",
        ctx: {
          incidentCode: "INC-2049",
          incidentTitle: "Notification latency anomaly",
          incidentSummary: "Latency 240ms, CPU 92%",
          severity: "critical",
          service: SAMPLE_SERVICE,
          dependencies: [],
          metrics: [],
          logs: [],
          evidence: [],
          historicalKb: [],
        },
      });
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      const [url, init] = fetchSpy.mock.calls[0];
      expect(String(url)).toBe("https://api.prod.adaptionlabs.ai/api/v1/responses");
      expect((init?.headers as Record<string, string>).Authorization).toBe(
        "Bearer pt_live_copilot_test_9999",
      );
      expect(reply.status).toBe("completed");
      expect(reply.model).toBe("gemma-4-26b-a4b-it");
      expect(reply.answer).toContain("240ms");
    } finally {
      fetchSpy.mockRestore();
      if (prevKey === undefined) delete process.env.ADAPTION_API_KEY;
      else process.env.ADAPTION_API_KEY = prevKey;
    }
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

  it("enforces 30s delay, human-rejection veto, and 2-attempt loop cap in autonomous escalation filter", () => {
    expect(AUTONOMOUS_ESCALATION_DELAY_MS).toBe(30_000);
    const now = Date.UTC(2026, 11, 5, 12, 0, 35);
    const eligible = filterEligibleEscalationIncidents({
      nowMs: now,
      rejectedIncidentIds: new Set(["inc-rejected"]),
      failedAttemptsByIncident: new Map([["inc-looping", 2]]),
      incidents: [
        { id: "inc-fresh", status: "DETECTED", detected_at: new Date(now - 12_000).toISOString() },
        { id: "inc-rejected", status: "DETECTED", detected_at: new Date(now - 45_000).toISOString() },
        { id: "inc-looping", status: "AWAITING_APPROVAL", detected_at: new Date(now - 45_000).toISOString() },
        { id: "inc-resolved", status: "RESOLVED", detected_at: new Date(now - 60_000).toISOString() },
        { id: "inc-ready", status: "AWAITING_APPROVAL", detected_at: new Date(now - 31_000).toISOString() },
      ],
    });
    expect(eligible.map((i) => i.id)).toEqual(["inc-ready"]);
  });

  it("encrypts Vercel tokens at rest and strips encrypted ciphertexts from browser payloads", () => {
    const cipher = encryptCloudSecret("vcp_secret_token_9999");
    expect(cipher.startsWith("v1:")).toBe(true);
    expect(cipher).not.toContain("vcp_secret_token_9999");
    expect(decryptCloudSecret(cipher)).toBe("vcp_secret_token_9999");

    const sanitized = sanitizeServiceForClient({
      ...SAMPLE_SERVICE,
      metadata: {
        vercel_project_id: "prj_123",
        vercel_team_id: "team_456",
        vercel_token_enc: cipher,
        vercel_token_hint: "••••9999",
      },
    });
    expect(sanitized.metadata.vercel_token_enc).toBeUndefined();
    expect(sanitized.metadata.vercel_configured).toBe(true);
    expect(sanitized.metadata.vercel_token_hint).toBe("••••9999");
  });

  it("synthesizes historical incident patterns via Adaption AI", async () => {
    const prevKey = process.env.ADAPTION_API_KEY;
    process.env.ADAPTION_API_KEY = "pt_live_history_test_1111";
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: "resp_hist_1",
          model: "gemma-4-26b-a4b-it",
          output_text: JSON.stringify({
            executive_summary: "Analyzed 3 historical incidents showing repeated sync health stalls on Backend-FixMyCmapus.",
            recurring_patterns: ["Latency spikes above 1500ms during cold DB queries"],
            effective_precedents: "scale_worker + warmup resolved prior latency stalls cleanly.",
            failed_approaches_to_avoid: "Repeated restart_service without async telemetry offload fails SLO.",
            recommended_lesson: "Offload synchronous metrics POST from /api/health.",
            pattern_confidence: "high",
          }),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    try {
      const analysis = await analyzeIncidentHistoryWithAdaption({
        currentIncident: {
          incident_code: "INC-2055",
          title: "Backend latency anomaly",
          severity: "high",
          summary: "1720ms latency",
          service_name: "Backend-FixMyCmapus",
        },
        pastIncidents: [
          {
            incident_code: "INC-2045",
            title: "Latency spike",
            status: "RESOLVED",
            severity: "high",
            ai_root_cause: "DB cold start",
            mttr_seconds: 120,
            detected_at: new Date().toISOString(),
          },
        ],
        pastRuns: [],
        kbEntries: [],
      });
      expect(analysis.status).toBe("completed");
      expect(analysis.model).toBe("gemma-4-26b-a4b-it");
      expect(analysis.recurring_patterns).toHaveLength(1);
    } finally {
      fetchSpy.mockRestore();
      if (prevKey === undefined) delete process.env.ADAPTION_API_KEY;
      else process.env.ADAPTION_API_KEY = prevKey;
    }
  });
});

describe("Smart Topology Architecture & Sketch Understanding", () => {
  it("classifies diverse components and auto-wires FixMyCampus -> Backend-FixMyCmapus -> DB/Cache", () => {
    const fe: MonitoredService = {
      ...SAMPLE_SERVICE,
      id: "fe-1",
      slug: "fixmycampus",
      name: "FixMyCampus",
      tier: "web",
      endpoint_url: "https://fixmycampus.vercel.app",
    };
    const api: MonitoredService = {
      ...SAMPLE_SERVICE,
      id: "api-1",
      slug: "backend-fixmycmapus",
      name: "Backend-FixMyCmapus",
      tier: "api",
      endpoint_url: "https://fixmycampus-backend.vercel.app/api/health",
    };
    const db: MonitoredService = {
      ...SAMPLE_SERVICE,
      id: "db-1",
      slug: "supabase-postgres",
      name: "Supabase Postgres DB",
      tier: "database",
      endpoint_url: null,
    };
    const cache: MonitoredService = {
      ...SAMPLE_SERVICE,
      id: "cache-1",
      slug: "redis-cache",
      name: "Redis Cache",
      tier: "cache",
      endpoint_url: null,
    };

    expect(classifyComponentRole(fe).role).toBe("frontend");
    expect(classifyComponentRole(api).role).toBe("api");
    expect(classifyComponentRole(db).role).toBe("database");
    expect(classifyComponentRole(cache).role).toBe("cache");

    const suggested = inferArchitecturePathsDeterministic([fe, api, db, cache]);
    expect(
      suggested.some(
        (e) => e.sourceServiceId === "fe-1" && e.targetServiceId === "api-1",
      ),
    ).toBe(true);
    expect(
      suggested.some(
        (e) =>
          e.sourceServiceId === "api-1" &&
          e.targetServiceId === "db-1" &&
          e.dependencyType === "database",
      ),
    ).toBe(true);
    expect(
      suggested.some(
        (e) => e.sourceServiceId === "api-1" && e.targetServiceId === "cache-1",
      ),
    ).toBe(true);
  });

  it("parses user-drawn arrow text sketches and computes ordered non-overlapping coordinates", () => {
    const parsed = parseTextArchitectureSketch(
      "Mobile App -> API Gateway -> Auth Service, Payment Service -> Postgres DB",
    );
    expect(parsed.nodes.map((n) => n.name)).toContain("API Gateway");
    expect(parsed.nodes.map((n) => n.name)).toContain("Postgres DB");
    expect(
      parsed.edges.some(
        (e) =>
          e.sourceName === "Payment Service" &&
          e.targetName === "Postgres DB" &&
          e.dependencyType === "database",
      ),
    ).toBe(true);

    const fe = { ...SAMPLE_SERVICE, id: "n1", name: "Web App", tier: "web" };
    const api = { ...SAMPLE_SERVICE, id: "n2", name: "Backend API", tier: "api" };
    const db = { ...SAMPLE_SERVICE, id: "n3", name: "Main DB", tier: "database" };
    const coords = computeLayeredTopologyPositions(
      [fe, api, db],
      [
        {
          id: "d1",
          source_service_id: "n1",
          target_service_id: "n2",
          dependency_type: "sync_http",
          criticality: "critical",
        },
        {
          id: "d2",
          source_service_id: "n2",
          target_service_id: "n3",
          dependency_type: "database",
          criticality: "critical",
        },
      ],
      true,
    );
    expect(coords.get("n1")!.x).toBeLessThan(coords.get("n2")!.x);
    expect(coords.get("n2")!.x).toBeLessThan(coords.get("n3")!.x);
  });
});

describe("Technical Server Operations PDF Report Generator", () => {
  it("builds a valid PDF 1.4 binary containing server metrics, topology, and Adaption audits", () => {
    const pdfBytes = buildTechnicalServerReportPdf({
      workspaceName: "CampusFix",
      workspaceSlug: "campusfix",
      environment: "production",
      generatedAtIso: "2026-12-05T16:00:00.000Z",
      thresholds: {
        cpuWarningPct: 80,
        memoryWarningPct: 85,
        latencyWarningMs: 2500,
        errorRateWarningPct: 1,
        autonomousSelfHeal: true,
      },
      kpis: {
        servicesCount: 2,
        healthyCount: 2,
        avgAvailabilityPct: 99.5,
        avgLatencyMs: 850,
        activeIncidentsCount: 0,
        resolvedIncidentsCount: 1,
        verifiedRecoveriesCount: 1,
        avgMttrSeconds: 82,
      },
      services: [
        {
          name: "Backend-FixMyCmapus",
          tier: "api",
          status: "healthy",
          endpointUrl: "https://fixmycampus-backend.vercel.app/api/health",
          availability: 99.5,
          latencyMs: 1200,
          cpuPct: 37,
          memoryPct: 14,
          errorRatePct: 0,
          activeVersion: "v1.0.0",
        },
      ],
      dependencies: [
        {
          sourceName: "FixMyCampus",
          targetName: "Backend-FixMyCmapus",
          dependencyType: "sync_http",
          criticality: "critical",
        },
      ],
      incidents: [
        {
          incidentCode: "INC-2059",
          serviceName: "Backend-FixMyCmapus",
          title: "CPU spike",
          severity: "high",
          status: "RESOLVED",
          mttrSeconds: 82,
          rootCause: "Worker threads overloaded",
          actionTaken: "restart_service (succeeded/passed)",
          adaptionScore: 95,
          adaptionVerdict: "PASS",
          adaptionModel: "qwen3.8-27b",
          adaptionCritique: "Grounded in metrics.",
        },
      ],
      benchmark: {
        datasetSize: 10,
        precisionPct: 100,
        recallPct: 83.3,
        f1Pct: 90.9,
        tp: 5,
        tn: 4,
        fp: 0,
        fn: 1,
      },
    });

    const text = Buffer.from(pdfBytes).toString("latin1");
    expect(text.startsWith("%PDF-1.4\n")).toBe(true);
    expect(text.trimEnd().endsWith("%%EOF")).toBe(true);
    expect(text).toContain("xref");
    expect(text).toContain("Backend-FixMyCmapus");
    expect(text).toContain("INC-2059");
    expect(text).toContain("Adaption AI Judge");
  });
});

describe("Real HTTP & Grafana k6 Stress Test Engine", () => {
  it("computes p95 latency accurately and rejects private SSRF targets", async () => {
    expect(percentile95([10, 20, 30, 40, 50, 60, 70, 80, 90, 100])).toBe(100);
    expect(percentile95([])).toBe(0);

    await expect(
      executeLiveHttpStressWaves({
        service: {
          ...SAMPLE_SERVICE,
          endpoint_url: "https://127.0.0.1/admin",
        },
        preset: "light",
      }),
    ).rejects.toThrow(/blocked/i);
  });

  it("reports missing Stack ID transparently and triggers k6 Cloud run when Stack ID exists", async () => {
    const prevToken = process.env.GRAFANA_K6_TOKEN;
    const prevStack = process.env.GRAFANA_K6_STACK_ID;
    process.env.GRAFANA_K6_TOKEN = "glsa_unit_test_dummy_token";
    delete process.env.GRAFANA_K6_STACK_ID;

    try {
      const noStack = await triggerGrafanaK6CloudRun({
        targetUrl: "https://fixmycampus.vercel.app",
        serviceName: "FixMyCampus",
        preset: "light",
      });
      expect(noStack.tokenConfigured).toBe(true);
      expect(noStack.triggered).toBe(false);
      expect(noStack.reason).toContain("X-Stack-Id");

      const fetchSpy = vi.spyOn(globalThis, "fetch");
      fetchSpy
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ value: [{ id: 101, name: "Default" }] }), {
            status: 200,
          }),
        )
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ id: 202 }), { status: 201 }),
        )
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ id: 303 }), { status: 200 }),
        );

      try {
        const withStack = await triggerGrafanaK6CloudRun({
          targetUrl: "https://fixmycampus.vercel.app",
          serviceName: "FixMyCampus",
          preset: "medium",
          stackIdOverride: "999111",
        });
        expect(withStack.triggered).toBe(true);
        expect(withStack.testRunId).toBe("303");
        expect(withStack.dashboardUrl).toBe("https://app.k6.io/runs/303");
      } finally {
        fetchSpy.mockRestore();
      }
    } finally {
      if (prevToken === undefined) delete process.env.GRAFANA_K6_TOKEN;
      else process.env.GRAFANA_K6_TOKEN = prevToken;
      if (prevStack === undefined) delete process.env.GRAFANA_K6_STACK_ID;
      else process.env.GRAFANA_K6_STACK_ID = prevStack;
    }
  });
});

describe("Global Server AI Assistant", () => {
  it("answers workspace-wide server questions via Adaption AI using live infrastructure context", async () => {
    const prevKey = process.env.ADAPTION_API_KEY;
    process.env.ADAPTION_API_KEY = "pt_live_server_chat_test";

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: "resp_srv_1",
          model: "gemma-4-26b-a4b-it",
          output_text: JSON.stringify({
            answer:
              "FixMyCampus is healthy (25ms), while Backend-FixMyCmapus had a temporary CPU spike that auto-healed cleanly.",
          }),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    try {
      const reply = await askServerAssistant({
        question: "How is my website doing right now?",
        ctx: {
          workspaceName: "CampusFix",
          environment: "production",
          autonomousSelfHeal: true,
          thresholds: {
            cpuWarningPct: 80,
            memoryWarningPct: 85,
            latencyWarningMs: 2500,
            errorRateWarningPct: 1,
          },
          services: [
            {
              name: "FixMyCampus",
              tier: "web",
              status: "healthy",
              endpointUrl: "https://fixmycampus.vercel.app",
              latencyMs: 25,
              cpuPct: 0,
              memoryPct: 0,
              errorRatePct: 0,
              availability: 100,
              activeVersion: "v1.0.0",
              telemetryMode: "external_probe",
            },
          ],
          topologyPaths: [
            {
              source: "FixMyCampus",
              target: "Backend-FixMyCmapus",
              type: "sync_http",
              criticality: "critical",
            },
          ],
          incidents: [],
          recentLogs: [],
          kbEntries: [],
        },
      });
      expect(reply.status).toBe("completed");
      expect(reply.model).toBe("gemma-4-26b-a4b-it");
      expect(reply.answer).toContain("FixMyCampus");
    } finally {
      fetchSpy.mockRestore();
      if (prevKey === undefined) delete process.env.ADAPTION_API_KEY;
      else process.env.ADAPTION_API_KEY = prevKey;
    }
  });
});
