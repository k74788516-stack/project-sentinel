import {
  AIInvestigationOutputSchema,
  type AIInvestigationOutput,
  type IncidentEvidence,
  type KnowledgeBaseEntry,
  type LogEntry,
  type MetricSample,
  type MonitoredService,
  type RemediationActionId,
} from "./types";
import { ACTION_REGISTRY } from "./remediation-registry";
import { redactSensitiveText } from "./security";
import {
  ADAPTION_ALLOWED_MODELS,
  ADAPTION_COPILOT_DEFAULT_MODEL,
  callAdaptionResponsesApi,
  extractAdaptionJsonObject,
} from "./adaption-evaluator";

export interface InvestigationContext {
  incidentCode: string;
  incidentTitle: string;
  incidentSummary: string;
  severity: string;
  service: MonitoredService;
  dependencies: string[];
  metrics: MetricSample[];
  logs: LogEntry[];
  evidence: IncidentEvidence[];
  historicalKb: KnowledgeBaseEntry[];
}

export interface InvestigationRunResult {
  report: AIInvestigationOutput;
  model: string;
  status: "completed" | "fallback";
  latencyMs: number;
  validationNotes: string[];
}

const GEMINI_TIMEOUT_MS = 18_000;

function pickDeterministicFallbackAction(ctx: InvestigationContext): RemediationActionId {
  const txt = `${ctx.incidentTitle} ${ctx.incidentSummary} ${ctx.logs.map((l) => l.message).join(" ")}`.toLowerCase();
  if (txt.includes("pool") || txt.includes("connection") || ctx.service.slug === "database-service") {
    return "recycle_connection_pool";
  }
  if (txt.includes("cpu") || txt.includes("queue") || ctx.service.slug === "background-worker") {
    return "scale_worker";
  }
  if (txt.includes("deploy") || txt.includes("regression") || txt.includes("error") || ctx.service.metadata?.persistent_fault) {
    return "rollback_release";
  }
  if (ctx.service.status === "unhealthy") {
    return "restart_service";
  }
  return "restart_service";
}

/**
 * Deterministic evidence-grounded fallback used ONLY if Gemini API is unreachable
 * or returns invalid schema output. Never mislabeled as live LLM output.
 */
export function buildFallbackInvestigation(
  ctx: InvestigationContext,
  reason: string,
): InvestigationRunResult {
  const actionId = pickDeterministicFallbackAction(ctx);
  const actionSpec = ACTION_REGISTRY[actionId];
  const citedEvidence = ctx.evidence.slice(0, 3).map((e) => ({
    evidence_type: e.evidence_type,
    evidence_id: e.reference_id,
    explanation: `${e.title}: ${e.summary}`,
  }));

  if (!citedEvidence.length && ctx.metrics.length) {
    const m = ctx.metrics[0];
    citedEvidence.push({
      evidence_type: "metric",
      evidence_id: m.id,
      explanation: `Latest sample recorded latency=${m.latency_ms}ms, cpu=${m.cpu_pct}%, error_rate=${m.error_rate_pct}%.`,
    });
  }

  if (!citedEvidence.length) {
    citedEvidence.push({
      evidence_type: "alert",
      evidence_id: ctx.incidentCode,
      explanation: `Observed incident summary: ${ctx.incidentSummary}`,
    });
  }

  const isExternal = Boolean(ctx.service.endpoint_url?.startsWith("https://"));
  const strategyByAction: Record<
    RemediationActionId,
    NonNullable<AIInvestigationOutput["smart_remediation_strategy"]>
  > = {
    recycle_connection_pool: {
      diagnosis_category: "Database Connection Pool Saturation",
      strategy_title: `Flush Stale DB Connections & Re-Warm ${ctx.service.name}`,
      why_this_fits_issue:
        "Telemetry shows elevated query queue latency and pool contention. Simply restarting pods blindly drops active requests, whereas recycling idle DB sockets clears leaked connections immediately.",
      automated_steps: [
        "Flush exhausted connection pool slots and re-bind database client pools",
        isExternal
          ? "Trigger controlled serverless container refresh + HTTP health pre-warm"
          : "Verify PgBouncer / pool saturation drops below 60% capacity",
      ],
      application_level_fix:
        "Bound max pool size, set statement/idle timeouts on Supabase/Postgres clients, and cache read-only /api/health checks.",
      safeguard_mechanism:
        "Server-side allowlist + 3-sample consecutive SLO verification prior to closure.",
    },
    scale_worker: {
      diagnosis_category: "Compute / CPU Concurrency Saturation",
      strategy_title: `Horizontal Capacity Expansion & Concurrent Warmup for ${ctx.service.name}`,
      why_this_fits_issue:
        "CPU/queue depth exceeded the SLO ceiling across consecutive samples. Scaling concurrency distributes workload across parallel workers instead of causing cold-start brownouts.",
      automated_steps: [
        isExternal
          ? "Trigger fresh Vercel production rollout + 4-way concurrent HTTPS warmup burst"
          : "Provision +2 worker replicas and rebalance incoming queue depth",
        "Verify CPU utilization and HTTP 200 stability across 3 probes",
      ],
      application_level_fix:
        "Move synchronous telemetry reporting or heavy work into background async workers so request threads stay non-blocking.",
      safeguard_mechanism:
        "Bounded replica cap (<= 12) + idempotency lock preventing duplicate scale storms.",
    },
    rollback_release: {
      diagnosis_category: "Deployment Regression / Error Surge",
      strategy_title: `Revert Regression on ${ctx.service.name} to Last Verified Artifact`,
      why_this_fits_issue:
        "Error rate or latency regressed after deployment. Restarting a broken release only loops the same bug, so rolling back to the prior stable artifact restores immediate stability.",
      automated_steps: [
        isExternal
          ? "Invoke Vercel Instant Rollback (or redeploy previous READY production artifact)"
          : `Revert ${ctx.service.active_version} to verified release ${ctx.service.previous_stable_version}`,
        "Confirm 0% error rate across 3 consecutive post-rollback probes",
      ],
      application_level_fix:
        "Inspect failing serializer/handler diff on recent deploy and gate rollout behind canary error-budget checks.",
      safeguard_mechanism:
        "Human approval gate / veto check + instant re-verify rollback verification.",
    },
    drain_unhealthy_node: {
      diagnosis_category: "Unhealthy Node / Upstream Timeout",
      strategy_title: `Isolate Degraded Instance & Recycle ${ctx.service.name} Compute`,
      why_this_fits_issue:
        "Active endpoint showed probe refusal or severe tail degradation. Draining shifts load off stuck containers while cycling healthy capacity cleanly.",
      automated_steps: [
        isExternal
          ? "Recycle degraded Vercel serverless deployment and validate HTTP 2xx health"
          : "Shift active traffic away from degraded node and provision clean instance",
        "Re-verify 3 consecutive probe responses",
      ],
      application_level_fix:
        "Add upstream timeout budgets, circuit breakers, and non-blocking /api/health checks so single stalls cannot wedge workers.",
      safeguard_mechanism:
        "SSRF-protected probe checks + single fallback cap preventing infinite retry loops.",
    },
    restart_service: {
      diagnosis_category: isExternal
        ? "External Serverless Degradation / Latency Spike"
        : "Process Stale State / Memory Pressure",
      strategy_title: `Controlled Instance Recycle & Live Health Verification on ${ctx.service.name}`,
      why_this_fits_issue:
        "Service exhibited transient hang, high heap/latency, or stalled sockets. Cycling instances cleanly clears memory fragmentation and resets blocked workers.",
      automated_steps: [
        isExternal
          ? "Recycle production containers via Vercel/Webhook + run multi-probe HTTP warmup"
          : "Perform rolling restart with graceful connection draining",
        "Confirm 3 consecutive healthy samples within SLO",
      ],
      application_level_fix:
        "Ensure /api/health performs lightweight non-blocking liveness checks and offload slow outbound calls asynchronously.",
      safeguard_mechanism:
        "Idempotency lock + strict operator approval & audit logging.",
    },
  };

  const report: AIInvestigationOutput = {
    incident_summary: `${ctx.incidentTitle} affecting ${ctx.service.name} (${ctx.severity.toUpperCase()} severity). ${ctx.incidentSummary}`,
    likely_root_cause:
      ctx.logs.find((l) => l.level === "ERROR" || l.level === "CRITICAL")?.message ??
      `Elevated resource/latency telemetry observed on ${ctx.service.name} relative to rolling baseline.`,
    confidence: ctx.evidence.length >= 2 ? 0.72 : 0.48,
    uncertainty_note: `Deterministic fallback synthesis active (${reason}). Operator verification recommended prior to approval.`,
    supporting_evidence: citedEvidence,
    alternative_causes: [
      "Upstream traffic burst exceeding provisioned concurrency",
      "Downstream dependency slowdown propagating across synchronous calls",
    ],
    recommended_action: {
      action_id: actionId,
      reason: `Selected ${actionSpec.label} from allowlist based on ${ctx.service.name} telemetry signature.`,
      expected_result: actionSpec.expected_effect,
      requires_approval: true,
    },
    smart_remediation_strategy: strategyByAction[actionId],
    verification_plan: [
      `Confirm ${ctx.service.name} health probe transitions to healthy`,
      "Verify response latency/CPU stabilizes over 3 consecutive samples",
      "Verify error rate stabilizes below workspace error threshold",
    ],
  };

  return {
    report,
    model: "deterministic-fallback-v1",
    status: "fallback",
    latencyMs: 1,
    validationNotes: [reason],
  };
}

function buildValidReferenceSet(ctx: InvestigationContext): Set<string> {
  const ids = new Set<string>();
  for (const e of ctx.evidence) ids.add(e.reference_id);
  for (const m of ctx.metrics) ids.add(m.id);
  for (const l of ctx.logs) ids.add(l.id);
  for (const k of ctx.historicalKb) ids.add(k.id);
  ids.add(ctx.incidentCode);
  return ids;
}

async function callGeminiJson(
  apiKey: string,
  model: string,
  prompt: string,
): Promise<{ text: string; model: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), GEMINI_TIMEOUT_MS);

  try {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
      {
        method: "POST",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          contents: [{ role: "user", parts: [{ text: prompt }] }],
          generationConfig: {
            responseMimeType: "application/json",
            temperature: 0.15,
            maxOutputTokens: 1400,
          },
        }),
      },
    );

    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      throw new Error(`Gemini HTTP ${res.status} on ${model}: ${redactSensitiveText(errBody.slice(0, 220))}`);
    }

    const payload = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const text = payload.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!text) {
      throw new Error(`Gemini returned empty candidate text on ${model}`);
    }
    return { text, model };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Executes evidence-grounded root-cause analysis using Gemini API with strict
 * Zod validation, cited evidence ID verification, allowlist enforcement, and bounded retries.
 */
export async function investigateIncidentWithGemini(
  ctx: InvestigationContext,
): Promise<InvestigationRunResult> {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return buildFallbackInvestigation(ctx, "GEMINI_API_KEY is not configured");
  }

  const allowedActionIds = Object.keys(ACTION_REGISTRY);
  const validRefs = buildValidReferenceSet(ctx);

  const boundedMetrics = ctx.metrics.slice(0, 8).map((m) => ({
    evidence_id: m.id,
    recorded_at: m.recorded_at,
    latency_ms: m.latency_ms,
    cpu_pct: m.cpu_pct,
    memory_pct: m.memory_pct,
    error_rate_pct: m.error_rate_pct,
    is_anomalous: m.is_anomalous,
    anomaly_score: m.anomaly_score,
  }));

  const boundedLogs = ctx.logs.slice(0, 8).map((l) => ({
    evidence_id: l.id,
    level: l.level,
    message: redactSensitiveText(l.message),
    request_id: l.request_id,
    logged_at: l.logged_at,
  }));

  const boundedEvidence = ctx.evidence.slice(0, 10).map((e) => ({
    evidence_type: e.evidence_type,
    evidence_id: e.reference_id,
    title: e.title,
    summary: e.summary,
  }));

  const boundedKb = ctx.historicalKb.slice(0, 4).map((k) => ({
    evidence_id: k.id,
    service_name: k.service_name,
    problem_pattern: k.problem_pattern,
    root_cause: k.root_cause,
    remediation_action: k.remediation_action,
    resolution_seconds: k.resolution_seconds,
  }));

  const prompt = `You are Project Sentinel's Autonomous SRE Root-Cause Investigation Engine.
Analyze ONLY the provided real operational evidence. Never fabricate metrics, logs, or evidence_id values.
If supporting evidence is thin or ambiguous, state uncertainty clearly in uncertainty_note and lower confidence.
You MUST recommend ONLY one action_id from this strict allowlist: ${JSON.stringify(allowedActionIds)}.
Never suggest shell commands or unrestricted actions.

INCIDENT:
${JSON.stringify(
  {
    incident_code: ctx.incidentCode,
    title: ctx.incidentTitle,
    summary: ctx.incidentSummary,
    severity: ctx.severity,
    service: {
      slug: ctx.service.slug,
      name: ctx.service.name,
      status: ctx.service.status,
      active_version: ctx.service.active_version,
      previous_stable_version: ctx.service.previous_stable_version,
      replica_count: ctx.service.replica_count,
      latency_ms: ctx.service.latency_ms,
      cpu_pct: ctx.service.cpu_pct,
      memory_pct: ctx.service.memory_pct,
      error_rate_pct: ctx.service.error_rate_pct,
      persistent_fault: Boolean(ctx.service.metadata?.persistent_fault),
    },
    dependencies: ctx.dependencies,
    evidence_records: boundedEvidence,
    recent_metrics: boundedMetrics,
    recent_logs: boundedLogs,
    historical_kb_context: boundedKb,
  },
  null,
  2,
)}

Respond strictly with a single JSON object matching this exact schema:
{
  "incident_summary": "string",
  "likely_root_cause": "string",
  "confidence": 0.0 to 1.0,
  "uncertainty_note": "string (empty if evidence is conclusive, otherwise explain gaps)",
  "supporting_evidence": [
    { "evidence_type": "metric|log|alert|dependency|historical_kb|probe", "evidence_id": "EXACT_ID_FROM_INPUT", "explanation": "string" }
  ],
  "alternative_causes": ["string"],
  "recommended_action": {
    "action_id": "one of ${allowedActionIds.join(" | ")}",
    "reason": "string",
    "expected_result": "string",
    "requires_approval": true
  },
  "smart_remediation_strategy": {
    "diagnosis_category": "short label for the exact technical failure class",
    "strategy_title": "custom issue-specific title tailored to THIS problem and tech stack",
    "why_this_fits_issue": "2-sentence plain-English explanation addressed to the operator explaining why this exact approach fixes this issue (instead of a blind restart)",
    "automated_steps": ["concrete automated step 1", "concrete automated step 2"],
    "application_level_fix": "specific code or architecture fix the developer should apply if root issue is in app code (e.g. non-blocking async telemetry, DB pooling, query optimization)",
    "safeguard_mechanism": "how Sentinel guarantees safety and rollback protection during recovery"
  },
  "verification_plan": ["string", "string", "string"]
}`;

  const candidates = [
    process.env.GEMINI_MODEL || "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-3.8-flash",
  ];
  const uniqueModels = Array.from(new Set(candidates));

  const start = Date.now();
  const validationNotes: string[] = [];

  for (const model of uniqueModels) {
    try {
      const { text } = await callGeminiJson(apiKey, model, prompt);
      const parsedRaw = JSON.parse(text);
      const parsed = AIInvestigationOutputSchema.safeParse(parsedRaw);

      if (!parsed.success) {
        validationNotes.push(
          `Schema validation rejected ${model}: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
        );
        continue;
      }

      // Cross-verify cited evidence IDs against actual workspace records
      const verifiedEvidence = parsed.data.supporting_evidence.filter((item) =>
        validRefs.has(item.evidence_id),
      );

      let report = parsed.data;
      if (verifiedEvidence.length === 0) {
        validationNotes.push(
          `Model ${model} cited unverified evidence IDs; attaching verified primary evidence and lowering confidence.`,
        );
        const fallbackEv = ctx.evidence.slice(0, 2).map((e) => ({
          evidence_type: e.evidence_type,
          evidence_id: e.reference_id,
          explanation: `${e.title}: ${e.summary}`,
        }));
        report = {
          ...report,
          confidence: Math.min(report.confidence, 0.55),
          uncertainty_note:
            report.uncertainty_note ||
            "Primary evidence IDs re-grounded against persisted telemetry records.",
          supporting_evidence: fallbackEv.length
            ? fallbackEv
            : [
                {
                  evidence_type: "alert",
                  evidence_id: ctx.incidentCode,
                  explanation: ctx.incidentSummary,
                },
              ],
        };
      } else {
        report = { ...report, supporting_evidence: verifiedEvidence };
      }

      // Always enforce server approval for remediation actions
      report = {
        ...report,
        recommended_action: {
          ...report.recommended_action,
          requires_approval: true,
        },
      };

      return {
        report,
        model,
        status: "completed",
        latencyMs: Date.now() - start,
        validationNotes,
      };
    } catch (err) {
      validationNotes.push(
        err instanceof Error ? redactSensitiveText(err.message) : "Unknown Gemini error",
      );
    }
  }

  return buildFallbackInvestigation(
    ctx,
    validationNotes.join(" | ") || "Gemini API temporarily unavailable",
  );
}

/**
 * Grounded conversational SRE copilot powered by Adaption Labs Responses API,
 * answering operator questions strictly from persisted incident telemetry & evidence.
 */
export async function askIncidentAssistant(params: {
  question: string;
  ctx: InvestigationContext;
  preferredModel?: string;
}): Promise<{ answer: string; model: string; status: "completed" | "fallback" }> {
  const apiKey = process.env.ADAPTION_API_KEY?.trim();
  const cleanQ = redactSensitiveText(params.question.trim());

  if (!apiKey) {
    return {
      answer: `Based on recorded evidence for ${params.ctx.incidentCode} (${params.ctx.service.name}): ${params.ctx.incidentSummary}. Recommended allowlisted action: ${pickDeterministicFallbackAction(params.ctx)}. (Adaption API key unavailable; deterministic summary returned.)`,
      model: "deterministic-fallback-v1",
      status: "fallback",
    };
  }

  const telemetryMode = params.ctx.service.telemetry_mode ?? "seed";
  const runtimeTelemetry = Boolean(params.ctx.service.metadata?.runtime_telemetry);
  const cpuLabel =
    telemetryMode === "external_probe" && !runtimeTelemetry
      ? "Agent N/A"
      : `${params.ctx.service.cpu_pct}%`;
  const memLabel =
    telemetryMode === "external_probe" && !runtimeTelemetry
      ? "Agent N/A"
      : `${params.ctx.service.memory_pct}%`;

  const instructions = `You are Project Sentinel's Autonomous SRE Operations Copilot powered by Adaption AI.
Answer the operator's question concisely (2-4 sentences max) using ONLY the incident telemetry, logs, dependencies, and Knowledge Base context provided.
If data is missing (or CPU/Memory is Agent N/A), state that explicitly. Never invent shell commands, unrecorded metrics, or credentials.
Respond strictly as valid JSON: { "answer": "concise technical answer grounded in the evidence" }`;

  const inputPrompt = `Incident: ${params.ctx.incidentCode} · ${params.ctx.incidentTitle} (${params.ctx.severity})
Service: ${params.ctx.service.name} (status=${params.ctx.service.status}, telemetry_mode=${telemetryMode}, latency=${params.ctx.service.latency_ms}ms, cpu=${cpuLabel}, mem=${memLabel}, err=${params.ctx.service.error_rate_pct}%, version=${params.ctx.service.active_version}, replicas=${params.ctx.service.replica_count})
Summary: ${params.ctx.incidentSummary}
Current AI Root Cause: ${params.ctx.evidence[0]?.summary ?? params.ctx.incidentSummary}
Dependencies: ${params.ctx.dependencies.join(", ") || "None"}
Recent Metrics: ${params.ctx.metrics.slice(0, 4).map((m) => `latency=${m.latency_ms}ms cpu=${telemetryMode === "external_probe" && !runtimeTelemetry ? "Agent N/A" : `${m.cpu_pct}%`} err=${m.error_rate_pct}%`).join(" | ") || "None"}
Recent Logs: ${params.ctx.logs.slice(0, 5).map((l) => `[${l.level}] ${redactSensitiveText(l.message)}`).join(" | ") || "None"}
Historical KB: ${params.ctx.historicalKb.slice(0, 2).map((k) => `${k.problem_pattern} -> ${k.remediation_action}`).join(" | ") || "None"}

Operator Question: ${cleanQ}`;

  const candidates = Array.from(
    new Set(
      [
        params.preferredModel,
        process.env.ADAPTION_COPILOT_MODEL,
        ADAPTION_COPILOT_DEFAULT_MODEL,
        ...ADAPTION_ALLOWED_MODELS,
      ].filter((m): m is string => Boolean(m && m.trim())),
    ),
  );

  for (const model of candidates) {
    try {
      const response = await callAdaptionResponsesApi({
        apiKey,
        model,
        instructions,
        input: inputPrompt,
        maxOutputTokens: 450,
      });

      const jsonText = extractAdaptionJsonObject(response.text);
      try {
        const parsed = JSON.parse(jsonText) as { answer?: unknown };
        if (typeof parsed.answer === "string" && parsed.answer.trim().length > 0) {
          return {
            answer: redactSensitiveText(parsed.answer.trim()),
            model: response.model,
            status: "completed",
          };
        }
      } catch {
        const plain = response.text.trim();
        if (plain.length >= 12) {
          return {
            answer: redactSensitiveText(plain),
            model: response.model,
            status: "completed",
          };
        }
      }
    } catch {
      // Try next Adaption fallback model
    }
  }

  return {
    answer: `Evidence summary for ${params.ctx.incidentCode}: ${params.ctx.incidentSummary}. Latest logs: ${params.ctx.logs[0]?.message ?? "none recorded"}.`,
    model: "deterministic-fallback-v1",
    status: "fallback",
  };
}
