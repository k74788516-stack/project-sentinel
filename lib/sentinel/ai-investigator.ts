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
      diagnosis_category: "Busy Database Queue",
      strategy_title: `Refresh database connections for ${ctx.service.name}`,
      why_this_fits_issue:
        "The database queue is backed up. Refreshing stuck connections clears the jam quickly without cutting off active users.",
      automated_steps: [
        "Clear idle database connections",
        isExternal
          ? "Refresh server container and verify healthy response"
          : "Verify database pool load returns to normal",
      ],
      application_level_fix:
        "Set connection timeouts and keep the /api/health check lightweight.",
      safeguard_mechanism:
        "Runs safely through the approved action list and checks 3 health probes.",
    },
    scale_worker: {
      diagnosis_category: "High Server Load",
      strategy_title: `Add capacity & warm up ${ctx.service.name}`,
      why_this_fits_issue:
        "The server is working too hard on incoming requests. Adding extra capacity spreads the work out so responses stay fast.",
      automated_steps: [
        isExternal
          ? "Deploy fresh server instances and pre-warm 4 connections"
          : "Add +2 worker replicas to share load",
        "Confirm 3 live health checks pass cleanly",
      ],
      application_level_fix:
        "Move slow background jobs out of the main page or health request.",
      safeguard_mechanism:
        "Capped replica limit with automatic 3-probe health check.",
    },
    rollback_release: {
      diagnosis_category: "Recent Update Issue",
      strategy_title: `Undo latest update on ${ctx.service.name}`,
      why_this_fits_issue:
        "Errors started right after a new update. Switching back to the last working version fixes it faster than restarting broken code.",
      automated_steps: [
        isExternal
          ? "Switch production back to the last working Vercel version"
          : `Revert ${ctx.service.active_version} back to ${ctx.service.previous_stable_version}`,
        "Confirm 0% errors across 3 live health probes",
      ],
      application_level_fix:
        "Review recent code changes before re-publishing the update.",
      safeguard_mechanism:
        "Reverts only to a previously verified healthy deployment.",
    },
    drain_unhealthy_node: {
      diagnosis_category: "Unresponsive Server",
      strategy_title: `Replace slow instance for ${ctx.service.name}`,
      why_this_fits_issue:
        "One server stopped responding on time. Moving traffic to a fresh container restores normal speed right away.",
      automated_steps: [
        isExternal
          ? "Refresh production deployment on Vercel and check health"
          : "Move traffic off slow node to healthy servers",
        "Confirm 3 consecutive health checks pass",
      ],
      application_level_fix:
        "Add short request timeouts so one slow call cannot block the app.",
      safeguard_mechanism:
        "Stops safely after 2 tries so retries never loop forever.",
    },
    restart_service: {
      diagnosis_category: isExternal ? "Slow Response / Busy App" : "Busy App State",
      strategy_title: `Restart ${ctx.service.name} cleanly`,
      why_this_fits_issue:
        "The app got sluggish or stuck handling requests. A clean restart clears busy memory and restores normal speed.",
      automated_steps: [
        isExternal
          ? "Trigger fresh app rollout and warm up health endpoint"
          : "Restart service gracefully without dropping traffic",
        "Check 3 live probes to confirm recovery",
      ],
      application_level_fix:
        "Keep /api/health fast and send monitoring data in the background.",
      safeguard_mechanism:
        "Protected by duplicate-run lock and automatic health checks.",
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

  const isProbeOnly =
    ctx.service.telemetry_mode === "external_probe" &&
    !ctx.service.metadata?.runtime_telemetry;

  const boundedMetrics = ctx.metrics.slice(0, 8).map((m) => ({
    evidence_id: m.id,
    recorded_at: m.recorded_at,
    latency_ms: m.latency_ms,
    cpu_pct:
      isProbeOnly || m.cpu_pct === null || m.cpu_pct === undefined
        ? "Agent N/A"
        : m.cpu_pct,
    memory_pct:
      isProbeOnly || m.memory_pct === null || m.memory_pct === undefined
        ? "Agent N/A"
        : m.memory_pct,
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

  const prompt = `You are Project Sentinel's Autonomous SRE Investigation Engine.
Write in SIMPLE, PLAIN, NON-TECHNICAL ENGLISH so any everyday website owner immediately understands what broke and how we fix it.
Keep EVERY sentence short and crisp (under 22 words where possible). Avoid heavy jargon.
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
      telemetry_mode: ctx.service.telemetry_mode ?? "seed",
      cpu_pct:
        isProbeOnly || ctx.service.cpu_pct === null
          ? "Agent N/A"
          : ctx.service.cpu_pct,
      memory_pct:
        isProbeOnly || ctx.service.memory_pct === null
          ? "Agent N/A"
          : ctx.service.memory_pct,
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
    telemetryMode === "external_probe" && !runtimeTelemetry || params.ctx.service.cpu_pct === null
      ? "Agent N/A"
      : `${params.ctx.service.cpu_pct}%`;
  const memLabel =
    telemetryMode === "external_probe" && !runtimeTelemetry || params.ctx.service.memory_pct === null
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

export interface ServerAssistantContext {
  workspaceName: string;
  environment: string;
  autonomousSelfHeal: boolean;
  thresholds: {
    cpuWarningPct: number;
    memoryWarningPct: number;
    latencyWarningMs: number;
    errorRateWarningPct: number;
  };
  services: Array<{
    name: string;
    tier: string;
    status: string;
    endpointUrl: string | null;
    latencyMs: number;
    cpuPct: number;
    memoryPct: number;
    errorRatePct: number;
    availability: number;
    activeVersion: string;
    telemetryMode: string;
  }>;
  topologyPaths: Array<{ source: string; target: string; type: string; criticality: string }>;
  incidents: Array<{
    code: string;
    service: string;
    title: string;
    severity: string;
    status: string;
    mttrSeconds: number | null;
    rootCause: string | null;
    detectedAt: string;
  }>;
  recentLogs: Array<{ level: string; service: string; message: string; loggedAt: string }>;
  kbEntries: Array<{ service: string; pattern: string; action: string; seconds: number }>;
  historyMessages?: Array<{ role: "user" | "assistant"; text: string }>;
}

/**
 * Workspace-wide plain-English Server AI Chatbot powered by Adaption AI.
 * Answers any operator question across all connected websites, backends, topology paths,
 * active/past incidents, performance, and remediation actions.
 */
export async function askServerAssistant(params: {
  question: string;
  ctx: ServerAssistantContext;
  preferredModel?: string;
}): Promise<{ answer: string; model: string; status: "completed" | "fallback" }> {
  const apiKey = process.env.ADAPTION_API_KEY?.trim();
  const cleanQ = redactSensitiveText(params.question.trim());

  const activeIncs = params.ctx.incidents.filter(
    (i) => i.status !== "RESOLVED" && i.status !== "FAILED",
  );
  const healthyCount = params.ctx.services.filter((s) => s.status === "healthy").length;

  if (!apiKey) {
    return {
      answer: `Workspace ${params.ctx.workspaceName} currently has ${healthyCount}/${params.ctx.services.length} healthy services and ${activeIncs.length} open incident(s).${activeIncs[0] ? ` Active issue: ${activeIncs[0].code} on ${activeIncs[0].service} (${activeIncs[0].title}).` : " All monitored systems are currently healthy."}`,
      model: "deterministic-fallback-v1",
      status: "fallback",
    };
  }

  const instructions = `You are Project Sentinel's friendly, helpful Server AI Assistant powered by Adaption AI.
Answer ANY question the user asks about their entire server, websites, connected components, latency, CPU, crashes, topology paths, past issues, or how to prevent failures.
Speak in CLEAR, SIMPLE PLAIN ENGLISH (2 to 4 crisp sentences max) so even someone with zero technical background immediately understands.
Base your numbers and facts strictly on the live workspace snapshot below. Never invent metrics, shell commands, or API keys.
Respond strictly as valid JSON: { "answer": "your helpful plain-English answer" }`;

  const historySnippet = (params.ctx.historyMessages ?? [])
    .slice(-4)
    .map((m) => `${m.role === "user" ? "User" : "Assistant"}: ${redactSensitiveText(m.text)}`)
    .join("\n");

  const inputPrompt = `Workspace: ${params.ctx.workspaceName} (${params.ctx.environment}), Autonomous 30s Auto-Resolve: ${params.ctx.autonomousSelfHeal ? "ON" : "OFF"}
SLO Thresholds: CPU ${params.ctx.thresholds.cpuWarningPct}%, Memory ${params.ctx.thresholds.memoryWarningPct}%, Speed ${params.ctx.thresholds.latencyWarningMs}ms, Errors ${params.ctx.thresholds.errorRateWarningPct}%
Services (${params.ctx.services.length}):
${params.ctx.services.map((s) => `- ${s.name} [${s.tier}]: status=${s.status}, avail=${s.availability}%, latency=${s.latencyMs}ms, cpu=${s.cpuPct === null || (s.telemetryMode === "external_probe" && s.cpuPct === 0) ? "Agent N/A" : `${s.cpuPct}%`}, mem=${s.memoryPct === null || (s.telemetryMode === "external_probe" && s.memoryPct === 0) ? "Agent N/A" : `${s.memoryPct}%`}, err=${s.errorRatePct}%, version=${s.activeVersion}`).join("\n") || "None"}
Topology Connections: ${params.ctx.topologyPaths.map((p) => `${p.source} -> ${p.target} (${p.type})`).join(" | ") || "None mapped"}
Recent Incidents (${params.ctx.incidents.length}):
${params.ctx.incidents.slice(0, 6).map((i) => `- ${i.code} [${i.status}, ${i.severity}] ${i.service}: ${i.title}${i.rootCause ? ` | AI Cause: ${i.rootCause}` : ""}${i.mttrSeconds ? ` | Fixed in ${i.mttrSeconds}s` : ""}`).join("\n") || "None"}
Recent Events & Logs:
${params.ctx.recentLogs.slice(0, 6).map((l) => `- [${l.level}] ${l.service}: ${redactSensitiveText(l.message)}`).join("\n") || "None"}
Learned Fixes (Knowledge Base):
${params.ctx.kbEntries.slice(0, 4).map((k) => `- ${k.service}: ${k.pattern} -> ${k.action} (${k.seconds}s)`).join("\n") || "None"}
${historySnippet ? `\nRecent Chat History:\n${historySnippet}\n` : ""}
User Question: ${cleanQ}`;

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
      // Try next Adaption model
    }
  }

  return {
    answer: `Your workspace (${params.ctx.workspaceName}) has ${healthyCount}/${params.ctx.services.length} healthy components and ${activeIncs.length} open incident(s).${activeIncs[0] ? ` Latest active issue: ${activeIncs[0].code} on ${activeIncs[0].service}.` : ""}`,
    model: "deterministic-fallback-v1",
    status: "fallback",
  };
}
