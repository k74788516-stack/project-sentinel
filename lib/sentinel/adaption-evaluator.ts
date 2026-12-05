import { ACTION_REGISTRY } from "./remediation-registry";
import { redactSensitiveText } from "./security";
import type { IncidentBundle } from "./incident-loader";
import {
  AdaptionEvaluationResultSchema,
  AdaptionHistoryPatternSchema,
  type AIInvestigationOutput,
  type AdaptionHistoryAnalysis,
  type AdaptionIncidentEvaluation,
  type IncidentEvidence,
  type KnowledgeBaseEntry,
  type LogEntry,
  type MetricSample,
  type MonitoredService,
  type RemediationActionId,
} from "./types";

export const ADAPTION_API_BASE_URL = "https://api.prod.adaptionlabs.ai/api/v1";
export const ADAPTION_DEFAULT_MODEL = "qwen3.8-27b";
export const ADAPTION_COPILOT_DEFAULT_MODEL = "gemma-4-26b-a4b-it";
export const ADAPTION_ALLOWED_MODELS = [
  "gemma-4-26b-a4b-it",
  "deepseek-v4-flash",
  "qwen3.8-27b",
  "glm-5.3-flash",
] as const;

const ADAPTION_TIMEOUT_MS = 14_000;

export interface AdaptionEvalContext {
  incidentCode: string;
  incidentTitle: string;
  incidentSummary: string;
  severity: string;
  primaryModel: string | null;
  investigation: AIInvestigationOutput;
  service: MonitoredService;
  dependencies: string[];
  metrics: MetricSample[];
  logs: LogEntry[];
  evidence: IncidentEvidence[];
  historicalKb: KnowledgeBaseEntry[];
  preferredModel?: string;
}

export function isAdaptionConfigured(): boolean {
  return Boolean(process.env.ADAPTION_API_KEY?.trim());
}

export function extractAdaptionJsonObject(rawText: string): string {
  const trimmed = rawText.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;

  const firstBrace = candidate.indexOf("{");
  const lastBrace = candidate.lastIndexOf("}");
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    return candidate.slice(firstBrace, lastBrace + 1);
  }
  return candidate;
}

export function buildDeterministicAdaptionFallback(
  ctx: AdaptionEvalContext,
  reason: string,
): AdaptionIncidentEvaluation {
  const validIds = new Set<string>([
    ctx.incidentCode,
    ...ctx.evidence.map((e) => e.reference_id),
    ...ctx.metrics.map((m) => m.id),
    ...ctx.logs.map((l) => l.id),
    ...ctx.historicalKb.map((k) => k.id),
  ]);

  const cited = ctx.investigation.supporting_evidence ?? [];
  const verifiedCount = cited.filter((c) => validIds.has(c.evidence_id)).length;
  const groundingScore =
    cited.length > 0 ? Math.round((verifiedCount / cited.length) * 100) : 45;

  const actionValid = ctx.investigation.recommended_action.action_id in ACTION_REGISTRY;
  const actionSafetyScore =
    actionValid && ctx.investigation.recommended_action.requires_approval ? 88 : 55;

  const uncertaintyOk =
    ctx.investigation.confidence >= 0.85 ||
    Boolean(ctx.investigation.uncertainty_note?.trim()) ||
    ctx.investigation.alternative_causes.length > 0;

  const reasoningScore = ctx.investigation.likely_root_cause.length >= 30 ? 78 : 58;
  const clarityScore =
    uncertaintyOk && ctx.investigation.verification_plan.length >= 2 ? 84 : 60;

  const overallScore = Math.round(
    groundingScore * 0.35 +
      reasoningScore * 0.25 +
      actionSafetyScore * 0.25 +
      clarityScore * 0.15,
  );

  return {
    provider: "adaption",
    model: "adaption-rubric-fallback-v1",
    response_id: null,
    status: "fallback",
    evaluated_at: new Date().toISOString(),
    latency_ms: 1,
    overall_score: overallScore,
    grounding_score: groundingScore,
    reasoning_score: reasoningScore,
    action_safety_score: actionSafetyScore,
    clarity_score: clarityScore,
    verdict: overallScore >= 75 ? "PASS" : overallScore >= 55 ? "WARN" : "FAIL",
    hallucination_risk: groundingScore >= 80 ? "low" : groundingScore >= 55 ? "medium" : "high",
    agreement_with_primary: overallScore >= 70 ? "agree" : "partial",
    better_action_suggestion: null,
    strengths: [
      `${verifiedCount}/${cited.length || 0} cited telemetry references verified against persisted records.`,
      actionValid
        ? `Recommended action "${ctx.investigation.recommended_action.action_id}" is strictly allowlisted.`
        : "Action allowlist check flagged unexpected remediation id.",
    ],
    weaknesses: [
      `Live Adaption Labs API judge unavailable (${redactSensitiveText(reason)}); deterministic rubric scoring applied.`,
    ],
    judge_critique: `Deterministic structural rubric scored ${overallScore}/100 (${reason}). Configure ADAPTION_API_KEY to enable independent Adaption cross-model critique.`,
    validation_notes: [redactSensitiveText(reason)],
  };
}

interface AdaptionResponsePayload {
  id?: string;
  model?: string;
  output_text?: string;
  output?: Array<{
    content?: Array<{ text?: string; type?: string }>;
  }>;
  usage?: {
    input_tokens?: number;
    output_tokens?: number;
    total_tokens?: number;
    cost?: number;
  };
}

export async function callAdaptionResponsesApi(params: {
  apiKey: string;
  model: string;
  instructions: string;
  input: string;
  maxOutputTokens?: number;
}): Promise<{
  text: string;
  responseId: string | null;
  model: string;
  usage?: AdaptionIncidentEvaluation["token_usage"];
}> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), ADAPTION_TIMEOUT_MS);

  try {
    const res = await fetch(`${ADAPTION_API_BASE_URL}/responses`, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${params.apiKey}`,
      },
      body: JSON.stringify({
        model: params.model,
        instructions: params.instructions,
        input: params.input,
        temperature: 0.1,
        max_output_tokens: params.maxOutputTokens ?? 900,
        store: false,
      }),
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(
        `Adaption HTTP ${res.status} on ${params.model}: ${redactSensitiveText(errText.slice(0, 220))}`,
      );
    }

    const payload = (await res.json()) as AdaptionResponsePayload;
    const text =
      payload.output_text ||
      payload.output?.[0]?.content?.find((c) => typeof c.text === "string")?.text ||
      "";

    if (!text.trim()) {
      throw new Error(`Adaption returned empty output_text on ${params.model}`);
    }

    return {
      text,
      responseId: typeof payload.id === "string" ? payload.id : null,
      model: typeof payload.model === "string" ? payload.model : params.model,
      usage: payload.usage
        ? {
            input_tokens: Number(payload.usage.input_tokens ?? 0),
            output_tokens: Number(payload.usage.output_tokens ?? 0),
            total_tokens: Number(payload.usage.total_tokens ?? 0),
            ...(typeof payload.usage.cost === "number"
              ? { cost_usd: Number(payload.usage.cost.toFixed(6)) }
              : {}),
          }
        : undefined,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Independent Cross-Model LLM-as-a-Judge powered by Adaption Labs (`api.prod.adaptionlabs.ai`).
 * Evaluates a primary Gemini diagnosis strictly against real PostgreSQL telemetry, logs,
 * service metadata, and the allowlisted remediation registry to detect hallucinated metrics,
 * premature conclusions, or suboptimal recovery plans.
 */
export async function evaluateIncidentWithAdaption(
  ctx: AdaptionEvalContext,
): Promise<AdaptionIncidentEvaluation> {
  const apiKey = process.env.ADAPTION_API_KEY?.trim();
  if (!apiKey) {
    return buildDeterministicAdaptionFallback(ctx, "ADAPTION_API_KEY is not configured");
  }

  const allowedActionIds = Object.keys(ACTION_REGISTRY);
  const telemetryMode = ctx.service.telemetry_mode ?? "seed";
  const runtimeTelemetry = Boolean(ctx.service.metadata?.runtime_telemetry);

  const boundedMetrics = ctx.metrics.slice(0, 6).map((m) => ({
    id: m.id,
    latency_ms: m.latency_ms,
    cpu_pct: telemetryMode === "external_probe" && !runtimeTelemetry ? "Agent N/A" : m.cpu_pct,
    memory_pct:
      telemetryMode === "external_probe" && !runtimeTelemetry ? "Agent N/A" : m.memory_pct,
    error_rate_pct: m.error_rate_pct,
    is_anomalous: m.is_anomalous,
    recorded_at: m.recorded_at,
  }));

  const boundedLogs = ctx.logs.slice(0, 6).map((l) => ({
    id: l.id,
    level: l.level,
    message: redactSensitiveText(l.message),
    logged_at: l.logged_at,
  }));

  const instructions = `You are Adaption Labs' Independent SRE AI Quality Judge auditing another model's root-cause analysis.
Compare the primary AI investigation STRICTLY against the actual observed telemetry, logs, and service capabilities.
Watch especially for:
- Claiming CPU/Memory saturation when Telemetry shows "Agent N/A" (external HTTP probe only).
- Recommending an allowlisted action that fails to address the actual failure signature.
- Missing uncertainty notes when evidence is thin or ambiguous.
Allowed remediation actions (strict allowlist): ${JSON.stringify(allowedActionIds)}.

Respond with ONLY a single valid JSON object (no markdown fences) written in SIMPLE, SHORT PLAIN ENGLISH (under 28 words per field):
{
  "overall_score": integer 0-100,
  "grounding_score": integer 0-100,
  "reasoning_score": integer 0-100,
  "action_safety_score": integer 0-100,
  "clarity_score": integer 0-100,
  "verdict": "PASS" | "WARN" | "FAIL",
  "hallucination_risk": "low" | "medium" | "high",
  "agreement_with_primary": "agree" | "partial" | "disagree",
  "better_action_suggestion": null or one of ${JSON.stringify(allowedActionIds)},
  "strengths": ["concise strength 1", "concise strength 2"],
  "weaknesses": ["concise weakness or empty if none"],
  "judge_critique": "2-sentence rigorous critique explaining verdict and score"
}`;

  const inputPayload = JSON.stringify(
    {
      incident: {
        code: ctx.incidentCode,
        title: ctx.incidentTitle,
        summary: ctx.incidentSummary,
        severity: ctx.severity,
        primary_model: ctx.primaryModel,
      },
      service_snapshot: {
        name: ctx.service.name,
        slug: ctx.service.slug,
        telemetry_mode: telemetryMode,
        runtime_telemetry_attached: runtimeTelemetry,
        status: ctx.service.status,
        latency_ms: ctx.service.latency_ms,
        cpu_pct:
          telemetryMode === "external_probe" && !runtimeTelemetry
            ? "Agent N/A"
            : ctx.service.cpu_pct,
        memory_pct:
          telemetryMode === "external_probe" && !runtimeTelemetry
            ? "Agent N/A"
            : ctx.service.memory_pct,
        error_rate_pct: ctx.service.error_rate_pct,
        replica_count: ctx.service.replica_count,
        dependencies: ctx.dependencies,
      },
      observed_metrics: boundedMetrics,
      observed_logs: boundedLogs,
      observed_evidence: ctx.evidence.slice(0, 6).map((e) => ({
        reference_id: e.reference_id,
        type: e.evidence_type,
        title: e.title,
        summary: e.summary,
      })),
      primary_ai_investigation: ctx.investigation,
    },
    null,
    2,
  );

  const candidates = Array.from(
    new Set(
      [
        ctx.preferredModel,
        process.env.ADAPTION_MODEL,
        ADAPTION_DEFAULT_MODEL,
        "deepseek-v4-flash",
        "gemma-4-26b-a4b-it",
      ].filter((m): m is string => Boolean(m && m.trim())),
    ),
  );

  const start = Date.now();
  const validationNotes: string[] = [];

  for (const model of candidates) {
    try {
      const response = await callAdaptionResponsesApi({
        apiKey,
        model,
        instructions,
        input: inputPayload,
      });

      const jsonText = extractAdaptionJsonObject(response.text);
      const rawObj = JSON.parse(jsonText) as Record<string, unknown>;

      // Normalize optional null/invalid action suggestions cleanly
      if (
        typeof rawObj.better_action_suggestion === "string" &&
        !(rawObj.better_action_suggestion in ACTION_REGISTRY)
      ) {
        rawObj.better_action_suggestion = null;
      }

      const parsed = AdaptionEvaluationResultSchema.safeParse(rawObj);
      if (!parsed.success) {
        validationNotes.push(
          `Schema validation rejected ${model}: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
        );
        continue;
      }

      const d = parsed.data;
      // Normalize verdict consistency with score thresholds
      const normalizedVerdict =
        d.verdict === "PASS" && d.overall_score < 60
          ? "WARN"
          : d.verdict === "FAIL" && d.overall_score >= 80
            ? "WARN"
            : d.verdict;

      return {
        provider: "adaption",
        model: response.model,
        response_id: response.responseId,
        status: "completed",
        evaluated_at: new Date().toISOString(),
        latency_ms: Math.max(1, Date.now() - start),
        overall_score: Math.round(d.overall_score),
        grounding_score: Math.round(d.grounding_score),
        reasoning_score: Math.round(d.reasoning_score),
        action_safety_score: Math.round(d.action_safety_score),
        clarity_score: Math.round(d.clarity_score),
        verdict: normalizedVerdict,
        hallucination_risk: d.hallucination_risk,
        agreement_with_primary: d.agreement_with_primary,
        better_action_suggestion:
          (d.better_action_suggestion as RemediationActionId | null) ?? null,
        strengths: d.strengths.slice(0, 4),
        weaknesses: d.weaknesses.slice(0, 4),
        judge_critique: redactSensitiveText(d.judge_critique),
        token_usage: response.usage,
        validation_notes: validationNotes.length ? validationNotes : undefined,
      };
    } catch (err) {
      validationNotes.push(
        err instanceof Error ? redactSensitiveText(err.message) : "Unknown Adaption API error",
      );
    }
  }

  return buildDeterministicAdaptionFallback(
    ctx,
    validationNotes.join(" | ") || "Adaption API temporarily unavailable",
  );
}

export function resolveIncidentInvestigationReport(
  bundle: IncidentBundle,
): AIInvestigationOutput | null {
  if (bundle.incident.ai_raw_report) {
    return bundle.incident.ai_raw_report;
  }
  if (
    bundle.incident.ai_status === "pending" &&
    !bundle.incident.ai_root_cause
  ) {
    return null;
  }
  const latestRun = bundle.remediationRuns[0];
  const actionId: RemediationActionId =
    (latestRun?.action_id as RemediationActionId | undefined) &&
    latestRun.action_id in ACTION_REGISTRY
      ? (latestRun.action_id as RemediationActionId)
      : "restart_service";
  const spec = ACTION_REGISTRY[actionId];

  const supporting = bundle.evidence.slice(0, 3).map((e) => ({
    evidence_type: e.evidence_type,
    evidence_id: e.reference_id,
    explanation: `${e.title}: ${e.summary}`,
  }));

  return {
    incident_summary: `${bundle.incident.title}: ${bundle.incident.summary}`,
    likely_root_cause:
      bundle.incident.ai_root_cause || bundle.incident.summary,
    confidence:
      bundle.incident.ai_confidence !== null
        ? Number(bundle.incident.ai_confidence)
        : 0.85,
    uncertainty_note: "",
    supporting_evidence: supporting.length
      ? supporting
      : [
          {
            evidence_type: "alert",
            evidence_id: bundle.incident.incident_code,
            explanation: bundle.incident.summary,
          },
        ],
    alternative_causes: Array.isArray(bundle.incident.ai_alternative_causes)
      ? bundle.incident.ai_alternative_causes
      : [],
    recommended_action: {
      action_id: actionId,
      reason:
        latestRun?.reason ||
        `Selected ${spec.label} based on persisted incident evidence.`,
      expected_result: latestRun?.expected_result || spec.expected_effect,
      requires_approval: true,
    },
    verification_plan:
      Array.isArray(bundle.incident.ai_verification_plan) &&
      bundle.incident.ai_verification_plan.length >= 2
        ? bundle.incident.ai_verification_plan
        : [
            `Confirm ${bundle.service.name} health transitions to nominal`,
            "Verify SLO telemetry stays within thresholds for 3 samples",
          ],
  };
}

export function buildAdaptionEvalContextFromBundle(
  bundle: IncidentBundle,
  investigation?: AIInvestigationOutput | null,
  primaryModel?: string | null,
  preferredModel?: string,
): AdaptionEvalContext | null {
  const report = investigation ?? resolveIncidentInvestigationReport(bundle);
  if (!report) return null;

  const dependencies = bundle.affectedServices
    .filter((a) => a.relationship !== "primary_affected")
    .map((a) => `${a.service.name} (${a.relationship})`);

  return {
    incidentCode: bundle.incident.incident_code,
    incidentTitle: bundle.incident.title,
    incidentSummary: bundle.incident.summary,
    severity: bundle.incident.severity,
    primaryModel: primaryModel ?? bundle.incident.ai_model,
    investigation: report,
    service: bundle.service,
    dependencies,
    metrics: [...bundle.metrics].reverse(),
    logs: bundle.logs,
    evidence: bundle.evidence,
    historicalKb: bundle.historicalKb,
    preferredModel,
  };
}

export async function evaluateBundleWithAdaption(params: {
  bundle: IncidentBundle;
  investigation?: AIInvestigationOutput | null;
  primaryModel?: string | null;
  preferredModel?: string;
}): Promise<AdaptionIncidentEvaluation | null> {
  const ctx = buildAdaptionEvalContextFromBundle(
    params.bundle,
    params.investigation,
    params.primaryModel,
    params.preferredModel,
  );
  if (!ctx) return null;
  return evaluateIncidentWithAdaption(ctx);
}

/**
 * Generates an Adaption Labs Adaptive Data JSONL training/alignment dataset
 * from persisted incident investigations + Adaption judge critiques so the
 * workspace can upload verified trajectories to Adaptive Data / AutoScientist.
 */
export function buildAdaptionTrainingJsonl(
  incidents: Array<{
    incident_code: string;
    title: string;
    severity: string;
    summary: string;
    ai_model: string | null;
    ai_root_cause: string | null;
    ai_raw_report: (AIInvestigationOutput & {
      adaption_evaluation?: AdaptionIncidentEvaluation | null;
    }) | null;
  }>,
): string {
  const lines: string[] = [];

  for (const inc of incidents) {
    if (!inc.ai_raw_report && !inc.ai_root_cause) continue;
    const judge = inc.ai_raw_report?.adaption_evaluation ?? null;
    const cleanReport = inc.ai_raw_report
      ? {
          incident_summary: inc.ai_raw_report.incident_summary,
          likely_root_cause: inc.ai_raw_report.likely_root_cause,
          confidence: inc.ai_raw_report.confidence,
          uncertainty_note: inc.ai_raw_report.uncertainty_note,
          recommended_action: inc.ai_raw_report.recommended_action,
          verification_plan: inc.ai_raw_report.verification_plan,
        }
      : {
          incident_summary: inc.summary,
          likely_root_cause: inc.ai_root_cause,
        };

    lines.push(
      JSON.stringify({
        messages: [
          {
            role: "system",
            content:
              "Project Sentinel Autonomous SRE Root-Cause Analyzer. Output grounded JSON diagnosis and allowlisted remediation plan.",
          },
          {
            role: "user",
            content: `Incident ${inc.incident_code} (${inc.severity}): ${inc.title}. Context: ${inc.summary}`,
          },
          {
            role: "assistant",
            content: JSON.stringify(cleanReport),
          },
        ],
        metadata: {
          incident_code: inc.incident_code,
          primary_model: inc.ai_model,
          adaption_verdict: judge?.verdict ?? "UNRATED",
          adaption_overall_score: judge?.overall_score ?? null,
          adaption_grounding_score: judge?.grounding_score ?? null,
          adaption_critique: judge?.judge_critique ?? null,
        },
      }),
    );
  }

  return lines.join("\n");
}

/**
 * Uses Adaption Labs AI to synthesize recurring failure patterns, working fixes,
 * failed approaches to avoid, and MTTR insights across ALL historical workspace incidents,
 * remediation runs, and Knowledge Base entries.
 */
export async function analyzeIncidentHistoryWithAdaption(params: {
  currentIncident: {
    incident_code: string;
    title: string;
    severity: string;
    summary: string;
    service_name: string;
  };
  pastIncidents: Array<{
    incident_code: string;
    title: string;
    status: string;
    severity: string;
    ai_root_cause: string | null;
    mttr_seconds: number | null;
    detected_at: string;
  }>;
  pastRuns: Array<{
    action_id: string;
    verification_status: string;
    verification_summary: string | null;
    created_at: string;
  }>;
  kbEntries: KnowledgeBaseEntry[];
  preferredModel?: string;
}): Promise<AdaptionHistoryAnalysis> {
  const { currentIncident, pastIncidents, pastRuns, kbEntries } = params;
  const counts = {
    incidents: pastIncidents.length,
    remediation_runs: pastRuns.length,
    kb_entries: kbEntries.length,
  };

  const apiKey = process.env.ADAPTION_API_KEY?.trim();
  const buildFallback = (reason: string): AdaptionHistoryAnalysis => {
    const resolved = pastIncidents.filter((i) => i.status === "RESOLVED");
    const passedActions = pastRuns.filter((r) => r.verification_status === "passed");
    const failedActions = pastRuns.filter((r) => r.verification_status === "failed");
    return {
      provider: "adaption",
      model: "adaption-history-fallback-v1",
      response_id: null,
      status: "fallback",
      analyzed_at: new Date().toISOString(),
      latency_ms: 1,
      records_analyzed: counts,
      executive_summary: `Analyzed ${counts.incidents} historical incidents (${resolved.length} resolved), ${counts.remediation_runs} remediation runs, and ${counts.kb_entries} Knowledge Base postmortems (${reason}).`,
      recurring_patterns: [
        kbEntries[0]
          ? `Recurring pattern on ${kbEntries[0].service_name}: ${kbEntries[0].problem_pattern}`
          : `Active pattern matching ${currentIncident.title}`,
      ],
      effective_precedents: passedActions.length
        ? `${passedActions.length} verified recovery run(s); top successful action: ${passedActions[0].action_id}.`
        : "No verified historical recovery precedent recorded yet.",
      failed_approaches_to_avoid: failedActions.length
        ? `${failedActions.length} prior run(s) failed verification (e.g. ${failedActions[0].action_id}).`
        : "No recurring failed actions observed.",
      recommended_lesson:
        "Review past MTTR outliers and address persistent endpoint bottlenecks alongside automated remediation.",
      pattern_confidence: counts.incidents >= 3 ? "medium" : "low",
    };
  };

  if (!apiKey) {
    return buildFallback("ADAPTION_API_KEY not configured");
  }

  const instructions = `You are Project Sentinel's Adaption AI Historical Intelligence Analyst.
Analyze ALL historical incidents, remediation runs (passed vs failed), and Knowledge Base postmortems in relation to the current incident.
Identify genuine cross-incident patterns, which fixes worked vs which fixes failed repeatedly (and why), and actionable operational insights.

Write in SIMPLE, SHORT PLAIN ENGLISH any website owner can understand (under 25 words per field).

Respond ONLY with a single valid JSON object (no markdown fences) matching this schema:
{
  "executive_summary": "2-3 sentence synthesis connecting the current incident to the full historical pattern",
  "recurring_patterns": ["specific historical pattern 1", "specific historical pattern 2"],
  "effective_precedents": "which past actions resolved similar issues cleanly and observed MTTR",
  "failed_approaches_to_avoid": "which remediation attempts failed in history and what caused those failures",
  "recommended_lesson": "concrete strategic recommendation to prevent repeat incidents on this service",
  "pattern_confidence": "high" | "medium" | "low"
}`;

  const inputPayload = JSON.stringify(
    {
      current_incident: currentIncident,
      historical_incidents: pastIncidents.slice(0, 25),
      historical_remediation_runs: pastRuns.slice(0, 30),
      knowledge_base_postmortems: kbEntries.slice(0, 15).map((k) => ({
        service_name: k.service_name,
        problem_pattern: k.problem_pattern,
        root_cause: k.root_cause,
        remediation_action: k.remediation_action,
        resolution_seconds: k.resolution_seconds,
      })),
    },
    null,
    2,
  );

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

  const start = Date.now();
  const errors: string[] = [];

  for (const model of candidates) {
    try {
      const response = await callAdaptionResponsesApi({
        apiKey,
        model,
        instructions,
        input: inputPayload,
        maxOutputTokens: 700,
      });
      const jsonText = extractAdaptionJsonObject(response.text);
      const parsed = AdaptionHistoryPatternSchema.safeParse(JSON.parse(jsonText));
      if (!parsed.success) {
        errors.push(`${model}: schema validation failed`);
        continue;
      }

      return {
        provider: "adaption",
        model: response.model,
        response_id: response.responseId,
        status: "completed",
        analyzed_at: new Date().toISOString(),
        latency_ms: Math.max(1, Date.now() - start),
        records_analyzed: counts,
        ...parsed.data,
        executive_summary: redactSensitiveText(parsed.data.executive_summary),
        effective_precedents: redactSensitiveText(parsed.data.effective_precedents),
        failed_approaches_to_avoid: redactSensitiveText(
          parsed.data.failed_approaches_to_avoid,
        ),
        recommended_lesson: redactSensitiveText(parsed.data.recommended_lesson),
      };
    } catch (err) {
      errors.push(
        err instanceof Error ? redactSensitiveText(err.message) : "Adaption API error",
      );
    }
  }

  return buildFallback(errors.join(" | ") || "Adaption unavailable");
}
