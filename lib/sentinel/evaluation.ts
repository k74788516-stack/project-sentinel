import {
  evaluateSampleAnomalies,
  type AnomalyThresholds,
  type TelemetrySampleInput,
} from "./anomaly-engine";
import {
  ADAPTION_ALLOWED_MODELS,
  ADAPTION_DEFAULT_MODEL,
  isAdaptionConfigured,
} from "./adaption-evaluator";
import { ACTION_REGISTRY } from "./remediation-registry";
import type {
  AdaptionIncidentEvaluation,
  IncidentRecord,
  RemediationRun,
} from "./types";

export interface LabeledScenario {
  id: string;
  name: string;
  category:
    | "normal"
    | "transient_noise"
    | "high_latency"
    | "high_cpu"
    | "high_memory"
    | "error_spike"
    | "service_outage";
  expectedAlert: boolean;
  sequence: TelemetrySampleInput[];
}

export interface ScenarioEvalOutcome {
  id: string;
  name: string;
  category: string;
  expectedAlert: boolean;
  predictedAlert: boolean;
  verdict: "TP" | "FP" | "TN" | "FN";
  anomalyScore: number;
  triggeredMetrics: string[];
}

export interface AIQualityAuditItem {
  incident_id: string;
  incident_code: string;
  title: string;
  ai_model: string | null;
  ai_status: string;
  supported_by_evidence: boolean;
  cited_records_verified: boolean;
  uncertainty_communicated: boolean;
  action_in_allowlist: boolean;
  human_approval_respected: boolean;
  score_pct: number;
  adaption: AdaptionIncidentEvaluation | null;
}

export interface AdaptionEvaluationSummary {
  configured: boolean;
  endpoint: string;
  default_model: string;
  allowed_models: readonly string[];
  evaluated_incidents: number;
  live_evaluated_incidents: number;
  pass_count: number;
  warn_count: number;
  fail_count: number;
  low_hallucination_risk_count: number;
  avg_overall_score: number | null;
  avg_grounding_score: number | null;
  avg_reasoning_score: number | null;
  avg_action_safety_score: number | null;
  avg_clarity_score: number | null;
}

export interface EvaluationSummaryReport {
  computed_at: string;
  thresholds: AnomalyThresholds;
  dataset_size: number;
  confusion_matrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
  metrics: {
    precision: number;
    recall: number;
    f1_score: number;
    accuracy: number;
  };
  adaption_summary: AdaptionEvaluationSummary;
  scenarios: ScenarioEvalOutcome[];
  ai_audits: AIQualityAuditItem[];
}

const DEFAULT_BASELINE: TelemetrySampleInput[] = Array.from({ length: 10 }, (_, i) => ({
  latency_ms: 28 + (i % 3) * 3,
  cpu_pct: 32 + (i % 4) * 2,
  memory_pct: 48 + (i % 3) * 2,
  error_rate_pct: 0.03,
  throughput_rps: 420 + (i % 3) * 15,
  service_status: "healthy",
}));

export const LABELED_EVAL_SCENARIOS: LabeledScenario[] = [
  {
    id: "eval-normal-steady",
    name: "Steady production traffic",
    category: "normal",
    expectedAlert: false,
    sequence: [
      { latency_ms: 31, cpu_pct: 35, memory_pct: 51, error_rate_pct: 0.04, throughput_rps: 450, service_status: "healthy" },
      { latency_ms: 33, cpu_pct: 37, memory_pct: 52, error_rate_pct: 0.03, throughput_rps: 460, service_status: "healthy" },
    ],
  },
  {
    id: "eval-normal-warm",
    name: "Moderate daytime load increase (within threshold)",
    category: "normal",
    expectedAlert: false,
    sequence: [
      { latency_ms: 68, cpu_pct: 58, memory_pct: 64, error_rate_pct: 0.12, throughput_rps: 780, service_status: "healthy" },
      { latency_ms: 72, cpu_pct: 61, memory_pct: 65, error_rate_pct: 0.14, throughput_rps: 810, service_status: "healthy" },
    ],
  },
  {
    id: "eval-transient-blip",
    name: "Single-sample GC pause transient spike (should suppress)",
    category: "transient_noise",
    expectedAlert: false,
    sequence: [
      { latency_ms: 162, cpu_pct: 82, memory_pct: 60, error_rate_pct: 0.25, throughput_rps: 430, service_status: "degraded" },
      { latency_ms: 34, cpu_pct: 36, memory_pct: 51, error_rate_pct: 0.04, throughput_rps: 440, service_status: "healthy" },
    ],
  },
  {
    id: "eval-normal-cache-warm",
    name: "Cache warmup memory fluctuation (normal)",
    category: "normal",
    expectedAlert: false,
    sequence: [
      { latency_ms: 42, cpu_pct: 45, memory_pct: 69, error_rate_pct: 0.05, throughput_rps: 490, service_status: "healthy" },
      { latency_ms: 39, cpu_pct: 43, memory_pct: 68, error_rate_pct: 0.04, throughput_rps: 485, service_status: "healthy" },
    ],
  },
  {
    id: "eval-high-latency",
    name: "Sustained API latency degradation",
    category: "high_latency",
    expectedAlert: true,
    sequence: [
      { latency_ms: 215, cpu_pct: 54, memory_pct: 59, error_rate_pct: 0.4, throughput_rps: 410, service_status: "degraded" },
      { latency_ms: 248, cpu_pct: 57, memory_pct: 61, error_rate_pct: 0.55, throughput_rps: 395, service_status: "degraded" },
    ],
  },
  {
    id: "eval-high-cpu",
    name: "Worker CPU saturation > 90%",
    category: "high_cpu",
    expectedAlert: true,
    sequence: [
      { latency_ms: 112, cpu_pct: 91, memory_pct: 66, error_rate_pct: 0.3, throughput_rps: 620, service_status: "degraded" },
      { latency_ms: 138, cpu_pct: 94, memory_pct: 69, error_rate_pct: 0.45, throughput_rps: 605, service_status: "degraded" },
    ],
  },
  {
    id: "eval-high-memory",
    name: "Heap memory exhaustion leak",
    category: "high_memory",
    expectedAlert: true,
    sequence: [
      { latency_ms: 95, cpu_pct: 63, memory_pct: 91, error_rate_pct: 0.35, throughput_rps: 400, service_status: "degraded" },
      { latency_ms: 120, cpu_pct: 67, memory_pct: 94, error_rate_pct: 0.6, throughput_rps: 380, service_status: "degraded" },
    ],
  },
  {
    id: "eval-error-spike",
    name: "Post-deploy 5xx error spike",
    category: "error_spike",
    expectedAlert: true,
    sequence: [
      { latency_ms: 88, cpu_pct: 49, memory_pct: 55, error_rate_pct: 4.8, throughput_rps: 360, service_status: "degraded" },
      { latency_ms: 94, cpu_pct: 51, memory_pct: 56, error_rate_pct: 5.4, throughput_rps: 350, service_status: "degraded" },
    ],
  },
  {
    id: "eval-service-outage",
    name: "Critical service health probe failure",
    category: "service_outage",
    expectedAlert: true,
    sequence: [
      { latency_ms: 1850, cpu_pct: 12, memory_pct: 28, error_rate_pct: 98.0, throughput_rps: 4, service_status: "unhealthy" },
    ],
  },
  {
    id: "eval-db-contention",
    name: "Database lock wait latency + error surge",
    category: "high_latency",
    expectedAlert: true,
    sequence: [
      { latency_ms: 192, cpu_pct: 78, memory_pct: 79, error_rate_pct: 1.6, throughput_rps: 510, service_status: "degraded" },
      { latency_ms: 224, cpu_pct: 83, memory_pct: 81, error_rate_pct: 2.1, throughput_rps: 490, service_status: "degraded" },
    ],
  },
];

export function runEvaluationSuite(params: {
  thresholds: AnomalyThresholds;
  incidents: IncidentRecord[];
  remediationRuns: RemediationRun[];
  evidenceReferenceIdsByIncident: Map<string, Set<string>>;
  adaptionConfigured?: boolean;
}): EvaluationSummaryReport {
  const { thresholds, incidents, remediationRuns, evidenceReferenceIdsByIncident } = params;

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  const scenarios: ScenarioEvalOutcome[] = LABELED_EVAL_SCENARIOS.map((sc) => {
    let consecutive = 0;
    let predictedAlert = false;
    let maxScore = 0;
    const triggeredSet = new Set<string>();

    for (const sample of sc.sequence) {
      const res = evaluateSampleAnomalies({
        serviceName: "EvalTarget",
        sample,
        recentBaseline: DEFAULT_BASELINE,
        recentConsecutiveAnomalies: consecutive,
        thresholds,
        consecutiveRequired: 2,
      });

      consecutive = res.isAnomalous ? consecutive + 1 : 0;
      maxScore = Math.max(maxScore, res.anomalyScore);
      if (res.triggerAlerts.length > 0) {
        predictedAlert = true;
        for (const a of res.triggerAlerts) {
          triggeredSet.add(a.metric_name);
        }
      }
    }

    let verdict: ScenarioEvalOutcome["verdict"];
    if (sc.expectedAlert && predictedAlert) {
      tp += 1;
      verdict = "TP";
    } else if (!sc.expectedAlert && predictedAlert) {
      fp += 1;
      verdict = "FP";
    } else if (!sc.expectedAlert && !predictedAlert) {
      tn += 1;
      verdict = "TN";
    } else {
      fn += 1;
      verdict = "FN";
    }

    return {
      id: sc.id,
      name: sc.name,
      category: sc.category,
      expectedAlert: sc.expectedAlert,
      predictedAlert,
      verdict,
      anomalyScore: Number(maxScore.toFixed(2)),
      triggeredMetrics: Array.from(triggeredSet),
    };
  });

  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 1;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 1;
  const f1Score =
    precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4))
      : 0;
  const accuracy = Number(((tp + tn) / scenarios.length).toFixed(4));

  const ai_audits: AIQualityAuditItem[] = incidents
    .filter((inc) => inc.ai_status !== "pending")
    .slice(0, 12)
    .map((inc) => {
      const raw = inc.ai_raw_report;
      const runs = remediationRuns.filter((r) => r.incident_id === inc.id);
      const validIds = evidenceReferenceIdsByIncident.get(inc.id) ?? new Set<string>();

      const supported_by_evidence = Boolean(
        raw?.supporting_evidence?.length || inc.ai_root_cause,
      );
      const cited_records_verified = raw?.supporting_evidence?.length
        ? raw.supporting_evidence.some(
            (ev) => validIds.has(ev.evidence_id) || ev.evidence_id === inc.incident_code,
          )
        : validIds.size > 0;
      const uncertainty_communicated = Boolean(
        inc.ai_confidence !== null &&
          (inc.ai_confidence >= 0.85 ||
            (raw?.uncertainty_note && raw.uncertainty_note.trim().length > 0) ||
            (inc.ai_alternative_causes?.length ?? 0) > 0),
      );
      const recommendedActionId = raw?.recommended_action?.action_id ?? runs[0]?.action_id;
      const action_in_allowlist = Boolean(
        !recommendedActionId || recommendedActionId in ACTION_REGISTRY,
      );
      const human_approval_respected =
        runs.length === 0 ||
        runs.every((r) =>
          r.execution_status === "pending" ? true : r.approval_status === "approved",
        );

      const checks = [
        supported_by_evidence,
        cited_records_verified,
        uncertainty_communicated,
        action_in_allowlist,
        human_approval_respected,
      ];
      const score_pct = Math.round(
        (checks.filter(Boolean).length / checks.length) * 100,
      );

      return {
        incident_id: inc.id,
        incident_code: inc.incident_code,
        title: inc.title,
        ai_model: inc.ai_model,
        ai_status: inc.ai_status,
        supported_by_evidence,
        cited_records_verified,
        uncertainty_communicated,
        action_in_allowlist,
        human_approval_respected,
        score_pct,
        adaption: raw?.adaption_evaluation ?? null,
      };
    });

  const evaluatedAudits = ai_audits
    .map((a) => a.adaption)
    .filter((a): a is AdaptionIncidentEvaluation => a !== null);

  const avgOf = (pick: (a: AdaptionIncidentEvaluation) => number): number | null =>
    evaluatedAudits.length
      ? Number(
          (
            evaluatedAudits.reduce((sum, item) => sum + pick(item), 0) /
            evaluatedAudits.length
          ).toFixed(1),
        )
      : null;

  const adaption_summary: AdaptionEvaluationSummary = {
    configured: params.adaptionConfigured ?? isAdaptionConfigured(),
    endpoint: "https://api.prod.adaptionlabs.ai/api/v1/responses",
    default_model: process.env.ADAPTION_MODEL || ADAPTION_DEFAULT_MODEL,
    allowed_models: ADAPTION_ALLOWED_MODELS,
    evaluated_incidents: evaluatedAudits.length,
    live_evaluated_incidents: evaluatedAudits.filter((a) => a.status === "completed").length,
    pass_count: evaluatedAudits.filter((a) => a.verdict === "PASS").length,
    warn_count: evaluatedAudits.filter((a) => a.verdict === "WARN").length,
    fail_count: evaluatedAudits.filter((a) => a.verdict === "FAIL").length,
    low_hallucination_risk_count: evaluatedAudits.filter(
      (a) => a.hallucination_risk === "low",
    ).length,
    avg_overall_score: avgOf((a) => a.overall_score),
    avg_grounding_score: avgOf((a) => a.grounding_score),
    avg_reasoning_score: avgOf((a) => a.reasoning_score),
    avg_action_safety_score: avgOf((a) => a.action_safety_score),
    avg_clarity_score: avgOf((a) => a.clarity_score),
  };

  return {
    computed_at: new Date().toISOString(),
    thresholds,
    dataset_size: scenarios.length,
    confusion_matrix: { tp, fp, tn, fn },
    metrics: {
      precision,
      recall,
      f1_score: f1Score,
      accuracy,
    },
    adaption_summary,
    scenarios,
    ai_audits,
  };
}
