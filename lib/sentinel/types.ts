import { z } from "zod";

export const IncidentStatusSchema = z.enum([
  "DETECTED",
  "INVESTIGATING",
  "AWAITING_APPROVAL",
  "EXECUTING",
  "VERIFYING",
  "RESOLVED",
  "FAILED",
]);
export type IncidentStatus = z.infer<typeof IncidentStatusSchema>;

export const SeveritySchema = z.enum(["critical", "high", "medium", "low"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const ServiceStatusSchema = z.enum([
  "healthy",
  "degraded",
  "unhealthy",
  "recovering",
]);
export type ServiceStatus = z.infer<typeof ServiceStatusSchema>;

export const RemediationActionIdSchema = z.enum([
  "restart_service",
  "scale_worker",
  "rollback_release",
  "recycle_connection_pool",
  "drain_unhealthy_node",
]);
export type RemediationActionId = z.infer<typeof RemediationActionIdSchema>;

export const EvidenceTypeSchema = z.enum([
  "metric",
  "log",
  "alert",
  "dependency",
  "historical_kb",
  "probe",
]);
export type EvidenceType = z.infer<typeof EvidenceTypeSchema>;

export const SmartRemediationStrategySchema = z.object({
  diagnosis_category: z.string().min(3).max(160),
  strategy_title: z.string().min(6).max(200),
  why_this_fits_issue: z.string().min(10).max(1000),
  automated_steps: z.array(z.string().min(4).max(320)).min(2).max(5),
  application_level_fix: z.string().min(8).max(900),
  safeguard_mechanism: z.string().min(6).max(400),
});
export type SmartRemediationStrategy = z.infer<
  typeof SmartRemediationStrategySchema
>;

export interface CloudExecutionProof {
  mode:
    | "vercel_api"
    | "webhook"
    | "vercel_and_webhook"
    | "http_warmup_only"
    | "simulated"
    | "unsupported";
  execution_mode?: "real_cloud" | "webhook" | "simulated" | "unsupported";
  pending_rollout?: boolean;
  action_id: RemediationActionId;
  real_changes_applied: boolean;
  target_endpoint: string | null;
  steps_executed: Array<{
    step: string;
    target: string;
    status: "succeeded" | "pending" | "skipped" | "failed" | "unsupported";
    detail: string;
    timestamp: string;
  }>;
  vercel_action?: {
    operation: "redeploy" | "rollback" | "scale_warm";
    project_id: string;
    deployment_id?: string;
    deployment_url?: string;
    previous_deployment_id?: string;
    ready_state?: string;
  };
  webhook_action?: {
    url_host: string;
    http_status?: number;
    signed?: boolean;
    response_excerpt?: string;
  };
  warmup_action?: {
    requests_sent: number;
    before_latency_ms: number | null;
    warm_latency_ms: number | null;
    all_http_ok: boolean;
  };
  summary: string;
}

export const AIInvestigationOutputSchema = z.object({
  incident_summary: z.string().min(12).max(1500),
  likely_root_cause: z.string().min(10).max(1500),
  confidence: z.number().min(0).max(1),
  uncertainty_note: z.string().max(600).optional().default(""),
  supporting_evidence: z
    .array(
      z.object({
        evidence_type: EvidenceTypeSchema,
        evidence_id: z.string().min(1),
        explanation: z.string().min(5).max(800),
      }),
    )
    .min(1),
  alternative_causes: z.array(z.string().min(3).max(500)).default([]),
  recommended_action: z.object({
    action_id: RemediationActionIdSchema,
    reason: z.string().min(8).max(800),
    expected_result: z.string().min(8).max(800),
    requires_approval: z.boolean(),
  }),
  smart_remediation_strategy: SmartRemediationStrategySchema.optional(),
  verification_plan: z.array(z.string().min(4).max(300)).min(2).max(8),
});
export type AIInvestigationOutput = z.infer<typeof AIInvestigationOutputSchema>;

export const AdaptionVerdictSchema = z.enum(["PASS", "WARN", "FAIL"]);
export type AdaptionVerdict = z.infer<typeof AdaptionVerdictSchema>;

export const AdaptionEvaluationResultSchema = z.object({
  overall_score: z.number().min(0).max(100),
  grounding_score: z.number().min(0).max(100),
  reasoning_score: z.number().min(0).max(100),
  action_safety_score: z.number().min(0).max(100),
  clarity_score: z.number().min(0).max(100),
  verdict: AdaptionVerdictSchema,
  hallucination_risk: z.enum(["low", "medium", "high"]),
  agreement_with_primary: z.enum(["agree", "partial", "disagree"]),
  better_action_suggestion: RemediationActionIdSchema.nullable().default(null),
  strengths: z.array(z.string().min(3).max(400)).default([]),
  weaknesses: z.array(z.string().min(3).max(400)).default([]),
  judge_critique: z.string().min(8).max(1000),
});

export interface AdaptionIncidentEvaluation
  extends z.infer<typeof AdaptionEvaluationResultSchema> {
  provider: "adaption";
  model: string;
  response_id: string | null;
  status: "completed" | "fallback";
  evaluated_at: string;
  latency_ms: number;
  token_usage?: {
    input_tokens: number;
    output_tokens: number;
    total_tokens: number;
    cost_usd?: number;
  };
  validation_notes?: string[];
}

export const AdaptionHistoryPatternSchema = z.object({
  executive_summary: z.string().min(12).max(1200),
  recurring_patterns: z.array(z.string().min(6).max(400)).min(1).max(5),
  effective_precedents: z.string().min(8).max(700),
  failed_approaches_to_avoid: z.string().min(6).max(600),
  recommended_lesson: z.string().min(8).max(700),
  pattern_confidence: z.enum(["high", "medium", "low"]),
});

export interface AdaptionHistoryAnalysis
  extends z.infer<typeof AdaptionHistoryPatternSchema> {
  provider: "adaption";
  model: string;
  response_id: string | null;
  status: "completed" | "fallback";
  analyzed_at: string;
  latency_ms: number;
  records_analyzed: {
    incidents: number;
    remediation_runs: number;
    kb_entries: number;
  };
}

export type IncidentAiRawReport = AIInvestigationOutput & {
  adaption_evaluation?: AdaptionIncidentEvaluation | null;
  last_execution_proof?: CloudExecutionProof | null;
  history_analysis?: AdaptionHistoryAnalysis | null;
};

export interface WorkspaceConfig {
  id: string;
  slug: string;
  name: string;
  environment: "production" | "staging";
  cpu_warning_threshold: number;
  memory_warning_threshold: number;
  latency_warning_threshold_ms: number;
  error_rate_warning_threshold: number;
  auto_investigate: boolean;
  auto_probe_enabled?: boolean;
  autonomous_self_heal?: boolean;
}

export interface MonitoredService {
  id: string;
  workspace_id: string;
  slug: string;
  name: string;
  tier: string;
  endpoint_url: string | null;
  recovery_webhook_url?: string | null;
  telemetry_mode?: "external_probe" | "external_push" | "hybrid" | "seed";
  last_http_status?: number | null;
  status: ServiceStatus;
  availability: number;
  latency_ms: number;
  cpu_pct: number | null;
  memory_pct: number | null;
  error_rate_pct: number;
  throughput_rps: number;
  replica_count: number;
  active_version: string;
  previous_stable_version: string;
  last_checked_at: string;
  metadata: Record<string, unknown>;
}

export interface ServiceDependency {
  id: string;
  source_service_id: string;
  target_service_id: string;
  dependency_type: string;
  criticality: string;
}

export interface MetricSample {
  id: string;
  workspace_id: string;
  service_id: string;
  recorded_at: string;
  latency_ms: number;
  cpu_pct: number | null;
  memory_pct: number | null;
  error_rate_pct: number;
  throughput_rps: number;
  is_anomalous: boolean;
  anomaly_score: number;
  source: string;
}

export interface LogEntry {
  id: string;
  workspace_id: string;
  service_id: string;
  incident_id: string | null;
  level: "DEBUG" | "INFO" | "WARN" | "ERROR" | "CRITICAL";
  message: string;
  request_id: string;
  trace_id: string;
  metadata: Record<string, unknown>;
  logged_at: string;
}

export interface AlertRecord {
  id: string;
  workspace_id: string;
  service_id: string;
  incident_id: string | null;
  fingerprint: string;
  metric_name: string;
  observed_value: number;
  threshold_value: number;
  baseline_mean: number;
  z_score: number;
  severity: Severity;
  status: "open" | "acknowledged" | "resolved" | "suppressed";
  title: string;
  details: Record<string, unknown>;
  triggered_at: string;
  resolved_at: string | null;
}

export interface IncidentRecord {
  id: string;
  workspace_id: string;
  incident_code: string;
  service_id: string;
  service_name?: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  assigned_to: string;
  summary: string;
  ai_root_cause: string | null;
  ai_confidence: number | null;
  ai_alternative_causes: string[];
  ai_verification_plan: string[];
  ai_raw_report: IncidentAiRawReport | null;
  ai_model: string | null;
  ai_status: "pending" | "completed" | "fallback" | "failed";
  resolution_summary: string | null;
  mttr_seconds: number | null;
  detected_at: string;
  resolved_at: string | null;
}

export interface IncidentEvidence {
  id: string;
  incident_id: string;
  evidence_type: EvidenceType;
  reference_id: string;
  title: string;
  summary: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface RemediationRun {
  id: string;
  workspace_id: string;
  incident_id: string;
  service_id: string;
  action_id: RemediationActionId;
  reason: string;
  expected_result: string;
  risk_level: "low" | "moderate" | "high";
  idempotency_key: string;
  approval_status: "pending" | "approved" | "rejected";
  execution_status: "pending" | "running" | "succeeded" | "failed";
  verification_status: "pending" | "verifying" | "passed" | "failed";
  before_metrics: Record<string, number> | null;
  after_metrics: Record<string, number> | null;
  verification_checks: Array<{
    sample: number;
    healthy: boolean;
    latency_ms: number;
    cpu_pct: number | null;
    memory_pct: number | null;
    error_rate_pct: number;
    reason?: string;
  }>;
  verification_summary: string | null;
  created_by: string;
  executed_at: string | null;
  verified_at: string | null;
  created_at: string;
  updated_at?: string;
}

export interface ApprovalRecord {
  id: string;
  remediation_run_id: string;
  incident_id: string;
  decision: "approved" | "rejected";
  operator_user_id: string;
  operator_name: string;
  operator_email: string;
  comment: string | null;
  decided_at: string;
}

export interface AuditLogEntry {
  id: string;
  workspace_id: string;
  incident_id: string | null;
  remediation_run_id: string | null;
  actor_id: string | null;
  actor_name: string;
  event_type: string;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface KnowledgeBaseEntry {
  id: string;
  workspace_id: string;
  incident_id: string | null;
  service_name: string;
  problem_pattern: string;
  root_cause: string;
  remediation_action: string;
  verification_outcome: string;
  resolution_seconds: number;
  evidence_tags: string[];
  created_at: string;
}
