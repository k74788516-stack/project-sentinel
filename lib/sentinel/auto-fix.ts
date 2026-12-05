import type { SupabaseClient } from "@supabase/supabase-js";
import { investigateIncidentWithGemini } from "./ai-investigator";
import {
  evaluateBundleWithAdaption,
  isAdaptionConfigured,
} from "./adaption-evaluator";
import type { AnomalyThresholds } from "./anomaly-engine";
import { loadIncidentBundle } from "./incident-loader";
import { ACTION_REGISTRY, applyControlledRemediationEffect, validateActionAllowlist } from "./remediation-registry";
import {
  executeRealCloudRemediation,
  verifyExternalServiceRecovery,
} from "./cloud-control";
import type {
  CloudExecutionProof,
  IncidentAiRawReport,
  MonitoredService,
  RemediationActionId,
  WorkspaceConfig,
} from "./types";
import { evaluateRecoveryVerification } from "./verification-engine";

export const AUTONOMOUS_ESCALATION_DELAY_MS = 30_000;
export const MAX_AUTONOMOUS_ATTEMPTS = 2;

export function filterEligibleEscalationIncidents(params: {
  incidents: Array<{ id: string; status: string; detected_at: string }>;
  rejectedIncidentIds: Set<string>;
  failedAttemptsByIncident?: Map<string, number>;
  maxFailedAttempts?: number;
  nowMs?: number;
  delayMs?: number;
}): Array<{ id: string; status: string; detected_at: string }> {
  const nowMs = params.nowMs ?? Date.now();
  const delayMs = params.delayMs ?? AUTONOMOUS_ESCALATION_DELAY_MS;
  const maxFailedAttempts = params.maxFailedAttempts ?? MAX_AUTONOMOUS_ATTEMPTS;

  return params.incidents.filter((inc) => {
    if (
      !["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL", "VERIFYING"].includes(
        inc.status,
      )
    ) {
      return false;
    }
    if (params.rejectedIncidentIds.has(inc.id)) {
      return false;
    }
    if ((params.failedAttemptsByIncident?.get(inc.id) ?? 0) >= maxFailedAttempts) {
      return false;
    }
    const detectedMs = new Date(inc.detected_at).getTime();
    if (Number.isNaN(detectedMs)) return false;
    return nowMs - detectedMs >= delayMs;
  });
}

export async function runWorkspaceEscalationPass(params: {
  supabase: SupabaseClient;
  workspace: WorkspaceConfig;
  member: { user_id: string; display_name: string; email: string; role: string };
  appOrigin: string;
  limit?: number;
  authorizationComment?: string;
}): Promise<{ recoveredStale: number; results: AutoFixResult[] }> {
  const {
    supabase,
    workspace,
    member,
    appOrigin,
    limit = 3,
    authorizationComment = "Pre-authorized via 30s Autonomous Self-Heal Escalation Policy (no manual action within 30s)",
  } = params;

  const recoveredStale = await recoverStaleExecutingRuns(supabase, workspace.id).catch(() => 0);

  const { data: openRows } = await supabase
    .from("incidents")
    .select("id, status, detected_at")
    .eq("workspace_id", workspace.id)
    .in("status", ["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL", "VERIFYING"])
    .order("detected_at", { ascending: true })
    .limit(10);

  if (!openRows?.length) {
    return { recoveredStale, results: [] };
  }

  const { data: runRows } = await supabase
    .from("remediation_runs")
    .select("incident_id, approval_status, execution_status, verification_status")
    .eq("workspace_id", workspace.id)
    .in(
      "incident_id",
      openRows.map((r) => r.id),
    );

  const rejectedSet = new Set<string>();
  const failedAttemptsMap = new Map<string, number>();
  for (const r of runRows ?? []) {
    const incId = String(r.incident_id);
    if (r.approval_status === "rejected") rejectedSet.add(incId);
    if (r.verification_status === "failed" || r.execution_status === "failed") {
      failedAttemptsMap.set(incId, (failedAttemptsMap.get(incId) ?? 0) + 1);
    }
  }

  const eligible = filterEligibleEscalationIncidents({
    incidents: openRows as Array<{ id: string; status: string; detected_at: string }>,
    rejectedIncidentIds: rejectedSet,
    failedAttemptsByIncident: failedAttemptsMap,
  }).slice(0, limit);

  const results: AutoFixResult[] = [];
  for (const inc of eligible) {
    try {
      const outcome = await runAutoFixWorkflow({
        supabase,
        workspace,
        member,
        incidentIdOrCode: inc.id,
        appOrigin,
        authorizationComment,
      });
      if (outcome) results.push(outcome);
    } catch {
      // Continue processing remaining eligible incidents cleanly
    }
  }

  return { recoveredStale, results };
}

export interface AutoFixResult {
  ok: boolean;
  alreadyResolved?: boolean;
  inProgress?: boolean;
  conflict?: boolean;
  pendingRollout?: boolean;
  passed: boolean;
  exhaustedRetries?: boolean;
  incidentId: string;
  incidentCode: string;
  actionId: RemediationActionId;
  aiModel: string | null;
  mttrSeconds?: number;
  summary: string;
  cloudProof?: CloudExecutionProof | null;
  alternativeActionId?: RemediationActionId | null;
}

export const STALE_EXECUTION_TIMEOUT_MS = 90_000;

/**
 * Recovers interrupted remediation runs left stuck in execution_status="running"
 * (and incidents stuck in "EXECUTING") past staleAfterMs so failed lambdas never
 * permanently wedge an incident.
 */
export async function recoverStaleExecutingRuns(
  supabase: SupabaseClient,
  workspaceId: string,
  staleAfterMs = STALE_EXECUTION_TIMEOUT_MS,
): Promise<number> {
  const { data: runningRows } = await supabase
    .from("remediation_runs")
    .select("id, incident_id, service_id, action_id, updated_at, created_at, verification_summary")
    .eq("workspace_id", workspaceId)
    .eq("execution_status", "running");

  if (!runningRows?.length) return 0;

  const now = Date.now();
  const cutoffIso = new Date(now).toISOString();
  let recoveredCount = 0;

  for (const r of runningRows) {
    const ts = new Date(String(r.updated_at || r.created_at)).getTime();
    if (Number.isNaN(ts) || now - ts < staleAfterMs) continue;

    const { data: reclaimed } = await supabase
      .from("remediation_runs")
      .update({
        execution_status: "failed",
        verification_status: "failed",
        verification_summary:
          (r.verification_summary ? `${String(r.verification_summary)} | ` : "") +
          `Recovered interrupted execution lock after ${Math.round((now - ts) / 1000)}s timeout without completion.`,
      })
      .eq("id", r.id)
      .eq("execution_status", "running")
      .select("id")
      .maybeSingle();

    if (!reclaimed) continue;
    recoveredCount += 1;

    await supabase
      .from("incidents")
      .update({
        status: "FAILED",
        resolution_summary:
          "Execution interrupted mid-flight before cloud confirmation; stale lock safely cleared for operator review or fallback.",
      })
      .eq("id", r.incident_id)
      .eq("status", "EXECUTING");

    await supabase
      .from("monitored_services")
      .update({ status: "degraded", last_checked_at: cutoffIso })
      .eq("id", r.service_id)
      .eq("status", "recovering");

    await supabase.from("audit_logs").insert({
      workspace_id: workspaceId,
      incident_id: r.incident_id,
      remediation_run_id: r.id,
      actor_name: "Sentinel Execution Watchdog",
      event_type: "STALE_EXECUTION_RECOVERED",
      summary: `Recovered stalled execution_status="running" lock for action "${r.action_id}" (> ${Math.round(staleAfterMs / 1000)}s timeout).`,
      details: { action_id: r.action_id, elapsed_ms: now - ts },
    });
  }

  return recoveredCount;
}

/**
 * Executes the complete governed self-healing pipeline for an incident when
 * explicitly triggered by an authorized operator ("1-Click Auto-Fix"):
 * Investigate (if pending) -> Record Operator Approval -> Execute Allowlisted Action -> 3-Sample Verification.
 */
export async function runAutoFixWorkflow(params: {
  supabase: SupabaseClient;
  workspace: WorkspaceConfig;
  member: {
    user_id: string;
    display_name: string;
    email: string;
    role: string;
  };
  incidentIdOrCode: string;
  appOrigin: string;
  authorizationComment?: string;
}): Promise<AutoFixResult | null> {
  const {
    supabase,
    workspace,
    member,
    incidentIdOrCode,
    appOrigin,
    authorizationComment = "Authorized via 1-Click Autonomous Fix",
  } = params;

  // Step 0: Recover any interrupted/stale execution locks before scanning runs
  await recoverStaleExecutingRuns(supabase, workspace.id).catch(() => 0);

  let bundle = await loadIncidentBundle(supabase, workspace.id, incidentIdOrCode);
  if (!bundle) return null;

  if (bundle.incident.status === "RESOLVED") {
    return {
      ok: true,
      alreadyResolved: true,
      passed: true,
      incidentId: bundle.incident.id,
      incidentCode: bundle.incident.incident_code,
      actionId: (bundle.remediationRuns[0]?.action_id as RemediationActionId) || "restart_service",
      aiModel: bundle.incident.ai_model,
      mttrSeconds: bundle.incident.mttr_seconds ?? undefined,
      summary: `${bundle.incident.incident_code} is already resolved.`,
    };
  }

  // Step 1: AI Investigation (if pending or no runnable remediation exists)
  let activeRun = bundle.remediationRuns.find(
    (r) =>
      r.execution_status !== "failed" &&
      r.verification_status !== "failed" &&
      r.approval_status !== "rejected",
  );

  let aiModel = bundle.incident.ai_model;

  if (bundle.incident.ai_status === "pending" || !activeRun) {
    if (bundle.incident.status === "DETECTED") {
      await supabase
        .from("incidents")
        .update({ status: "INVESTIGATING" })
        .eq("id", bundle.incident.id);
    }

    const dependencies = bundle.affectedServices
      .filter((a) => a.relationship !== "primary_affected")
      .map((a) => `${a.service.name} (${a.relationship})`);

    const investigation = await investigateIncidentWithGemini({
      incidentCode: bundle.incident.incident_code,
      incidentTitle: bundle.incident.title,
      incidentSummary: bundle.incident.summary,
      severity: bundle.incident.severity,
      service: bundle.service,
      dependencies,
      metrics: [...bundle.metrics].reverse(),
      logs: bundle.logs,
      evidence: bundle.evidence,
      historicalKb: bundle.historicalKb,
    });

    aiModel = investigation.model;
    let chosenActionId = investigation.report.recommended_action.action_id;
    const allowCheck = validateActionAllowlist(chosenActionId, bundle.service);
    if (!allowCheck.valid) {
      chosenActionId = "restart_service";
    }
    const spec = ACTION_REGISTRY[chosenActionId];

    const adaptionEvaluation = isAdaptionConfigured()
      ? await evaluateBundleWithAdaption({
          bundle,
          investigation: investigation.report,
          primaryModel: investigation.model,
        }).catch(() => null)
      : null;

    const rawReportToSave: IncidentAiRawReport = adaptionEvaluation
      ? { ...investigation.report, adaption_evaluation: adaptionEvaluation }
      : investigation.report;

    await supabase
      .from("incidents")
      .update({
        status: "AWAITING_APPROVAL",
        ai_root_cause: investigation.report.likely_root_cause,
        ai_confidence: investigation.report.confidence,
        ai_alternative_causes: investigation.report.alternative_causes,
        ai_verification_plan: investigation.report.verification_plan,
        ai_raw_report: rawReportToSave,
        ai_model: investigation.model,
        ai_status: investigation.status,
      })
      .eq("id", bundle.incident.id);

    const { data: existingPending } = await supabase
      .from("remediation_runs")
      .select("*")
      .eq("incident_id", bundle.incident.id)
      .eq("execution_status", "pending")
      .neq("approval_status", "rejected")
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    let runRow = existingPending;
    if (!runRow) {
      const { data: insertedRun, error: runErr } = await supabase
        .from("remediation_runs")
        .insert({
          workspace_id: workspace.id,
          incident_id: bundle.incident.id,
          service_id: bundle.service.id,
          action_id: chosenActionId,
          reason: investigation.report.recommended_action.reason,
          expected_result: investigation.report.recommended_action.expected_result,
          risk_level: spec.risk_level,
          idempotency_key: `autofix-${bundle.incident.id}-${chosenActionId}-${Date.now()}`,
          approval_status: "pending",
          execution_status: "pending",
          verification_status: "pending",
          created_by: `Sentinel Auto-Fix (${investigation.model})`,
        })
        .select("*")
        .single();

      if (runErr || !insertedRun) {
        throw new Error("Failed to stage remediation plan during Auto-Fix.");
      }
      runRow = insertedRun;
    }
    const createdRun = runRow;

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      incident_id: bundle.incident.id,
      remediation_run_id: createdRun.id,
      actor_id: member.user_id,
      actor_name: `${member.display_name} via ${investigation.model}`,
      event_type: "AI_INVESTIGATION_COMPLETED",
      summary: `Auto-Fix RCA completed (${investigation.status}); staged allowlisted action "${chosenActionId}".`,
      details: { model: investigation.model, action_id: chosenActionId },
    });

    bundle = (await loadIncidentBundle(supabase, workspace.id, bundle.incident.id))!;
    activeRun = bundle.remediationRuns.find((r) => r.id === createdRun.id)!;
  }

  const actionId = activeRun.action_id as RemediationActionId;
  const allowCheck = validateActionAllowlist(actionId, bundle.service);
  if (!allowCheck.valid) {
    throw new Error(allowCheck.reason);
  }

  // Step 2: Atomic Operator Authorization / Approval (guards duplicate approval rows)
  if (activeRun.approval_status === "pending") {
    const nowIso = new Date().toISOString();
    const { data: approvalClaimed } = await supabase
      .from("remediation_runs")
      .update({ approval_status: "approved" })
      .eq("id", activeRun.id)
      .eq("approval_status", "pending")
      .select("id")
      .maybeSingle();

    if (approvalClaimed) {
      await supabase.from("approvals").insert({
        workspace_id: workspace.id,
        remediation_run_id: activeRun.id,
        incident_id: bundle.incident.id,
        decision: "approved",
        operator_user_id: member.user_id,
        operator_name: member.display_name,
        operator_email: member.email,
        comment: authorizationComment,
        decided_at: nowIso,
      });

      await supabase.from("audit_logs").insert({
        workspace_id: workspace.id,
        incident_id: bundle.incident.id,
        remediation_run_id: activeRun.id,
        actor_id: member.user_id,
        actor_name: member.display_name,
        event_type: "REMEDIATION_APPROVED",
        summary: `${member.display_name} authorized "${actionId}" (${authorizationComment}).`,
        details: { action_id: actionId, mode: "auto_fix", reason: authorizationComment },
      });
    }
  }

  // Step 3: Controlled Idempotent Execution (Real Vercel Cloud / Signed Webhook / Simulated Sandbox)
  let currentService: MonitoredService = bundle.service;
  let cloudProof: CloudExecutionProof | null =
    bundle.incident.ai_raw_report?.last_execution_proof ?? null;

  if (activeRun.execution_status === "running") {
    return {
      ok: true,
      inProgress: true,
      conflict: true,
      passed: false,
      incidentId: bundle.incident.id,
      incidentCode: bundle.incident.incident_code,
      actionId,
      aiModel,
      summary: `${bundle.incident.incident_code} remediation is already running under another worker. Skipping duplicate verification.`,
      cloudProof,
    };
  }

  if (activeRun.execution_status === "pending") {
    const { data: claimed } = await supabase
      .from("remediation_runs")
      .update({
        execution_status: "running",
        before_metrics: {
          latency_ms: Number(currentService.latency_ms),
          cpu_pct: currentService.cpu_pct === null ? null : Number(currentService.cpu_pct),
          memory_pct:
            currentService.memory_pct === null ? null : Number(currentService.memory_pct),
          error_rate_pct: Number(currentService.error_rate_pct),
          availability: Number(currentService.availability),
        },
      })
      .eq("id", activeRun.id)
      .eq("execution_status", "pending")
      .eq("approval_status", "approved")
      .select("id")
      .maybeSingle();

    // Critical race safeguard: NEVER fall through to verification when another request owns the execution lock
    if (!claimed) {
      return {
        ok: true,
        inProgress: true,
        conflict: true,
        passed: false,
        incidentId: bundle.incident.id,
        incidentCode: bundle.incident.incident_code,
        actionId,
        aiModel,
        summary: `Concurrent execution claim skipped for ${bundle.incident.incident_code}; another request owns execution.`,
      };
    }

    try {
      await supabase
        .from("incidents")
        .update({ status: "EXECUTING" })
        .eq("id", bundle.incident.id);

      const { patch, actionSummary } = applyControlledRemediationEffect(
        currentService,
        actionId,
      );

      cloudProof = await executeRealCloudRemediation({
        service: currentService,
        actionId,
        incidentId: bundle.incident.id,
        remediationRunId: activeRun.id,
        approvedByEmail: member.email,
        smartStrategy: bundle.incident.ai_raw_report?.smart_remediation_strategy ?? null,
      });

      const effectiveSummary =
        cloudProof.mode === "unsupported"
          ? cloudProof.summary
          : cloudProof.real_changes_applied || cloudProof.mode === "simulated"
            ? `${actionSummary} Cloud Proof: ${cloudProof.summary}.`
            : `${actionSummary} (${cloudProof.summary})`;

      if (bundle.incident.ai_raw_report) {
        const updatedRaw: IncidentAiRawReport = {
          ...bundle.incident.ai_raw_report,
          last_execution_proof: cloudProof,
        };
        await supabase
          .from("incidents")
          .update({ ai_raw_report: updatedRaw })
          .eq("id", bundle.incident.id);
      }

      const execIso = new Date().toISOString();

      // If provider capability is unsupported (e.g. scale_worker without webhook), fail run cleanly & stage fallback
      if (cloudProof.execution_mode === "unsupported" || cloudProof.mode === "unsupported") {
        await supabase
          .from("remediation_runs")
          .update({
            execution_status: "failed",
            verification_status: "failed",
            verification_summary: cloudProof.summary,
          })
          .eq("id", activeRun.id);

        const altId = ACTION_REGISTRY[actionId].alternative_fallback;
        const altSpec = ACTION_REGISTRY[altId];
        await supabase.from("remediation_runs").insert({
          workspace_id: workspace.id,
          incident_id: bundle.incident.id,
          service_id: currentService.id,
          action_id: altId,
          reason: `Fallback proposed because "${actionId}" is unsupported on this provider configuration.`,
          expected_result: altSpec.expected_effect,
          risk_level: altSpec.risk_level,
          idempotency_key: `autofix-unsup-${bundle.incident.id}-${altId}-${Date.now()}`,
          approval_status: "pending",
          execution_status: "pending",
          verification_status: "pending",
          created_by: "Sentinel Capability Guard",
        });

        await supabase
          .from("incidents")
          .update({ status: "AWAITING_APPROVAL", resolution_summary: cloudProof.summary })
          .eq("id", bundle.incident.id);

        await supabase.from("audit_logs").insert({
          workspace_id: workspace.id,
          incident_id: bundle.incident.id,
          remediation_run_id: activeRun.id,
          actor_id: member.user_id,
          actor_name: member.display_name,
          event_type: "REMEDIATION_UNSUPPORTED",
          summary: cloudProof.summary,
          details: { action_id: actionId, fallback_action_id: altId },
        });

        return {
          ok: true,
          passed: false,
          exhaustedRetries: false,
          incidentId: bundle.incident.id,
          incidentCode: bundle.incident.incident_code,
          actionId,
          aiModel,
          summary: cloudProof.summary,
          cloudProof,
          alternativeActionId: altId,
        };
      }

      const isExternalOnly =
        currentService.telemetry_mode === "external_probe" &&
        !currentService.metadata?.runtime_telemetry;

      // Never wipe persistent_fault during execution; clear strictly AFTER verified rollback_release passes.
      const finalPatch = isExternalOnly
        ? {
            status: "recovering" as const,
            last_checked_at: execIso,
          }
        : {
            ...patch,
            metadata: {
              ...currentService.metadata,
              ...(patch.metadata ?? {}),
              ...(currentService.metadata?.persistent_fault ? { persistent_fault: true } : {}),
            },
          };

      await supabase
        .from("monitored_services")
        .update(finalPatch)
        .eq("id", currentService.id);

      currentService = { ...currentService, ...finalPatch };

      await supabase.from("log_entries").insert({
        workspace_id: workspace.id,
        service_id: currentService.id,
        incident_id: bundle.incident.id,
        level: "INFO",
        message: effectiveSummary,
        request_id: `autofix-${Date.now().toString(36)}`,
        trace_id: `tr-af-${activeRun.id.slice(0, 8)}`,
        metadata: { cloud_proof: cloudProof },
        logged_at: execIso,
      });

      const execFailed =
        Boolean(cloudProof.vercel_action?.deployment_id) === false &&
        cloudProof.steps_executed.some((s) => s.status === "failed") &&
        !cloudProof.real_changes_applied;

      await supabase
        .from("remediation_runs")
        .update({
          execution_status: execFailed ? "failed" : "succeeded",
          executed_at: execIso,
        })
        .eq("id", activeRun.id);

      await supabase
        .from("incidents")
        .update({ status: execFailed ? "FAILED" : "VERIFYING" })
        .eq("id", bundle.incident.id);

      await supabase.from("audit_logs").insert({
        workspace_id: workspace.id,
        incident_id: bundle.incident.id,
        remediation_run_id: activeRun.id,
        actor_id: member.user_id,
        actor_name: member.display_name,
        event_type: execFailed ? "REMEDIATION_EXECUTION_FAILED" : "REMEDIATION_EXECUTED",
        summary: effectiveSummary,
        details: { action_id: actionId, mode: "auto_fix", cloud_proof: cloudProof },
      });

      if (execFailed) {
        return {
          ok: true,
          passed: false,
          incidentId: bundle.incident.id,
          incidentCode: bundle.incident.incident_code,
          actionId,
          aiModel,
          summary: effectiveSummary,
          cloudProof,
        };
      }
    } catch (err) {
      await supabase
        .from("remediation_runs")
        .update({
          execution_status: "failed",
          verification_status: "failed",
          verification_summary:
            err instanceof Error ? err.message : "Execution interrupted unexpectedly.",
        })
        .eq("id", activeRun.id)
        .eq("execution_status", "running");
      await supabase
        .from("incidents")
        .update({ status: "FAILED" })
        .eq("id", bundle.incident.id);
      throw err;
    }
  }

  // Claim verification atomically so only one caller verifies an already-executed run
  const { data: verifyClaimed } = await supabase
    .from("remediation_runs")
    .update({ verification_status: "verifying" })
    .eq("id", activeRun.id)
    .eq("verification_status", "pending")
    .select("id")
    .maybeSingle();

  if (!verifyClaimed) {
    return {
      ok: true,
      inProgress: true,
      passed: false,
      incidentId: bundle.incident.id,
      incidentCode: bundle.incident.incident_code,
      actionId,
      aiModel,
      summary: `Verification for ${bundle.incident.incident_code} is already in progress or completed.`,
      cloudProof,
    };
  }

  // Step 4: 3-Sample Recovery Verification
  const thresholds: AnomalyThresholds = {
    cpuWarningPct: workspace.cpu_warning_threshold,
    memoryWarningPct: workspace.memory_warning_threshold,
    latencyWarningMs: workspace.latency_warning_threshold_ms,
    errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
  };

  let outcome;
  let lastHttpStatus: number | null = null;

  if (currentService.endpoint_url?.startsWith("https://")) {
    const ext = await verifyExternalServiceRecovery({
      service: currentService,
      actionId,
      incidentTitle: bundle.incident.title,
      thresholds,
      cloudProof,
    });
    outcome = ext.outcome;
    lastHttpStatus = ext.lastHttpStatus;
  } else {
    let liveProbeLatencyMs: number | null = null;
    let liveProbeOk: boolean | null = null;
    if (currentService.endpoint_url?.startsWith("/api/health")) {
      try {
        const targetUrl = new URL(currentService.endpoint_url, appOrigin);
        const t0 = Date.now();
        const res = await fetch(targetUrl.toString(), {
          cache: "no-store",
          signal: AbortSignal.timeout(4000),
        });
        liveProbeLatencyMs = Math.max(4, Date.now() - t0);
        liveProbeOk = res.ok;
        lastHttpStatus = res.status;
      } catch {
        liveProbeOk = false;
        liveProbeLatencyMs = 900;
        lastHttpStatus = 503;
      }
    }

    outcome = evaluateRecoveryVerification({
      service: currentService,
      actionId,
      thresholds,
      liveProbeLatencyMs,
      liveProbeOk,
    });
  }

  // If deployment rollout is still QUEUED/BUILDING, hold verification cleanly without marking failed or resolved
  if (outcome.awaitingRollout) {
    await supabase
      .from("remediation_runs")
      .update({
        verification_status: "pending",
        verification_summary: outcome.summary,
      })
      .eq("id", activeRun.id);

    await supabase
      .from("incidents")
      .update({ status: "VERIFYING", resolution_summary: outcome.summary })
      .eq("id", bundle.incident.id);

    return {
      ok: true,
      pendingRollout: true,
      passed: false,
      incidentId: bundle.incident.id,
      incidentCode: bundle.incident.incident_code,
      actionId,
      aiModel,
      summary: outcome.summary,
      cloudProof,
    };
  }

  const now = Date.now();
  const nowIso = new Date(now).toISOString();

  if (outcome.checks.length > 0) {
    await supabase.from("metric_samples").insert(
      outcome.checks.map((c, idx) => ({
        workspace_id: workspace.id,
        service_id: currentService.id,
        recorded_at: new Date(now - (2 - idx) * 4000).toISOString(),
        latency_ms: c.latency_ms,
        cpu_pct: c.cpu_pct,
        memory_pct: c.memory_pct,
        error_rate_pct: c.error_rate_pct,
        throughput_rps: Number(currentService.throughput_rps),
        is_anomalous: !c.healthy,
        anomaly_score: c.healthy ? 0.05 : 4.2,
        source: "verification",
      })),
    );
  }

  await supabase
    .from("remediation_runs")
    .update({
      verification_status: outcome.passed ? "passed" : "failed",
      after_metrics: outcome.afterMetrics,
      verification_checks: outcome.checks,
      verification_summary: outcome.summary,
      verified_at: nowIso,
    })
    .eq("id", activeRun.id);

  if (outcome.passed) {
    await supabase
      .from("monitored_services")
      .update({
        status: "healthy",
        latency_ms: outcome.afterMetrics.latency_ms,
        cpu_pct: outcome.afterMetrics.cpu_pct,
        memory_pct: outcome.afterMetrics.memory_pct,
        error_rate_pct: outcome.afterMetrics.error_rate_pct,
        availability: outcome.afterMetrics.availability,
        metadata: {
          ...currentService.metadata,
          ...(actionId === "rollback_release" ? { persistent_fault: false } : {}),
        },
        ...(lastHttpStatus ? { last_http_status: lastHttpStatus } : {}),
        last_checked_at: nowIso,
      })
      .eq("id", currentService.id);

    const detectedMs = new Date(String(bundle.incident.detected_at)).getTime();
    const mttrSeconds = Math.max(15, Math.round((now - detectedMs) / 1000));

    await supabase
      .from("incidents")
      .update({
        status: "RESOLVED",
        resolved_at: nowIso,
        mttr_seconds: mttrSeconds,
        resolution_summary: outcome.summary,
      })
      .eq("id", bundle.incident.id);

    await supabase
      .from("alerts")
      .update({ status: "resolved", resolved_at: nowIso })
      .eq("incident_id", bundle.incident.id)
      .in("status", ["open", "acknowledged"]);

    // Close out any lingering pending sibling runs so resolved incidents never prompt for permission again
    await supabase
      .from("remediation_runs")
      .update({
        approval_status: "rejected",
        execution_status: "failed",
        verification_status: "failed",
        verification_summary: `Superseded cleanly after ${bundle.incident.incident_code} resolved.`,
      })
      .eq("incident_id", bundle.incident.id)
      .neq("id", activeRun.id)
      .eq("execution_status", "pending");

    await supabase.from("knowledge_base_entries").insert({
      workspace_id: workspace.id,
      incident_id: bundle.incident.id,
      service_name: currentService.name,
      problem_pattern: bundle.incident.title,
      root_cause: bundle.incident.ai_root_cause || bundle.incident.summary,
      remediation_action: actionId,
      verification_outcome: outcome.summary,
      resolution_seconds: mttrSeconds,
      evidence_tags: [currentService.slug, actionId, bundle.incident.severity],
    });

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      incident_id: bundle.incident.id,
      remediation_run_id: activeRun.id,
      actor_id: member.user_id,
      actor_name: member.display_name,
      event_type: "RECOVERY_VERIFIED",
      summary: `Auto-Fix resolved ${bundle.incident.incident_code} (${mttrSeconds}s MTTR) and archived postmortem in Knowledge Base.`,
      details: { mttr_seconds: mttrSeconds, after_metrics: outcome.afterMetrics },
    });

    return {
      ok: true,
      passed: true,
      incidentId: bundle.incident.id,
      incidentCode: bundle.incident.incident_code,
      actionId,
      aiModel,
      mttrSeconds,
      summary: outcome.summary,
      cloudProof,
    };
  }

  // Verification failed -> check retry cap so auto-heal never loops infinitely
  const priorFailures = bundle.remediationRuns.filter(
    (r) => r.verification_status === "failed",
  ).length;
  const totalFailures = priorFailures + 1;

  await supabase
    .from("monitored_services")
    .update({ status: "degraded", last_checked_at: nowIso })
    .eq("id", currentService.id);

  if (totalFailures >= MAX_AUTONOMOUS_ATTEMPTS) {
    const escalationNote = `${outcome.summary} Stopped automatic retries after ${totalFailures} attempts to avoid a loop — operator review or SLO tuning recommended.`;
    await supabase
      .from("incidents")
      .update({ status: "FAILED", resolution_summary: escalationNote })
      .eq("id", bundle.incident.id);

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      incident_id: bundle.incident.id,
      remediation_run_id: activeRun.id,
      actor_id: member.user_id,
      actor_name: member.display_name,
      event_type: "RECOVERY_ESCALATED_TO_OPERATOR",
      summary: escalationNote,
      details: { attempts: totalFailures, outcome_summary: outcome.summary },
    });

    return {
      ok: true,
      passed: false,
      exhaustedRetries: true,
      incidentId: bundle.incident.id,
      incidentCode: bundle.incident.incident_code,
      actionId,
      aiModel,
      summary: escalationNote,
      cloudProof,
      alternativeActionId: null,
    };
  }

  await supabase
    .from("incidents")
    .update({ status: "FAILED", resolution_summary: outcome.summary })
    .eq("id", bundle.incident.id);

  const altId = outcome.alternativeActionId || "rollback_release";
  const altSpec = ACTION_REGISTRY[altId];
  await supabase.from("remediation_runs").insert({
    workspace_id: workspace.id,
    incident_id: bundle.incident.id,
    service_id: currentService.id,
    action_id: altId,
    reason: `Fallback recommendation after "${actionId}" failed verification.`,
    expected_result: altSpec.expected_effect,
    risk_level: altSpec.risk_level,
    idempotency_key: `autofix-alt-${bundle.incident.id}-${altId}-${now}`,
    approval_status: "pending",
    execution_status: "pending",
    verification_status: "pending",
    created_by: "Sentinel Verification Engine",
  });

  await supabase
    .from("incidents")
    .update({ status: "AWAITING_APPROVAL" })
    .eq("id", bundle.incident.id);

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    incident_id: bundle.incident.id,
    remediation_run_id: activeRun.id,
    actor_id: member.user_id,
    actor_name: member.display_name,
    event_type: "RECOVERY_VERIFICATION_FAILED",
    summary: `${outcome.summary} Proposed fallback "${altId}" awaiting review.`,
    details: { alternative_action_id: altId },
  });

  return {
    ok: true,
    passed: false,
    exhaustedRetries: false,
    incidentId: bundle.incident.id,
    incidentCode: bundle.incident.incident_code,
    actionId,
    aiModel,
    summary: outcome.summary,
    cloudProof,
    alternativeActionId: altId,
  };
}
