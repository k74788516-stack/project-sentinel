import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { sanitizeServiceForClient } from "@/lib/sentinel/cloud-control";
import { isAdaptionConfigured } from "@/lib/sentinel/adaption-evaluator";
import { runEvaluationSuite } from "@/lib/sentinel/evaluation";
import { buildTechnicalServerReportPdf } from "@/lib/sentinel/pdf-report";
import { safeErrorResponse } from "@/lib/sentinel/security";
import type {
  IncidentRecord,
  MonitoredService,
  RemediationRun,
  ServiceDependency,
} from "@/lib/sentinel/types";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace } = session;

  const [
    { data: serviceRows },
    { data: depRows },
    { data: incRows },
    { data: runRows },
    { data: evRows },
  ] = await Promise.all([
    supabase
      .from("monitored_services")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("name", { ascending: true }),
    supabase
      .from("service_dependencies")
      .select("*")
      .eq("workspace_id", workspace.id),
    supabase
      .from("incidents")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("detected_at", { ascending: false })
      .limit(25),
    supabase
      .from("remediation_runs")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false }),
    supabase
      .from("incident_evidence")
      .select("incident_id, reference_id")
      .eq("workspace_id", workspace.id),
  ]);

  const services = ((serviceRows ?? []) as MonitoredService[]).map(
    sanitizeServiceForClient,
  );
  const serviceMap = new Map(services.map((s) => [s.id, s]));
  const dependencies = (depRows ?? []) as ServiceDependency[];
  const incidents = (incRows ?? []) as IncidentRecord[];
  const runs = (runRows ?? []) as RemediationRun[];

  const evidenceMap = new Map<string, Set<string>>();
  for (const ev of evRows ?? []) {
    const id = String(ev.incident_id);
    const set = evidenceMap.get(id) ?? new Set<string>();
    set.add(String(ev.reference_id));
    evidenceMap.set(id, set);
  }

  const evalReport = runEvaluationSuite({
    thresholds: {
      cpuWarningPct: workspace.cpu_warning_threshold,
      memoryWarningPct: workspace.memory_warning_threshold,
      latencyWarningMs: workspace.latency_warning_threshold_ms,
      errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
    },
    incidents,
    remediationRuns: runs,
    evidenceReferenceIdsByIncident: evidenceMap,
    adaptionConfigured: isAdaptionConfigured(),
  });

  const healthyCount = services.filter((s) => s.status === "healthy").length;
  const avgAvail = services.length
    ? Number(
        (
          services.reduce((acc, s) => acc + Number(s.availability), 0) /
          services.length
        ).toFixed(2),
      )
    : 100;
  const avgLat = services.length
    ? Math.round(
        services.reduce((acc, s) => acc + Number(s.latency_ms), 0) /
          services.length,
      )
    : 0;
  const resolvedWithMttr = incidents.filter(
    (i) => i.status === "RESOLVED" && typeof i.mttr_seconds === "number",
  );
  const avgMttr = resolvedWithMttr.length
    ? Math.round(
        resolvedWithMttr.reduce((acc, i) => acc + Number(i.mttr_seconds), 0) /
          resolvedWithMttr.length,
      )
    : 0;

  const pdfBytes = buildTechnicalServerReportPdf({
    workspaceName: workspace.name,
    workspaceSlug: workspace.slug,
    environment: workspace.environment,
    generatedAtIso: new Date().toISOString(),
    thresholds: {
      cpuWarningPct: workspace.cpu_warning_threshold,
      memoryWarningPct: workspace.memory_warning_threshold,
      latencyWarningMs: workspace.latency_warning_threshold_ms,
      errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
      autonomousSelfHeal: workspace.autonomous_self_heal !== false,
    },
    kpis: {
      servicesCount: services.length,
      healthyCount,
      avgAvailabilityPct: avgAvail,
      avgLatencyMs: avgLat,
      activeIncidentsCount: incidents.filter(
        (i) => i.status !== "RESOLVED" && i.status !== "FAILED",
      ).length,
      resolvedIncidentsCount: incidents.filter((i) => i.status === "RESOLVED").length,
      verifiedRecoveriesCount: runs.filter((r) => r.verification_status === "passed")
        .length,
      avgMttrSeconds: avgMttr,
    },
    services: services.map((s) => {
      const probeOnly =
        s.telemetry_mode === "external_probe" && !s.metadata?.runtime_telemetry;
      return {
        name: s.name,
        tier: s.tier,
        status: s.status,
        endpointUrl: s.endpoint_url,
        availability: Number(s.availability),
        latencyMs: Number(s.latency_ms),
        cpuPct: probeOnly || s.cpu_pct === null ? null : Number(s.cpu_pct),
        memoryPct: probeOnly || s.memory_pct === null ? null : Number(s.memory_pct),
        errorRatePct: Number(s.error_rate_pct),
        activeVersion: s.active_version,
      };
    }),
    dependencies: dependencies.map((d) => ({
      sourceName: serviceMap.get(d.source_service_id)?.name ?? d.source_service_id,
      targetName: serviceMap.get(d.target_service_id)?.name ?? d.target_service_id,
      dependencyType: d.dependency_type,
      criticality: d.criticality,
    })),
    incidents: incidents.map((inc) => {
      const winnerRun =
        runs.find(
          (r) =>
            r.incident_id === inc.id && r.verification_status === "passed",
        ) ?? runs.find((r) => r.incident_id === inc.id);
      const adaption = inc.ai_raw_report?.adaption_evaluation ?? null;
      return {
        incidentCode: inc.incident_code,
        serviceName: serviceMap.get(inc.service_id)?.name ?? "Service",
        title: inc.title,
        severity: inc.severity,
        status: inc.status,
        mttrSeconds: inc.mttr_seconds,
        rootCause: inc.ai_root_cause,
        actionTaken: winnerRun
          ? `${winnerRun.action_id} (${winnerRun.execution_status}/${winnerRun.verification_status})`
          : null,
        adaptionScore: adaption?.overall_score ?? null,
        adaptionVerdict: adaption?.verdict ?? null,
        adaptionModel: adaption?.model ?? null,
        adaptionCritique: adaption?.judge_critique ?? null,
      };
    }),
    benchmark: {
      datasetSize: evalReport.dataset_size,
      precisionPct: evalReport.metrics.precision * 100,
      recallPct: evalReport.metrics.recall * 100,
      f1Pct: evalReport.metrics.f1_score * 100,
      tp: evalReport.confusion_matrix.tp,
      tn: evalReport.confusion_matrix.tn,
      fp: evalReport.confusion_matrix.fp,
      fn: evalReport.confusion_matrix.fn,
    },
  });

  const safeSlug = workspace.slug.replace(/[^a-z0-9-_]/gi, "-");
  return new NextResponse(Buffer.from(pdfBytes), {
    status: 200,
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="sentinel-${safeSlug}-server-report.pdf"`,
      "Cache-Control": "no-store",
    },
  });
}
