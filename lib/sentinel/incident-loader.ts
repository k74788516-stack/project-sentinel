import type { SupabaseClient } from "@supabase/supabase-js";
import type {
  AlertRecord,
  ApprovalRecord,
  AuditLogEntry,
  IncidentEvidence,
  IncidentRecord,
  KnowledgeBaseEntry,
  LogEntry,
  MetricSample,
  MonitoredService,
  RemediationRun,
} from "./types";

export interface IncidentBundle {
  incident: IncidentRecord;
  service: MonitoredService;
  affectedServices: Array<{
    service: MonitoredService;
    relationship: string;
    criticality: string;
  }>;
  evidence: IncidentEvidence[];
  alerts: AlertRecord[];
  logs: LogEntry[];
  metrics: MetricSample[];
  remediationRuns: RemediationRun[];
  approvals: ApprovalRecord[];
  auditLogs: AuditLogEntry[];
  historicalKb: KnowledgeBaseEntry[];
}

export async function loadIncidentBundle(
  supabase: SupabaseClient,
  workspaceId: string,
  incidentIdOrCode: string,
): Promise<IncidentBundle | null> {
  const isUuid =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      incidentIdOrCode,
    );

  const incQuery = supabase
    .from("incidents")
    .select("*")
    .eq("workspace_id", workspaceId)
    .eq(isUuid ? "id" : "incident_code", incidentIdOrCode)
    .maybeSingle();

  const { data: incRow, error: incErr } = await incQuery;
  if (incErr || !incRow) {
    return null;
  }

  const incidentId = String(incRow.id);
  const serviceId = String(incRow.service_id);

  const detectedMs = new Date(String(incRow.detected_at)).getTime();
  const resolvedMs = incRow.resolved_at
    ? new Date(String(incRow.resolved_at)).getTime()
    : Date.now();
  const windowStartIso = new Date(detectedMs - 4 * 60_000).toISOString();
  const windowEndIso = new Date(
    Math.min(Date.now() + 30_000, Math.max(detectedMs, resolvedMs) + 2 * 60_000),
  ).toISOString();

  const [
    { data: servicesRows },
    { data: depsRows },
    { data: evidenceRows },
    { data: alertRows },
    { data: logRows },
    { data: windowedMetricRows },
    { data: runRows },
    { data: approvalRows },
    { data: auditRows },
    { data: kbRows },
  ] = await Promise.all([
    supabase.from("monitored_services").select("*").eq("workspace_id", workspaceId),
    supabase
      .from("service_dependencies")
      .select("*")
      .eq("workspace_id", workspaceId)
      .or(`source_service_id.eq.${serviceId},target_service_id.eq.${serviceId}`),
    supabase
      .from("incident_evidence")
      .select("*")
      .eq("incident_id", incidentId)
      .order("created_at", { ascending: true }),
    supabase
      .from("alerts")
      .select("*")
      .eq("incident_id", incidentId)
      .order("triggered_at", { ascending: false }),
    supabase
      .from("log_entries")
      .select("*")
      .eq("workspace_id", workspaceId)
      .or(`incident_id.eq.${incidentId},service_id.eq.${serviceId}`)
      .order("logged_at", { ascending: false })
      .limit(30),
    supabase
      .from("metric_samples")
      .select("*")
      .eq("workspace_id", workspaceId)
      .eq("service_id", serviceId)
      .gte("recorded_at", windowStartIso)
      .lte("recorded_at", windowEndIso)
      .order("recorded_at", { ascending: false })
      .limit(120),
    supabase
      .from("remediation_runs")
      .select("*")
      .eq("incident_id", incidentId)
      .order("created_at", { ascending: false }),
    supabase
      .from("approvals")
      .select("*")
      .eq("incident_id", incidentId)
      .order("decided_at", { ascending: false }),
    supabase
      .from("audit_logs")
      .select("*")
      .eq("incident_id", incidentId)
      .order("created_at", { ascending: false }),
    supabase
      .from("knowledge_base_entries")
      .select("*")
      .eq("workspace_id", workspaceId)
      .order("created_at", { ascending: false })
      .limit(8),
  ]);

  const serviceMap = new Map<string, MonitoredService>(
    (servicesRows ?? []).map((s) => [String(s.id), s as MonitoredService]),
  );
  const primaryService = serviceMap.get(serviceId);
  if (!primaryService) {
    return null;
  }

  const affectedServices: IncidentBundle["affectedServices"] = [
    {
      service: primaryService,
      relationship: "primary_affected",
      criticality: "critical",
    },
  ];
  for (const dep of depsRows ?? []) {
    const isSource = dep.source_service_id === serviceId;
    const neighborId = isSource ? dep.target_service_id : dep.source_service_id;
    const neighbor = serviceMap.get(String(neighborId));
    if (neighbor) {
      affectedServices.push({
        service: neighbor,
        relationship: isSource
          ? `downstream (${dep.dependency_type})`
          : `upstream caller (${dep.dependency_type})`,
        criticality: String(dep.criticality),
      });
    }
  }

  const kbSorted = ((kbRows ?? []) as KnowledgeBaseEntry[]).sort((a, b) => {
    const aMatch = a.service_name === primaryService.name ? 1 : 0;
    const bMatch = b.service_name === primaryService.name ? 1 : 0;
    return bMatch - aMatch;
  });

  let metricRows = windowedMetricRows ?? [];
  if (metricRows.length === 0) {
    const { data: fallbackRows } = await supabase
      .from("metric_samples")
      .select("*")
      .eq("workspace_id", workspaceId)
      .eq("service_id", serviceId)
      .lte("recorded_at", windowEndIso)
      .order("recorded_at", { ascending: false })
      .limit(36);
    metricRows = fallbackRows ?? [];
  }

  return {
    incident: {
      ...(incRow as IncidentRecord),
      service_name: primaryService.name,
    },
    service: primaryService,
    affectedServices,
    evidence: (evidenceRows ?? []) as IncidentEvidence[],
    alerts: (alertRows ?? []) as AlertRecord[],
    logs: (logRows ?? []) as LogEntry[],
    metrics: [...(metricRows as MetricSample[])].reverse(),
    remediationRuns: (runRows ?? []) as RemediationRun[],
    approvals: (approvalRows ?? []) as ApprovalRecord[],
    auditLogs: (auditRows ?? []) as AuditLogEntry[],
    historicalKb: kbSorted,
  };
}
