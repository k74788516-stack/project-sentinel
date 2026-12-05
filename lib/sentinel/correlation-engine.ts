import type { SupabaseClient } from "@supabase/supabase-js";
import type { DetectedDeviation } from "./anomaly-engine";
import type { MonitoredService, Severity } from "./types";

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function highestSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

export async function correlateAndCreateIncident(params: {
  supabase: SupabaseClient;
  workspaceId: string;
  service: MonitoredService;
  deviations: DetectedDeviation[];
  metricSampleId?: string;
  actorName?: string;
  allowNewAfterFailed?: boolean;
}): Promise<{
  incidentId: string;
  incidentCode: string;
  created: boolean;
  alertsCreated: number;
}> {
  const {
    supabase,
    workspaceId,
    service,
    deviations,
    metricSampleId,
    actorName = "Anomaly Detection Engine",
    allowNewAfterFailed = false,
  } = params;

  if (!deviations.length) {
    throw new Error("correlateAndCreateIncident requires at least one deviation.");
  }

  // 1. Check active open alerts for duplicate fingerprint suppression
  const { data: openAlerts } = await supabase
    .from("alerts")
    .select("fingerprint")
    .eq("workspace_id", workspaceId)
    .in("status", ["open", "acknowledged"]);

  const activeFingerprints = new Set(
    (openAlerts ?? []).map((a) => String(a.fingerprint)),
  );

  // 2. Discover dependency neighbor service IDs for cross-service correlation
  const { data: deps } = await supabase
    .from("service_dependencies")
    .select("source_service_id, target_service_id, dependency_type")
    .eq("workspace_id", workspaceId)
    .or(`source_service_id.eq.${service.id},target_service_id.eq.${service.id}`);

  const relatedServiceIds = new Set<string>([service.id]);
  for (const d of deps ?? []) {
    relatedServiceIds.add(String(d.source_service_id));
    relatedServiceIds.add(String(d.target_service_id));
  }

  // 3. Look for existing active (or recent un-cleared FAILED) incident on this service/dependency neighborhood within 30 minutes
  const cutoffIso = new Date(Date.now() - 30 * 60_000).toISOString();
  const incQuery = supabase
    .from("incidents")
    .select("id, incident_code, service_id, severity, status")
    .eq("workspace_id", workspaceId)
    .in("service_id", Array.from(relatedServiceIds))
    .gte("detected_at", cutoffIso)
    .order("detected_at", { ascending: false })
    .limit(1);

  if (allowNewAfterFailed) {
    incQuery.not("status", "in", '("RESOLVED","FAILED")');
  } else {
    incQuery.neq("status", "RESOLVED");
  }

  const { data: openIncidents } = await incQuery;

  const topSeverity = deviations.reduce<Severity>(
    (acc, d) => highestSeverity(acc, d.severity),
    "low",
  );

  let incidentId: string;
  let incidentCode: string;
  let created = false;

  if (openIncidents && openIncidents.length > 0) {
    const existing = openIncidents[0];
    incidentId = String(existing.id);
    incidentCode = String(existing.incident_code);

    const nextSev = highestSeverity(existing.severity as Severity, topSeverity);
    if (nextSev !== existing.severity) {
      await supabase
        .from("incidents")
        .update({ severity: nextSev })
        .eq("id", incidentId);
    }
  } else {
    created = true;
    const { data: existingCodes } = await supabase
      .from("incidents")
      .select("incident_code")
      .eq("workspace_id", workspaceId);

    const maxNum = (existingCodes ?? []).reduce((max, row) => {
      const m = /INC-(\d+)/.exec(String(row.incident_code));
      return m ? Math.max(max, Number(m[1])) : max;
    }, 2044);

    incidentCode = `INC-${maxNum + 1}`;
    const primaryDev = deviations[0];
    const title =
      primaryDev.metric_name === "service_health"
        ? `${service.name} availability failure`
        : `${service.name} ${primaryDev.metric_name.replace(/_/g, " ")} anomaly`;

    const summary = deviations.map((d) => d.title).join("; ");

    const { data: insertedInc, error: incErr } = await supabase
      .from("incidents")
      .insert({
        workspace_id: workspaceId,
        incident_code: incidentCode,
        service_id: service.id,
        title,
        severity: topSeverity,
        status: "DETECTED",
        assigned_to: "Sentinel SRE",
        summary,
        ai_status: "pending",
        detected_at: new Date().toISOString(),
      })
      .select("id")
      .single();

    if (incErr || !insertedInc) {
      throw new Error(`Failed to persist correlated incident: ${incErr?.message ?? "unknown"}`);
    }

    incidentId = String(insertedInc.id);
  }

  // 4. Insert non-suppressed alerts & attach evidence
  let alertsCreated = 0;
  for (const dev of deviations) {
    const fp = `${service.slug}:${dev.metric_name}`;
    const isSuppressed = activeFingerprints.has(fp);

    if (!isSuppressed) {
      activeFingerprints.add(fp);
      const { data: alertRow } = await supabase
        .from("alerts")
        .insert({
          workspace_id: workspaceId,
          service_id: service.id,
          incident_id: incidentId,
          fingerprint: fp,
          metric_name: dev.metric_name,
          observed_value: dev.observed_value,
          threshold_value: dev.threshold_value,
          baseline_mean: dev.baseline_mean,
          z_score: dev.z_score,
          severity: dev.severity,
          status: "open",
          title: dev.title,
          details: { source_service: service.slug },
          triggered_at: new Date().toISOString(),
        })
        .select("id")
        .single();

      if (alertRow) {
        alertsCreated += 1;
        await supabase.from("incident_evidence").insert({
          workspace_id: workspaceId,
          incident_id: incidentId,
          evidence_type: "alert",
          reference_id: String(alertRow.id),
          title: dev.title,
          summary: `Observed ${dev.observed_value} vs threshold ${dev.threshold_value} (baseline ${dev.baseline_mean}, z=${dev.z_score})`,
          payload: dev as unknown as Record<string, unknown>,
        });
      }
    }
  }

  // 5. Link metric sample & recent service logs as evidence
  if (metricSampleId) {
    await supabase.from("incident_evidence").insert({
      workspace_id: workspaceId,
      incident_id: incidentId,
      evidence_type: "metric",
      reference_id: metricSampleId,
      title: `${service.name} anomalous telemetry snapshot`,
      summary: deviations.map((d) => d.title).join(" | "),
      payload: {
        service: service.slug,
        deviations,
      },
    });
  }

  const recentLogCutoff = new Date(Date.now() - 10 * 60_000).toISOString();
  const { data: recentLogs } = await supabase
    .from("log_entries")
    .select("id, level, message, request_id, trace_id")
    .eq("workspace_id", workspaceId)
    .in("service_id", Array.from(relatedServiceIds))
    .in("level", ["WARN", "ERROR", "CRITICAL"])
    .gte("logged_at", recentLogCutoff)
    .order("logged_at", { ascending: false })
    .limit(5);

  for (const log of recentLogs ?? []) {
    await supabase
      .from("log_entries")
      .update({ incident_id: incidentId })
      .eq("id", log.id)
      .is("incident_id", null);

    await supabase.from("incident_evidence").insert({
      workspace_id: workspaceId,
      incident_id: incidentId,
      evidence_type: "log",
      reference_id: String(log.id),
      title: `[${log.level}] Correlated operational log (${log.request_id})`,
      summary: String(log.message),
      payload: { request_id: log.request_id, trace_id: log.trace_id },
    });
  }

  // 6. Attach historical Knowledge Base match if available
  if (created) {
    const { data: kbMatches } = await supabase
      .from("knowledge_base_entries")
      .select("id, problem_pattern, remediation_action, resolution_seconds")
      .eq("workspace_id", workspaceId)
      .eq("service_name", service.name)
      .order("created_at", { ascending: false })
      .limit(2);

    for (const kb of kbMatches ?? []) {
      await supabase.from("incident_evidence").insert({
        workspace_id: workspaceId,
        incident_id: incidentId,
        evidence_type: "historical_kb",
        reference_id: String(kb.id),
        title: `Historical postmortem match on ${service.name}`,
        summary: `${kb.problem_pattern} (resolved in ${kb.resolution_seconds}s via ${kb.remediation_action})`,
        payload: kb as unknown as Record<string, unknown>,
      });
    }
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspaceId,
    incident_id: incidentId,
    actor_name: actorName,
    event_type: created ? "INCIDENT_DETECTED" : "ALERTS_CORRELATED",
    summary: created
      ? `Correlated ${alertsCreated} alert(s) into ${incidentCode} on ${service.name}`
      : `Correlated ${alertsCreated} additional alert(s) into active incident ${incidentCode}`,
    details: { incident_code: incidentCode, severity: topSeverity, alerts_created: alertsCreated },
  });

  return { incidentId, incidentCode, created, alertsCreated };
}
