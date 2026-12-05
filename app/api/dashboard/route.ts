import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { safeErrorResponse } from "@/lib/sentinel/security";
import { sanitizeServiceForClient } from "@/lib/sentinel/cloud-control";
import type {
  AlertRecord,
  AuditLogEntry,
  IncidentRecord,
  MonitoredService,
  RemediationRun,
} from "@/lib/sentinel/types";

export async function GET(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const { supabase, workspace, member } = session;
  const hoursParam = req.nextUrl.searchParams.get("hours") ?? "0";
  const parsedHours = Number(hoursParam);
  const isLiveStream = parsedHours === 0;
  const windowHours = [1, 6, 24].includes(parsedHours) ? parsedHours : 1;
  const metricCutoff = new Date(
    Date.now() - (isLiveStream ? 30 * 60_000 : windowHours * 3600_000),
  ).toISOString();

  const [
    { data: services },
    { data: dependencies },
    { data: metrics },
    { data: incidents },
    { data: alerts },
    { data: runs },
    { data: auditLogs },
    { data: members },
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
      .from("metric_samples")
      .select("*")
      .eq("workspace_id", workspace.id)
      .gte("recorded_at", metricCutoff)
      .order("recorded_at", { ascending: false })
      .limit(600),
    supabase
      .from("incidents")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("detected_at", { ascending: false })
      .limit(40),
    supabase
      .from("alerts")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("triggered_at", { ascending: false })
      .limit(30),
    supabase
      .from("remediation_runs")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(25),
    supabase
      .from("audit_logs")
      .select("*")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(25),
    supabase
      .from("workspace_members")
      .select("id, display_name, email, role")
      .eq("workspace_id", workspace.id),
  ]);

  const serviceList = ((services ?? []) as MonitoredService[]).map(
    sanitizeServiceForClient,
  );
  const serviceNameMap = new Map(serviceList.map((s) => [s.id, s.name]));

  const incidentList = ((incidents ?? []) as IncidentRecord[]).map((inc) => ({
    ...inc,
    service_name: serviceNameMap.get(inc.service_id) ?? "Unknown Service",
  }));
  const runList = (runs ?? []) as RemediationRun[];
  const alertList = (alerts ?? []) as AlertRecord[];
  const auditList = (auditLogs ?? []) as AuditLogEntry[];

  const probeOnlyServiceIds = new Set(
    serviceList
      .filter(
        (s) =>
          s.telemetry_mode === "external_probe" &&
          !s.metadata?.runtime_telemetry,
      )
      .map((s) => s.id),
  );

  // Aggregate time-bucketed fleet performance metrics for Overview charts.
  // Exclude unmeasured probe-only zeros from CPU/Memory averages and preserve peak spikes when anomalies occur.
  const buckets = new Map<
    string,
    {
      time: string;
      cpuSum: number;
      cpuCount: number;
      cpuMax: number;
      memSum: number;
      memCount: number;
      memMax: number;
      latSum: number;
      latMax: number;
      errSum: number;
      errMax: number;
      rpsSum: number;
      count: number;
      hasAnomaly: boolean;
    }
  >();

  const orderedMetrics = [...(metrics ?? [])].reverse();
  for (const m of orderedMetrics) {
    const dt = new Date(String(m.recorded_at));
    let key: string;
    let label: string;
    if (isLiveStream) {
      // 5-second bucket so every real-time probe animates immediately across the chart
      dt.setUTCMilliseconds(0);
      dt.setUTCSeconds(Math.floor(dt.getUTCSeconds() / 5) * 5);
      key = dt.toISOString();
      label = `${dt.toISOString().slice(11, 19)} UTC`;
    } else if (windowHours === 1) {
      dt.setUTCMilliseconds(0);
      dt.setUTCSeconds(Math.floor(dt.getUTCSeconds() / 15) * 15);
      key = dt.toISOString();
      label = `${dt.toISOString().slice(11, 19)} UTC`;
    } else {
      dt.setUTCSeconds(0, 0);
      dt.setUTCMinutes(Math.floor(dt.getUTCMinutes() / 2) * 2);
      key = dt.toISOString();
      label = `${dt.toISOString().slice(11, 16)} UTC`;
    }
    const cur = buckets.get(key) ?? {
      time: label,
      cpuSum: 0,
      cpuCount: 0,
      cpuMax: 0,
      memSum: 0,
      memCount: 0,
      memMax: 0,
      latSum: 0,
      latMax: 0,
      errSum: 0,
      errMax: 0,
      rpsSum: 0,
      count: 0,
      hasAnomaly: false,
    };
    const isProbeOnly = probeOnlyServiceIds.has(String(m.service_id));
    const hasCpu = m.cpu_pct !== null && m.cpu_pct !== undefined;
    const hasMem = m.memory_pct !== null && m.memory_pct !== undefined;
    const cpuVal = hasCpu ? Number(m.cpu_pct) : 0;
    const memVal = hasMem ? Number(m.memory_pct) : 0;
    const latVal = Number(m.latency_ms);
    const errVal = Number(m.error_rate_pct);

    if ((!isProbeOnly && (hasCpu || hasMem)) || (hasCpu && cpuVal > 0) || (hasMem && memVal > 0)) {
      if (hasCpu) {
        cur.cpuSum += cpuVal;
        cur.cpuCount += 1;
        cur.cpuMax = Math.max(cur.cpuMax, cpuVal);
      }
      if (hasMem) {
        cur.memSum += memVal;
        cur.memCount += 1;
        cur.memMax = Math.max(cur.memMax, memVal);
      }
    }
    cur.latSum += latVal;
    cur.latMax = Math.max(cur.latMax, latVal);
    cur.errSum += errVal;
    cur.errMax = Math.max(cur.errMax, errVal);
    cur.rpsSum += Number(m.throughput_rps);
    cur.count += 1;
    if (Boolean(m.is_anomalous) || m.source === "fault_injection") {
      cur.hasAnomaly = true;
    }
    buckets.set(key, cur);
  }

  const chartSeries = Array.from(buckets.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-40)
    .map(([, b]) => {
      const avgCpu = b.cpuCount > 0 ? b.cpuSum / b.cpuCount : null;
      const avgMem = b.memCount > 0 ? b.memSum / b.memCount : null;
      const avgLat = b.latSum / b.count;
      const avgErr = b.errSum / b.count;
      return {
        time: b.time,
        CPU:
          avgCpu === null
            ? null
            : Number((b.hasAnomaly ? b.cpuMax : avgCpu).toFixed(1)),
        Memory:
          avgMem === null
            ? null
            : Number((b.hasAnomaly ? b.memMax : avgMem).toFixed(1)),
        Latency: Math.round(b.hasAnomaly ? b.latMax : avgLat),
        Errors: Number((b.hasAnomaly ? b.errMax : avgErr).toFixed(2)),
        Throughput: Math.round(b.rpsSum),
      };
    });

  const avgAvailability = serviceList.length
    ? Number(
        (
          serviceList.reduce((acc, s) => acc + Number(s.availability), 0) /
          serviceList.length
        ).toFixed(2),
      )
    : 100;

  const avgLatency = serviceList.length
    ? Math.round(
        serviceList.reduce((acc, s) => acc + Number(s.latency_ms), 0) /
          serviceList.length,
      )
    : 0;

  const avgErrorRate = serviceList.length
    ? Number(
        (
          serviceList.reduce((acc, s) => acc + Number(s.error_rate_pct), 0) /
          serviceList.length
        ).toFixed(2),
      )
    : 0;

  const activeIncidents = incidentList.filter(
    (i) => i.status !== "RESOLVED" && i.status !== "FAILED",
  );
  const resolvedWithMttr = incidentList.filter(
    (i) => i.status === "RESOLVED" && typeof i.mttr_seconds === "number",
  );
  const mttrMinutes = resolvedWithMttr.length
    ? Number(
        (
          resolvedWithMttr.reduce((acc, i) => acc + Number(i.mttr_seconds), 0) /
          resolvedWithMttr.length /
          60
        ).toFixed(1),
      )
    : 0;

  const verifiedRuns = runList.filter((r) => r.verification_status === "passed").length;
  const completedRuns = runList.filter((r) => r.execution_status === "succeeded").length;

  const mostCriticalActive =
    activeIncidents.find((i) => i.severity === "critical") ??
    activeIncidents[0] ??
    null;

  const degradedServices = serviceList.filter((s) => s.status !== "healthy");

  const aiOperationsSummary = {
    health_status:
      serviceList.length === 0
        ? "No monitored services registered yet. Connect a website URL in Services to begin real-time probing."
        : degradedServices.length === 0
          ? "All monitored services are operating within SLO baselines."
          : `${degradedServices.length} service(s) experiencing operational degradation (${degradedServices.map((s) => s.name).join(", ")}).`,
    most_critical_incident: mostCriticalActive
      ? `${mostCriticalActive.incident_code}: ${mostCriticalActive.title} (${mostCriticalActive.status.replace(/_/g, " ")})`
      : "No active critical incidents.",
    recent_recovery_activity: runList[0]
      ? `Latest recovery (${runList[0].action_id}) verification: ${runList[0].verification_status}`
      : "No recovery workflows executed yet.",
    operational_risk:
      activeIncidents.length > 0
        ? `Pending remediation review on ${activeIncidents.length} open incident(s); monitor downstream dependencies.`
        : serviceList.length === 0
          ? "Connect your production HTTPS endpoint to establish baseline SLO measurements."
          : "Low operational risk; baseline error rates and tail latency remain nominal.",
  };

  return NextResponse.json({
    workspace,
    operator: {
      id: member.user_id,
      name: member.display_name,
      email: member.email,
      role: member.role,
    },
    team: members ?? [],
    kpis: {
      availabilityPct: avgAvailability,
      activeIncidents: activeIncidents.length,
      criticalIncidents: activeIncidents.filter((i) => i.severity === "critical")
        .length,
      avgResponseMs: avgLatency,
      errorRatePct: avgErrorRate,
      successfulRecoveries: verifiedRuns,
      totalExecutions: completedRuns,
      mttrMinutes,
      monitoredServices: serviceList.length,
      healthyServices: serviceList.filter((s) => s.status === "healthy").length,
    },
    services: serviceList,
    dependencies: dependencies ?? [],
    chartSeries,
    incidents: incidentList,
    alerts: alertList,
    remediationRuns: runList,
    auditLogs: auditList,
    aiOperationsSummary,
  });
}
