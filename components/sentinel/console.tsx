"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  Clock3,
  Flame,
  Radio,
  RotateCcw,
  Search,
  Sparkles,
  Wand2,
  Zap,
  Globe,
} from "lucide-react";
import { Terrain } from "@/components/terrain";
import { AuthGate } from "./auth-gate";
import { ConnectWebsiteModal } from "./connect-website-modal";
import { Sidebar, Topbar } from "./shell";
import { ServerChatWidget } from "./server-chat-widget";
import { OverviewView, type DashboardPayload } from "./overview-view";
import { ServicesView } from "./services-view";
import { IncidentsView } from "./incidents-view";
import { InvestigationView } from "./investigation-view";
import { RecoveryView } from "./recovery-view";
import { ObservabilityView, TopologyView } from "./observability-view";
import {
  EvaluationView,
  KnowledgeBaseView,
  SettingsView,
} from "./knowledge-eval-view";
import {
  Modal,
  SENTINEL_PAGES,
  StatusPill,
  ToastBanner,
  formatUtcTime,
  getFriendlyActionName,
  type SentinelPage,
  type ToastNotice,
} from "./ui-helpers";
import {
  FAULT_SCENARIOS,
  type FaultScenarioId,
} from "@/lib/sentinel/fault-scenarios";
import {
  STRESS_PRESETS,
  type RealStressTestSummary,
  type StressPresetId,
} from "@/lib/sentinel/stress-test";

const PAGE_DESCRIPTIONS: Record<SentinelPage, string> = {
  Overview:
    "Autonomous operations fleet health, real-time telemetry, correlated incidents, and recovery readiness.",
  Services:
    "Per-service SLO metrics, live HTTP health probing, dependency context, and release telemetry.",
  Incidents:
    "Correlated incident lifecycle queue with 14-section root-cause, evidence, remediation, and audit dossiers.",
  "AI Investigation":
    "Gemini-powered evidence-grounded root-cause analysis and Adaption AI SRE operations copilot.",
  "Recovery Center":
    "Allowlisted self-healing workflows with human approval gates, idempotent execution, and 3-sample verification.",
  Observability:
    "PostgreSQL-backed metrics explorer, structured log search, threshold alerts, and immutable audit stream.",
  "Topology Map":
    "Interactive dependency graph highlighting service blast radius and degraded call paths.",
  "Knowledge Base":
    "Verified postmortem memory automatically populated upon successful recovery verification.",
  "AI Evaluation":
    "Adaption Labs cross-model AI judge, anomaly confusion matrix (precision/recall/F1), and safety auditing.",
  Settings:
    "Workspace SLO thresholds, RBAC operator roster, telemetry webhook security, and baseline recovery.",
};

const pageSlug = (p: string) => p.toLowerCase().replaceAll(" ", "-");

export function SentinelConsole({
  initialAuthenticated,
}: {
  initialAuthenticated: boolean;
}) {
  const [authenticated, setAuthenticated] = useState(initialAuthenticated);
  const [page, setPage] = useState<SentinelPage>("Overview");
  const [collapsed, setCollapsed] = useState(false);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [rangeHours, setRangeHours] = useState(0);
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(initialAuthenticated);

  const [selectedServiceId, setSelectedServiceId] = useState<string | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("");
  const [incidentDetailOpen, setIncidentDetailOpen] = useState(false);

  const [modal, setModal] = useState<
    "" | "search" | "notifications" | "inject" | "connect" | "stress"
  >("");
  const [searchQuery, setSearchQuery] = useState("");
  const [toast, setToast] = useState<ToastNotice | null>(null);
  const [probingAll, setProbingAll] = useState(false);
  const [autoProbe, setAutoProbe] = useState(false);
  const [liveStream, setLiveStream] = useState(false);
  const [autonomousSelfHeal, setAutonomousSelfHeal] = useState(true);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const escalatingRef = useRef(false);

  // Fault injection console state
  const [overviewTab, setOverviewTab] = useState(0);
  const [scenarioId, setScenarioId] = useState<FaultScenarioId>("high_cpu");
  const [targetServiceSlug, setTargetServiceSlug] = useState("background-worker");
  const [persistentFault, setPersistentFault] = useState(false);
  const [injecting, setInjecting] = useState(false);
  const [resetting, setResetting] = useState(false);

  // Live Stress Test (Real HTTPS Load + Grafana k6) state
  const [stressPreset, setStressPreset] = useState<StressPresetId>("medium");
  const [stressTargetSlug, setStressTargetSlug] = useState("");
  const [grafanaStackId, setGrafanaStackId] = useState("");
  const [useStrictStressSlo, setUseStrictStressSlo] = useState(false);
  const [strictStressMs, setStrictStressMs] = useState(650);
  const [stressAutoInvestigate, setStressAutoInvestigate] = useState(true);
  const [stressRunning, setStressRunning] = useState(false);
  const [stressFixing, setStressFixing] = useState(false);
  const [stressResult, setStressResult] = useState<{
    summary: RealStressTestSummary;
    incident: {
      incidentId: string;
      incidentCode: string;
      alertsCreated: number;
    } | null;
    aiDiagnosis: {
      model: string;
      rootCause: string;
      recommendedAction: string;
      strategyTitle: string | null;
      adaptionVerdict: string | null;
      adaptionScore: number | null;
    } | null;
    strictThresholdUsedMs: number;
  } | null>(null);
  const [chatOpen, setChatOpen] = useState(false);

  const notify = useCallback(
    (kind: ToastNotice["kind"], message: string) => {
      const id = Date.now();
      setToast({ id, kind, message });
      setTimeout(() => {
        setToast((cur) => (cur?.id === id ? null : cur));
      }, 6500);
    },
    [],
  );

  const refreshDashboard = useCallback(
    async (hoursOverride?: number) => {
      const hrs = hoursOverride ?? rangeHours;
      try {
        const res = await fetch(`/api/dashboard?hours=${hrs}`, {
          cache: "no-store",
        });
        if (res.status === 401) {
          setAuthenticated(false);
          setData(null);
          setLoading(false);
          return;
        }
        if (!res.ok) {
          setLoading(false);
          return;
        }
        const payload = (await res.json()) as DashboardPayload;
        setAuthenticated(true);
        setData(payload);
        setAutoProbe(Boolean(payload.workspace.auto_probe_enabled));
        setAutonomousSelfHeal(payload.workspace.autonomous_self_heal !== false);
        setLoading(false);
        setSelectedIncidentId((cur) => {
          if (cur && payload.incidents.some((i) => i.id === cur)) return cur;
          const active = payload.incidents.find((i) => i.status !== "RESOLVED");
          return active?.id || payload.incidents[0]?.id || "";
        });
        setSelectedServiceId((cur) => {
          if (cur && payload.services.some((s) => s.id === cur)) return cur;
          return payload.services[0]?.id || null;
        });
      } catch {
        setLoading(false);
      }
    },
    [rangeHours],
  );

  useEffect(() => {
    if (!authenticated) return;
    let active = true;
    (async () => {
      try {
        const res = await fetch(`/api/dashboard?hours=${rangeHours}`, {
          cache: "no-store",
        });
        if (!active) return;
        if (res.status === 401) {
          setAuthenticated(false);
          setData(null);
          setLoading(false);
          return;
        }
        if (!res.ok) {
          setLoading(false);
          return;
        }
        const payload = (await res.json()) as DashboardPayload;
        if (!active) return;
        setAuthenticated(true);
        setData(payload);
        setAutoProbe(Boolean(payload.workspace.auto_probe_enabled));
        setAutonomousSelfHeal(payload.workspace.autonomous_self_heal !== false);
        setLoading(false);
        setSelectedIncidentId((cur) => {
          if (cur && payload.incidents.some((i) => i.id === cur)) return cur;
          const openInc = payload.incidents.find((i) => i.status !== "RESOLVED");
          return openInc?.id || payload.incidents[0]?.id || "";
        });
        setSelectedServiceId((cur) => {
          if (cur && payload.services.some((s) => s.id === cur)) return cur;
          return payload.services[0]?.id || null;
        });
      } catch {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [authenticated, rangeHours]);

  useEffect(() => {
    const syncHash = () => {
      const hash = location.hash.slice(1);
      const matched = SENTINEL_PAGES.find((p) => pageSlug(p) === hash);
      if (matched) setPage(matched);
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchQuery("");
        setModal("search");
      }
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      window.removeEventListener("hashchange", syncHash);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  function navigate(next: SentinelPage) {
    setPage(next);
    location.hash = pageSlug(next);
    setModal("");
    setMobileMenu(false);
    if (next !== "Incidents") {
      setIncidentDetailOpen(false);
    }
  }

  function openIncidentDetail(id: string) {
    setSelectedIncidentId(id);
    setIncidentDetailOpen(true);
    setPage("Incidents");
    location.hash = pageSlug("Incidents");
    setModal("");
  }

  async function signOut() {
    await fetch("/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "signout" }),
    });
    setAuthenticated(false);
    setData(null);
  }

  const runProbeAll = useCallback(
    async (silent = false) => {
      setProbingAll(true);
      try {
        const res = await fetch("/api/services/probe-all", { method: "POST" });
        if (!res.ok) {
          if (!silent) notify("error", "Live probe sweep failed.");
          return;
        }
        const json = (await res.json()) as {
          probedCount: number;
          results: Array<{ healthy: boolean }>;
        };
        const healthyCount = json.results.filter((r) => r.healthy).length;
        if (!silent) {
          notify(
            healthyCount === json.probedCount ? "success" : "info",
            `Probed ${json.probedCount} service(s): ${healthyCount} healthy.`,
          );
        }
        await refreshDashboard();
      } finally {
        setProbingAll(false);
      }
    },
    [notify, refreshDashboard],
  );

  const canOperate = data ? data.operator.role !== "viewer" : false;

  useEffect(() => {
    if (!authenticated || !canOperate) return;
    if (liveStream) {
      const timer = setInterval(() => {
        void runProbeAll(true);
      }, 5_000);
      return () => clearInterval(timer);
    }
    if (autoProbe) {
      const timer = setInterval(() => {
        void runProbeAll(true);
      }, 30_000);
      return () => clearInterval(timer);
    }
  }, [authenticated, canOperate, autoProbe, liveStream, runProbeAll]);

  function toggleLiveStream() {
    const next = !liveStream;
    setLiveStream(next);
    if (next) {
      setRangeHours(0);
      void runProbeAll(true);
      notify("info", "Live 5s real-time streaming enabled — graph updates every 5 seconds.");
    } else {
      notify("info", "Live 5s streaming paused.");
    }
  }

  async function toggleAutoProbe() {
    const next = !autoProbe;
    setAutoProbe(next);
    const res = await fetch("/api/workspace/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ autoProbeEnabled: next }),
    });
    if (res.ok) {
      notify(
        "info",
        next
          ? "Auto 30s live probing enabled and saved to your account."
          : "Auto 30s live probing paused and saved.",
      );
    }
  }

  async function toggleAutonomousSelfHeal() {
    const next = !autonomousSelfHeal;
    setAutonomousSelfHeal(next);
    const res = await fetch("/api/workspace/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ autonomousSelfHeal: next }),
    });
    if (res.ok) {
      notify(
        "info",
        next
          ? "30-second Autonomous Self-Heal policy enabled and saved."
          : "Autonomous 30s escalation paused — manual approval required.",
      );
    }
  }

  useEffect(() => {
    if (!authenticated || !canOperate || !autonomousSelfHeal || !data) return;
    const openIncidents = data.incidents.filter((i) =>
      ["DETECTED", "INVESTIGATING", "AWAITING_APPROVAL"].includes(i.status),
    );
    if (openIncidents.length === 0) return;

    const timer = setInterval(async () => {
      const current = Date.now();
      setNowMs(current);

      const hasAged30s = openIncidents.some(
        (i) => current - new Date(i.detected_at).getTime() >= 30_000,
      );
      if (hasAged30s && !escalatingRef.current) {
        escalatingRef.current = true;
        try {
          const res = await fetch("/api/incidents/auto-escalate", {
            method: "POST",
          });
          if (res.ok) {
            const json = (await res.json()) as {
              processed: number;
              results: Array<{
                incidentCode: string;
                actionId: string;
                passed: boolean;
                mttrSeconds?: number;
              }>;
            };
            if (json.processed > 0) {
              const resolved = json.results.filter((r) => r.passed);
              const exhausted = json.results.filter(
                (r: { passed: boolean; exhaustedRetries?: boolean }) =>
                  !r.passed && r.exhaustedRetries,
              );
              if (resolved.length > 0) {
                notify(
                  "success",
                  `Autonomous 30s Self-Heal resolved ${resolved.map((r) => `${r.incidentCode} (${r.actionId})`).join(", ")}.`,
                );
              } else if (exhausted.length > 0) {
                notify(
                  "info",
                  `Stopped automatic retries on ${exhausted.map((r) => r.incidentCode).join(", ")} after 2 failed verifications — inspect Recovery Center.`,
                );
              }
              await refreshDashboard();
            }
          }
        } finally {
          escalatingRef.current = false;
        }
      }
    }, 1000);

    return () => clearInterval(timer);
  }, [authenticated, canOperate, autonomousSelfHeal, data, notify, refreshDashboard]);

  const handleAutoFixIncident = useCallback(
    async (incidentId: string): Promise<boolean> => {
      try {
        const res = await fetch(
          `/api/incidents/${encodeURIComponent(incidentId)}/auto-fix`,
          { method: "POST" },
        );
        const json = (await res.json()) as {
          ok?: boolean;
          passed?: boolean;
          inProgress?: boolean;
          pendingRollout?: boolean;
          incidentCode?: string;
          actionId?: string;
          mttrSeconds?: number;
          alternativeActionId?: string;
          summary?: string;
          error?: string;
        };
        if (!res.ok) {
          notify("error", json.error || "Auto-Fix failed.");
          return false;
        }
        if (json.passed) {
          notify(
            "success",
            `${json.incidentCode} auto-fixed via ${json.actionId} (${json.mttrSeconds ?? 0}s MTTR).`,
          );
        } else if (json.pendingRollout || json.inProgress) {
          notify(
            "info",
            json.summary ||
              `${json.incidentCode} remediation rollout is waiting for deployment readiness.`,
          );
        } else {
          notify(
            "info",
            `${json.incidentCode}: verification did not clear (${json.summary}).${json.alternativeActionId ? ` Staged fallback "${json.alternativeActionId}".` : ""}`,
          );
        }
        await refreshDashboard();
        return Boolean(json.passed);
      } catch {
        notify("error", "Network error while running Auto-Fix.");
        return false;
      }
    },
    [notify, refreshDashboard],
  );

  async function runFaultInjection(e: React.FormEvent) {
    e.preventDefault();
    setInjecting(true);
    const activeSlug =
      data?.services.find((s) => s.slug === targetServiceSlug)?.slug ??
      data?.services[0]?.slug ??
      targetServiceSlug;
    try {
      const res = await fetch("/api/telemetry/fault-inject", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scenarioId,
          serviceSlug: activeSlug,
          persistentFault,
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        serviceName?: string;
        incident?: {
          incidentId: string;
          incidentCode: string;
          alertsCreated: number;
        } | null;
      };
      if (!res.ok) {
        notify("error", json.error || "Fault injection failed.");
        return;
      }

      setModal("");
      if (scenarioId === "high_cpu" || scenarioId === "memory_pressure") {
        setOverviewTab(0);
      } else if (scenarioId === "error_spike") {
        setOverviewTab(2);
      } else {
        setOverviewTab(1);
      }
      await refreshDashboard();

      if (json.incident) {
        notify(
          "info",
          `Fault injected on ${json.serviceName}: correlated ${json.incident.alertsCreated} alert(s) into ${json.incident.incidentCode}.`,
        );
        openIncidentDetail(json.incident.incidentId);
      } else {
        notify("success", `Telemetry injected into ${json.serviceName}.`);
      }
    } finally {
      setInjecting(false);
    }
  }

  function getEligibleStressTargets(list: DashboardPayload["services"]) {
    const verifiedHttps = list.filter(
      (s) => s.endpoint_url?.startsWith("https://") && s.metadata?.domain_verified === true,
    );
    const baselineHealth = list.filter((s) =>
      s.endpoint_url?.startsWith("/api/health"),
    );
    return [...verifiedHttps, ...baselineHealth];
  }

  function openStressModal(preferredSlug?: string) {
    const targets = getEligibleStressTargets(data?.services ?? []);
    const fallbackSlug = targets[0]?.slug ?? "";
    setStressTargetSlug(
      preferredSlug && targets.some((s) => s.slug === preferredSlug)
        ? preferredSlug
        : stressTargetSlug && targets.some((s) => s.slug === stressTargetSlug)
          ? stressTargetSlug
          : fallbackSlug,
    );
    setStressResult(null);
    setModal("stress");
  }

  async function runRealStressTest(overrides?: {
    preset?: StressPresetId;
    strictMs?: number;
  }) {
    const chosenPreset = overrides?.preset ?? stressPreset;
    const strictOverride =
      overrides?.strictMs ?? (useStrictStressSlo ? strictStressMs : undefined);
    setStressRunning(true);
    try {
      const res = await fetch("/api/telemetry/stress-test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          serviceSlug: stressTargetSlug || undefined,
          preset: chosenPreset,
          grafanaStackId: grafanaStackId.trim() || undefined,
          strictLatencyThresholdMs: strictOverride,
          autoInvestigateNow: stressAutoInvestigate,
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        summary?: RealStressTestSummary;
        incident?: {
          incidentId: string;
          incidentCode: string;
          alertsCreated: number;
        } | null;
        aiDiagnosis?: {
          model: string;
          rootCause: string;
          recommendedAction: string;
          strategyTitle: string | null;
          adaptionVerdict: string | null;
          adaptionScore: number | null;
        } | null;
        strictThresholdUsedMs?: number;
      };
      if (!res.ok || !json.summary) {
        notify("error", json.error || "Live stress test failed.");
        return;
      }

      setStressResult({
        summary: json.summary,
        incident: json.incident ?? null,
        aiDiagnosis: json.aiDiagnosis ?? null,
        strictThresholdUsedMs: json.strictThresholdUsedMs ?? 2500,
      });
      setOverviewTab(json.summary.overallErrorRatePct > 1 ? 2 : 1);
      await refreshDashboard();

      if (json.incident) {
        notify(
          "info",
          `Live stress hit ${json.summary.targetServiceName} (${json.summary.totalRequests} reqs, p95 ${json.summary.overallP95LatencyMs}ms) and opened real incident ${json.incident.incidentCode}!`,
        );
      } else {
        notify(
          "success",
          `Live stress finished: ${json.summary.totalRequests} reqs to ${json.summary.targetServiceName} (p95 ${json.summary.overallP95LatencyMs}ms, ${json.summary.overallErrorRatePct}% errors) — stayed healthy!`,
        );
      }
    } finally {
      setStressRunning(false);
    }
  }

  async function restoreBaseline() {
    setResetting(true);
    try {
      const res = await fetch("/api/telemetry/reset", { method: "POST" });
      const json = (await res.json().catch(() => ({}))) as {
        preservedServices?: boolean;
      };
      if (!res.ok) {
        notify("error", "Baseline restore failed.");
        return;
      }
      await refreshDashboard();
      notify(
        "success",
        json.preservedServices
          ? "Restored clean healthy baseline while preserving all connected websites & settings."
          : "Restored clean operational baseline across all services.",
      );
    } finally {
      setResetting(false);
    }
  }

  if (!authenticated) {
    return (
      <AuthGate
        onAuthenticated={() => {
          setAuthenticated(true);
          void refreshDashboard();
        }}
      />
    );
  }

  if (!data || loading) {
    return (
      <main aria-label="Loading Project Sentinel" className="stack">
        <div className="panel content-card">
          <div className="eyebrow">PROJECT SENTINEL</div>
          <h1>Connecting to operations control plane…</h1>
        </div>
        <div className="stats">
          {Array.from({ length: 6 }, (_, i) => (
            <div key={i} className="panel h-32 animate-pulse" />
          ))}
        </div>
      </main>
    );
  }

  const healthLevel: "healthy" | "degraded" | "critical" =
    data.kpis.criticalIncidents > 0 ||
    data.services.some((s) => s.status === "unhealthy")
      ? "critical"
      : data.kpis.activeIncidents > 0 ||
          data.services.some((s) => s.status !== "healthy")
        ? "degraded"
        : "healthy";

  const activeNotifications = data.incidents.filter(
    (i) => i.status !== "RESOLVED",
  );

  return (
    <div className={`app-shell ${collapsed ? "collapsed" : ""}`}>
      <ToastBanner toast={toast} dismiss={() => setToast(null)} />

      <Sidebar
        page={page}
        go={navigate}
        collapsed={collapsed}
        collapse={() => setCollapsed(!collapsed)}
        mobile={mobileMenu}
        hide={() => setMobileMenu(false)}
        activeCount={data.kpis.activeIncidents}
        operatorName={data.operator.name}
        operatorRole={data.operator.role}
        workspaceName={data.workspace.name}
        environment={data.workspace.environment}
        healthLevel={healthLevel}
        onSignOut={() => void signOut()}
      />

      <div className="main-shell">
        <Topbar
          page={page}
          openModal={(m) => {
            if (m === "profile") {
              navigate("Settings");
            } else {
              setSearchQuery("");
              if (m === "chat") {
                setChatOpen((v) => !v);
                return;
              }
              if (m === "stress") {
                openStressModal();
                return;
              }
              if (m === "inject") {
                const defaultSlug = FAULT_SCENARIOS[scenarioId].defaultServiceSlug;
                const validDefault = data.services.find((s) => s.slug === defaultSlug)?.slug;
                const currentValid = data.services.find((s) => s.slug === targetServiceSlug)?.slug;
                setTargetServiceSlug(currentValid || validDefault || data.services[0]?.slug || "");
              }
              setModal(m as "search" | "notifications" | "inject" | "stress");
            }
          }}
          menu={() => setMobileMenu(true)}
          operatorName={data.operator.name}
          environment={data.workspace.environment}
          healthLevel={healthLevel}
          hasNotifications={activeNotifications.length > 0}
        />

        <main>
          <section
            className={`hero ${page !== "Overview" ? "sub-hero" : ""}`}
          >
            <Terrain />
            <div className="hero-copy">
              <div className="eyebrow">
                <i className="tiny-bars" />
                {page === "Overview"
                  ? "AUTONOMOUS OPERATIONS CONTROL PLANE"
                  : `SENTINEL · ${data.workspace.name.toUpperCase()}`}
              </div>
              <h1>
                {page === "Overview" ? "Project Sentinel" : page}
                <span className="period">.</span>
              </h1>
              <p>{PAGE_DESCRIPTIONS[page]}</p>
            </div>

            {page === "Overview" && (
              <div className="hero-tools">
                <span className="live">
                  <i
                    className={`status-dot ${
                      healthLevel === "critical"
                        ? "red"
                        : healthLevel === "degraded"
                          ? "amber"
                          : "green"
                    }`}
                  />
                  TELEMETRY PIPELINE LIVE
                </span>
                <div className="inline">
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => setModal("connect")}
                  >
                    <Globe size={13} />
                    Connect Website
                  </button>
                  <button
                    type="button"
                    className="secondary"
                    disabled={resetting}
                    onClick={() => void restoreBaseline()}
                  >
                    <RotateCcw size={13} />
                    {resetting ? "Restoring…" : "Restore Baseline"}
                  </button>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => openStressModal()}
                  >
                    <Flame size={14} />
                    Real Stress Test
                  </button>
                  <button
                    type="button"
                    className="primary"
                    onClick={() => setModal("inject")}
                  >
                    <Zap size={14} />
                    Inject Fault
                  </button>
                </div>
              </div>
            )}
          </section>

          <div className="page-content">
            {page === "Overview" && (
              <>
                <div className="section-line">
                  <h2>System Overview</h2>
                  <span>
                    <Clock3 size={12} />
                    PostgreSQL + Gemini · {data.workspace.environment.toUpperCase()}
                  </span>
                </div>
                <OverviewView
                  data={data}
                  rangeHours={rangeHours}
                  onChangeRange={(h) => setRangeHours(h)}
                  chartTab={overviewTab}
                  onChangeChartTab={setOverviewTab}
                  onSelectService={(svc) => {
                    setSelectedServiceId(svc.id);
                    navigate("Services");
                  }}
                  onSelectIncident={(inc) => openIncidentDetail(inc.id)}
                  onNavigate={navigate}
                  onOpenConnect={() => setModal("connect")}
                  onProbeAll={() => void runProbeAll(false)}
                  probingAll={probingAll}
                  autoProbe={autoProbe}
                  onToggleAutoProbe={() => void toggleAutoProbe()}
                  liveStream={liveStream}
                  onToggleLiveStream={toggleLiveStream}
                  onAutoFixIncident={handleAutoFixIncident}
                  autonomousSelfHeal={autonomousSelfHeal}
                  onToggleAutonomousSelfHeal={() => void toggleAutonomousSelfHeal()}
                  nowMs={nowMs}
                />
              </>
            )}

            {page === "Services" && (
              <ServicesView
                services={data.services}
                selectedServiceId={selectedServiceId}
                onSelectServiceId={setSelectedServiceId}
                onRefreshDashboard={() => refreshDashboard()}
                onNotify={notify}
                onOpenIncident={openIncidentDetail}
                onOpenConnect={() => setModal("connect")}
                onProbeAll={() => void runProbeAll(false)}
                probingAll={probingAll}
                onOpenStressTest={(slug) => openStressModal(slug)}
              />
            )}

            {page === "Incidents" && (
              <IncidentsView
                incidents={data.incidents}
                selectedIncidentId={selectedIncidentId}
                detailOpen={incidentDetailOpen}
                onOpenDetail={openIncidentDetail}
                onCloseDetail={() => setIncidentDetailOpen(false)}
                onNavigate={navigate}
                onRefreshDashboard={() => refreshDashboard()}
                onNotify={notify}
                onAutoFixIncident={handleAutoFixIncident}
                autonomousSelfHeal={autonomousSelfHeal}
                onToggleAutonomousSelfHeal={() => void toggleAutonomousSelfHeal()}
                nowMs={nowMs}
              />
            )}

            {page === "AI Investigation" && (
              <InvestigationView
                incidents={data.incidents}
                selectedIncidentId={selectedIncidentId}
                onSelectIncidentId={setSelectedIncidentId}
                onRefreshDashboard={() => refreshDashboard()}
                onNavigate={navigate}
                onNotify={notify}
                onOpenChat={() => setChatOpen(true)}
                canOperate={canOperate}
              />
            )}

            {page === "Recovery Center" && (
              <RecoveryView
                data={data}
                selectedIncidentId={selectedIncidentId}
                onSelectIncidentId={setSelectedIncidentId}
                onRefreshDashboard={() => refreshDashboard()}
                onNavigate={navigate}
                onNotify={notify}
              />
            )}

            {page === "Observability" && (
              <ObservabilityView
                data={data}
                onOpenIncident={openIncidentDetail}
              />
            )}

            {page === "Topology Map" && (
              <TopologyView
                data={data}
                onSelectService={(svc) => {
                  setSelectedServiceId(svc.id);
                  navigate("Services");
                }}
                onRefreshDashboard={() => refreshDashboard()}
                onNotify={notify}
              />
            )}

            {page === "Knowledge Base" && (
              <KnowledgeBaseView onNotify={notify} />
            )}

            {page === "AI Evaluation" && <EvaluationView onNotify={notify} />}

            {page === "Settings" && (
              <SettingsView
                data={data}
                onRefreshDashboard={() => refreshDashboard()}
                onNotify={notify}
                autonomousSelfHeal={autonomousSelfHeal}
                onToggleAutonomousSelfHeal={() => void toggleAutonomousSelfHeal()}
              />
            )}
          </div>

          <footer>
            <span>
              <Activity size={13} />
              Project Sentinel · Autonomous Operations Intelligence
            </span>
            <span>
              Supabase RLS <i className="dot" /> Gemini RCA <i className="dot" /> Adaption AI Eval{" "}
              <i className="dot" /> {data.workspace.environment}
            </span>
          </footer>
        </main>
      </div>

      {/* Global Modals */}
      {modal === "connect" && (
        <ConnectWebsiteModal
          onClose={() => setModal("")}
          onConnected={async (svcId) => {
            setSelectedServiceId(svcId);
            await refreshDashboard();
          }}
          onNotify={notify}
        />
      )}

      {modal === "stress" && (
        <Modal
          title="Real Live Website Stress Test (Grafana k6 + Live Load)"
          close={() => setModal("")}
          wide
        >
          <div className="stack">
            <p className="muted" style={{ margin: 0 }}>
              Unlike simulated <strong>Fault Inject</strong>, this sends real
              simultaneous HTTPS traffic directly to your live{" "}
              <strong>FixMyCampus</strong> website or backend URL and measures
              real slowdown, HTTP status codes, and live AI recovery.
            </p>

            {(() => {
              const stressTargets = getEligibleStressTargets(data.services);
              const unverifiedHttps = data.services.filter(
                (s) =>
                  s.endpoint_url?.startsWith("https://") &&
                  s.metadata?.domain_verified !== true,
              );
              if (stressTargets.length === 0) {
                return (
                  <div className="notice">
                    <Globe size={15} className="amber" />
                    <span>
                      {unverifiedHttps.length > 0
                        ? "Verify domain ownership in Services (DNS TXT or /.well-known/sentinel-verify.txt) before load testing your external HTTPS website."
                        : "Connect at least one verified HTTPS website or baseline /api/health service in Services to run real live stress traffic."}
                    </span>
                  </div>
                );
              }
              return (
                <div className="stack">
                  {unverifiedHttps.length > 0 && (
                    <div className="notice">
                      <Globe size={14} className="amber" />
                      <span>
                        {unverifiedHttps.map((s) => s.name).join(", ")} require(s) domain ownership verification in <strong>Services</strong> before external load testing.
                      </span>
                    </div>
                  )}
                  <div className="two-col full-width">
                    <label className="field">
                      Target Live Website / Service
                      <select
                        value={
                          stressTargets.some((s) => s.slug === stressTargetSlug)
                            ? stressTargetSlug
                            : stressTargets[0].slug
                        }
                        onChange={(e) => setStressTargetSlug(e.target.value)}
                      >
                        {stressTargets.map((s) => (
                          <option key={s.id} value={s.slug}>
                            {s.name} (
                            {s.endpoint_url?.startsWith("https://")
                              ? s.endpoint_url
                              : `Baseline ${s.endpoint_url}`}
                            )
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="field">
                      Traffic Stress Level
                      <select
                        value={stressPreset}
                        onChange={(e) =>
                          setStressPreset(e.target.value as StressPresetId)
                        }
                      >
                        {(Object.keys(STRESS_PRESETS) as StressPresetId[]).map(
                          (k) => (
                            <option key={k} value={k}>
                              {STRESS_PRESETS[k].label}
                            </option>
                          ),
                        )}
                      </select>
                    </label>
                  </div>

                  <small className="muted">
                    {STRESS_PRESETS[stressPreset].description}
                  </small>

                  <div className="code stack full-width">
                    <label className="inline">
                      <input
                        type="checkbox"
                        checked={useStrictStressSlo}
                        onChange={(e) =>
                          setUseStrictStressSlo(e.target.checked)
                        }
                      />
                      <span>
                        Test tighter response-speed limit during stress (default
                        workspace limit is{" "}
                        <strong>
                          {data.workspace.latency_warning_threshold_ms}ms
                        </strong>
                        )
                      </span>
                    </label>
                    {useStrictStressSlo && (
                      <label className="field">
                        Flag incident if live p95 speed exceeds (ms)
                        <input
                          type="number"
                          min={150}
                          max={5000}
                          value={strictStressMs}
                          onChange={(e) =>
                            setStrictStressMs(Number(e.target.value))
                          }
                        />
                      </label>
                    )}

                    <label className="inline">
                      <input
                        type="checkbox"
                        checked={stressAutoInvestigate}
                        onChange={(e) =>
                          setStressAutoInvestigate(e.target.checked)
                        }
                      />
                      <span>
                        Automatically generate AI Root-Cause Plan &amp; Adaption
                        Safety Check if load triggers a real incident
                      </span>
                    </label>

                    <details>
                      <summary className="muted">
                        Grafana Cloud k6 Integration (Token saved on server · Optional Stack ID)
                      </summary>
                      <label className="field" style={{ marginTop: 8 }}>
                        Numeric Grafana X-Stack-Id (optional — leaves built-in real HTTP load active even if blank)
                        <input
                          placeholder="e.g. 987654"
                          value={grafanaStackId}
                          onChange={(e) => setGrafanaStackId(e.target.value)}
                        />
                      </label>
                    </details>
                  </div>

                  <button
                    type="button"
                    className="primary"
                    disabled={stressRunning}
                    onClick={() => void runRealStressTest()}
                  >
                    <Flame size={14} />
                    {stressRunning
                      ? `Firing ${STRESS_PRESETS[stressPreset].totalRequests} live HTTPS requests…`
                      : `Run Real Live Stress Test (${STRESS_PRESETS[stressPreset].totalRequests} requests)`}
                  </button>
                </div>
              );
            })()}

            {stressResult && (
              <div className="code stack full-width">
                <div className="panel-head full-width wrap">
                  <strong>
                    Live Results: {stressResult.summary.targetServiceName}
                  </strong>
                  <StatusPill
                    text={
                      stressResult.incident
                        ? "degraded"
                        : stressResult.summary.overallErrorRatePct > 0
                          ? "WARN"
                          : "healthy"
                    }
                  />
                </div>

                <div className="info-grid">
                  <div>
                    <small>Real Requests</small>
                    <b>
                      {stressResult.summary.okRequests}/
                      {stressResult.summary.totalRequests} OK
                    </b>
                  </div>
                  <div>
                    <small>95% Speed / Peak</small>
                    <b>
                      {stressResult.summary.overallP95LatencyMs}ms /{" "}
                      {stressResult.summary.peakLatencyMs}ms
                    </b>
                  </div>
                  <div>
                    <small>Real Errors</small>
                    <b>{stressResult.summary.overallErrorRatePct}%</b>
                  </div>
                  <div>
                    <small>Peak Throughput</small>
                    <b>{stressResult.summary.peakRps} req/s</b>
                  </div>
                </div>

                <small className="mono muted">
                  HTTP Codes:{" "}
                  {Object.entries(stressResult.summary.statusBreakdown)
                    .map(([k, v]) => `HTTP ${k}: ${v}`)
                    .join(" · ")}{" "}
                  · Waves:{" "}
                  {stressResult.summary.waves
                    .map((w) => `W${w.wave} ${w.p95LatencyMs}ms`)
                    .join(" → ")}
                </small>

                <small className="muted">
                  <strong>Grafana k6:</strong>{" "}
                  {stressResult.summary.grafanaK6.reason}
                  {stressResult.summary.grafanaK6.dashboardUrl && (
                    <>
                      {" "}
                      <a
                        href={stressResult.summary.grafanaK6.dashboardUrl}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open Grafana k6 Run ↗
                      </a>
                    </>
                  )}
                </small>

                {stressResult.incident ? (
                  <div className="stack approval-box">
                    <div className="inline wrap">
                      <StatusPill text="critical" />
                      <strong>
                        Real Incident Created:{" "}
                        {stressResult.incident.incidentCode}
                      </strong>
                    </div>

                    {stressResult.aiDiagnosis && (
                      <div className="stack">
                        <small>
                          <strong>AI Plan ({stressResult.aiDiagnosis.model}):</strong>{" "}
                          {stressResult.aiDiagnosis.rootCause}
                        </small>
                        <small>
                          <strong>Safe Action:</strong>{" "}
                          {getFriendlyActionName(
                            stressResult.aiDiagnosis.recommendedAction,
                          )}
                          {stressResult.aiDiagnosis.adaptionScore !== null &&
                            ` · Adaption Judge: ${stressResult.aiDiagnosis.adaptionVerdict} (${stressResult.aiDiagnosis.adaptionScore}/100)`}
                        </small>
                      </div>
                    )}

                    <div className="inline wrap">
                      <button
                        type="button"
                        className="primary"
                        disabled={stressFixing}
                        onClick={async () => {
                          setStressFixing(true);
                          try {
                            await handleAutoFixIncident(
                              stressResult.incident!.incidentId,
                            );
                          } finally {
                            setStressFixing(false);
                          }
                        }}
                      >
                        <Wand2 size={14} />
                        {stressFixing
                          ? "Applying Live Vercel Recovery…"
                          : "Fix FixMyCampus Now & Verify"}
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() =>
                          openIncidentDetail(stressResult.incident!.incidentId)
                        }
                      >
                        <Sparkles size={14} /> Open Full Incident Dossier
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="stack">
                    <div className="notice">
                      <span>
                        <strong>Honest Result — No Fake Incident Created:</strong>{" "}
                        {stressResult.summary.targetServiceName} stayed under
                        your{" "}
                        <strong>
                          {stressResult.strictThresholdUsedMs}ms
                        </strong>{" "}
                        limit (real p95 was{" "}
                        <strong>
                          {stressResult.summary.overallP95LatencyMs}ms
                        </strong>
                        , {stressResult.summary.overallErrorRatePct}% errors).
                      </span>
                    </div>
                    {!useStrictStressSlo && (
                      <button
                        type="button"
                        className="secondary"
                        disabled={stressRunning}
                        onClick={() => {
                          setUseStrictStressSlo(true);
                          const suggestedStrict = Math.max(
                            200,
                            Math.round(
                              Math.max(
                                350,
                                stressResult.summary.overallP95LatencyMs * 0.75,
                              ),
                            ),
                          );
                          setStrictStressMs(suggestedStrict);
                          void runRealStressTest({
                            preset: "heavy",
                            strictMs: suggestedStrict,
                          });
                        }}
                      >
                        <Flame size={13} /> Run Heavy 150-Req Test with Tighter SLO
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </Modal>
      )}

      {modal === "inject" && (
        <Modal
          title="Chaos & Fault Injection Engine"
          close={() => setModal("")}
        >
          <form className="stack" onSubmit={runFaultInjection}>
            <p>
              Inject controlled anomalous metric samples and error logs directly into the
              production telemetry pipeline to verify anomaly detection, correlation,
              Gemini RCA, and recovery execution.
            </p>

            <label className="field">
              Failure Scenario
              <select
                value={scenarioId}
                onChange={(e) => {
                  const id = e.target.value as FaultScenarioId;
                  setScenarioId(id);
                  const candidate = FAULT_SCENARIOS[id].defaultServiceSlug;
                  if (data.services.some((s) => s.slug === candidate)) {
                    setTargetServiceSlug(candidate);
                  } else if (!data.services.some((s) => s.slug === targetServiceSlug)) {
                    setTargetServiceSlug(data.services[0]?.slug ?? "");
                  }
                }}
              >
                {(Object.keys(FAULT_SCENARIOS) as FaultScenarioId[]).map((k) => (
                  <option key={k} value={k}>
                    {FAULT_SCENARIOS[k].label}
                  </option>
                ))}
              </select>
            </label>

            <small className="muted">
              {FAULT_SCENARIOS[scenarioId].description}
            </small>

            <label className="field">
              Target Microservice
              <select
                value={
                  data.services.some((s) => s.slug === targetServiceSlug)
                    ? targetServiceSlug
                    : (data.services[0]?.slug ?? "")
                }
                onChange={(e) => setTargetServiceSlug(e.target.value)}
              >
                {data.services.map((s) => (
                  <option key={s.id} value={s.slug}>
                    {s.name} ({s.active_version})
                  </option>
                ))}
              </select>
            </label>

            <label className="inline">
              <input
                type="checkbox"
                checked={persistentFault}
                onChange={(e) => setPersistentFault(e.target.checked)}
              />
              <span>
                Simulate persistent release regression (tests failed verification &amp;
                rollback escalation)
              </span>
            </label>

            <button type="submit" className="primary" disabled={injecting}>
              <Zap size={14} />
              {injecting
                ? "Ingesting telemetry & correlating…"
                : "Inject Fault & Trigger Detection"}
            </button>
          </form>
        </Modal>
      )}

      {modal === "notifications" && (
        <Modal
          title={`Active Operational Notifications (${activeNotifications.length})`}
          close={() => setModal("")}
        >
          <div className="stack">
            {activeNotifications.map((inc) => (
              <button
                type="button"
                className="result"
                key={inc.id}
                onClick={() => openIncidentDetail(inc.id)}
              >
                <Radio size={15} />
                <span>
                  {inc.title}
                  <small>
                    {inc.incident_code} · {inc.service_name} ·{" "}
                    {formatUtcTime(inc.detected_at)}
                  </small>
                </span>
                <StatusPill text={inc.status} />
                <ArrowUpRight size={14} />
              </button>
            ))}
            {!activeNotifications.length && (
              <p className="empty">All workspace incidents are currently resolved.</p>
            )}
          </div>
        </Modal>
      )}

      {modal === "search" && (
        <Modal title="Command Search" close={() => setModal("")}>
          <div className="stack">
            <input
              autoFocus
              aria-label="Search workspace"
              placeholder="Search views, services, or incidents…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <div className="search-results">
              {[
                ...SENTINEL_PAGES.map((p) => ({
                  kind: "page" as const,
                  id: p,
                  label: p,
                })),
                ...data.services.map((s) => ({
                  kind: "service" as const,
                  id: s.id,
                  label: `${s.name} (${s.status})`,
                })),
                ...data.incidents.map((i) => ({
                  kind: "incident" as const,
                  id: i.id,
                  label: `${i.incident_code} · ${i.title}`,
                })),
              ]
                .filter((x) =>
                  x.label.toLowerCase().includes(searchQuery.toLowerCase()),
                )
                .map((x) => (
                  <button
                    type="button"
                    className="result"
                    key={`${x.kind}-${x.id}`}
                    onClick={() => {
                      if (x.kind === "page") navigate(x.id);
                      else if (x.kind === "incident") openIncidentDetail(x.id);
                      else {
                        setSelectedServiceId(x.id);
                        navigate("Services");
                      }
                    }}
                  >
                    <Search size={14} />
                    <span>{x.label}</span>
                    <ArrowUpRight size={13} />
                  </button>
                ))}
            </div>
          </div>
        </Modal>
      )}

      <ServerChatWidget
        open={chatOpen}
        onToggle={setChatOpen}
        workspaceName={data.workspace.name}
      />
    </div>
  );
}
