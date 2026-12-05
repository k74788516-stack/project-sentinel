"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  Sparkles,
  ArrowRight,
  Send,
  Database,
  ShieldCheck,
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  RefreshCw,
} from "lucide-react";
import {
  CloudProofPanel,
  SmartStrategyPanel,
  StatusPill,
  formatUtcTime,
  getFriendlyActionName,
  type SentinelPage,
} from "./ui-helpers";
import type { IncidentBundle } from "@/lib/sentinel/incident-loader";
import type {
  AdaptionHistoryAnalysis,
  IncidentRecord,
} from "@/lib/sentinel/types";
import {
  ADAPTION_ALLOWED_MODELS,
  ADAPTION_COPILOT_DEFAULT_MODEL,
} from "@/lib/sentinel/adaption-evaluator";

interface CopilotTurn {
  id: string;
  question: string;
  answer: string;
  model: string;
  status: string;
}

export function InvestigationView({
  incidents,
  selectedIncidentId,
  onSelectIncidentId,
  onRefreshDashboard,
  onNavigate,
  onNotify,
}: {
  incidents: IncidentRecord[];
  selectedIncidentId: string;
  onSelectIncidentId: (id: string) => void;
  onRefreshDashboard: () => Promise<void>;
  onNavigate: (p: SentinelPage) => void;
  onNotify: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const [bundle, setBundle] = useState<IncidentBundle | null>(null);
  const [running, setRunning] = useState(false);
  const [question, setQuestion] = useState("");
  const [copilotModel, setCopilotModel] = useState<string>(
    ADAPTION_COPILOT_DEFAULT_MODEL,
  );
  const copilotModelRef = useRef(copilotModel);
  useEffect(() => {
    copilotModelRef.current = copilotModel;
  }, [copilotModel]);

  const [asking, setAsking] = useState(false);
  const [turns, setTurns] = useState<CopilotTurn[]>([]);
  const [showAllEvidence, setShowAllEvidence] = useState(false);
  const [showAllLogs, setShowAllLogs] = useState(false);
  const [historyAnalysis, setHistoryAnalysis] =
    useState<AdaptionHistoryAnalysis | null>(null);
  const [analyzingHistory, setAnalyzingHistory] = useState(false);
  const autoAnalyzedRef = useRef<Set<string>>(new Set());

  const runHistoryAnalysis = useCallback(
    async (incId: string, modelOverride?: string) => {
      setAnalyzingHistory(true);
      try {
        const res = await fetch(
          `/api/incidents/${encodeURIComponent(incId)}/history-analysis`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ model: modelOverride || copilotModelRef.current }),
          },
        );
        if (res.ok) {
          const json = (await res.json()) as {
            ok?: boolean;
            analysis?: AdaptionHistoryAnalysis;
          };
          if (json.analysis) {
            setHistoryAnalysis(json.analysis);
          }
        }
      } finally {
        setAnalyzingHistory(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (!selectedIncidentId) return;
    let active = true;
    (async () => {
      const res = await fetch(`/api/incidents/${encodeURIComponent(selectedIncidentId)}`);
      if (active && res.ok) {
        const payload = (await res.json()) as IncidentBundle;
        if (active) {
          setBundle(payload);
          setShowAllEvidence(false);
          setShowAllLogs(false);
          const persisted = payload.incident.ai_raw_report?.history_analysis ?? null;
          setHistoryAnalysis(persisted);
          if (!persisted && !autoAnalyzedRef.current.has(payload.incident.id)) {
            autoAnalyzedRef.current.add(payload.incident.id);
            void runHistoryAnalysis(payload.incident.id);
          }
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [selectedIncidentId, runHistoryAnalysis]);

  async function runGeminiRca() {
    if (!selectedIncidentId) return;
    setRunning(true);
    try {
      const res = await fetch(
        `/api/incidents/${encodeURIComponent(selectedIncidentId)}/investigate`,
        { method: "POST" },
      );
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        investigation?: { model: string; status: string };
        bundle?: IncidentBundle;
      };
      if (!res.ok) {
        onNotify("error", json.error || "Investigation failed.");
        return;
      }
      if (json.bundle) setBundle(json.bundle);
      onNotify(
        "success",
        `Gemini investigation finished (${json.investigation?.model}, status: ${json.investigation?.status}).`,
      );
      await onRefreshDashboard();
    } finally {
      setRunning(false);
    }
  }

  async function askCopilot(promptText: string) {
    const clean = promptText.trim();
    if (!clean || !selectedIncidentId) return;
    setAsking(true);
    try {
      const res = await fetch(
        `/api/incidents/${encodeURIComponent(selectedIncidentId)}/assistant`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ question: clean, model: copilotModel }),
        },
      );
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        answer?: string;
        model?: string;
        status?: string;
      };
      if (!res.ok || !json.answer) {
        onNotify("error", json.error || "Copilot request failed.");
        return;
      }
      setTurns((prev) => [
        ...prev,
        {
          id: `${selectedIncidentId}-${Date.now()}`,
          question: clean,
          answer: json.answer!,
          model: json.model || copilotModel,
          status: json.status || "completed",
        },
      ]);
      setQuestion("");
    } finally {
      setAsking(false);
    }
  }

  const inc = bundle?.incident;
  const report = inc?.ai_raw_report;
  const latestRun = bundle?.remediationRuns[0] ?? null;
  const isResolved = inc?.status === "RESOLVED";

  return (
    <div className="stack">
      {/* Context Selector + Trigger */}
      <section className="panel content-card">
        <div className="panel-head full-width wrap">
          <label className="context-select">
            <span>Target Incident</span>
            <select
              value={selectedIncidentId}
              onChange={(e) => onSelectIncidentId(e.target.value)}
            >
              {incidents.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.incident_code} · {r.title} ({r.status})
                </option>
              ))}
            </select>
          </label>

          <div className="inline">
            {!isResolved && (
              <button
                type="button"
                className="primary"
                disabled={running || !selectedIncidentId}
                onClick={runGeminiRca}
              >
                <Sparkles size={14} />
                {running
                  ? "Analyzing telemetry with Gemini…"
                  : inc?.ai_status === "pending"
                    ? "Run AI Root-Cause Investigation"
                    : "Re-run Gemini Investigation"}
              </button>
            )}
            <button
              type="button"
              className={isResolved ? "primary" : "secondary"}
              onClick={() =>
                onNavigate(isResolved ? "Knowledge Base" : "Recovery Center")
              }
            >
              {isResolved ? "View Knowledge Base" : "Review Remediation Plan"}{" "}
              <ArrowRight size={14} />
            </button>
          </div>
        </div>
      </section>

      {bundle && inc && isResolved && (
        <>
          <section className="panel content-card">
            <div className="panel-head full-width wrap">
              <div className="inline">
                <CheckCircle2 size={18} className="green" />
                <StatusPill text="RESOLVED" />
                <span className="mono muted">
                  {inc.incident_code} · {bundle.service.name}
                </span>
                {inc.mttr_seconds && (
                  <span className="mono green">MTTR: {inc.mttr_seconds}s</span>
                )}
              </div>
              <span className="mono muted">
                {inc.ai_model || "gemini"} ·{" "}
                {inc.ai_confidence !== null
                  ? `${Math.round(inc.ai_confidence * 100)}% confidence`
                  : "verified"}
              </span>
            </div>

            <h2>Recovery Verification Summary</h2>
            <p>
              <strong>Root Cause:</strong>{" "}
              {inc.ai_root_cause || inc.summary}
            </p>
            <p>
              <strong>Verification Outcome:</strong>{" "}
              {inc.resolution_summary ||
                latestRun?.verification_summary ||
                "Service returned to healthy baseline across consecutive health checks."}
            </p>

            <div className="info-grid">
              <div>
                <small>Action Executed</small>
                <b className="mono">
                  {latestRun?.action_id || "Controlled remediation"}
                </b>
              </div>
              <div>
                <small>Before -&gt; After Latency</small>
                <b className="mono">
                  {latestRun?.before_metrics
                    ? `${latestRun.before_metrics.latency_ms}ms -> ${latestRun.after_metrics?.latency_ms ?? Math.round(bundle.service.latency_ms)}ms`
                    : `${Math.round(bundle.service.latency_ms)}ms`}
                </b>
              </div>
              <div>
                <small>Before -&gt; After Error Rate</small>
                <b className="mono">
                  {latestRun?.before_metrics
                    ? `${latestRun.before_metrics.error_rate_pct}% -> ${latestRun.after_metrics?.error_rate_pct ?? bundle.service.error_rate_pct}%`
                    : `${bundle.service.error_rate_pct}%`}
                </b>
              </div>
              <div>
                <small>3-Sample Verification</small>
                <b className="green">
                  {latestRun?.verification_checks?.length
                    ? `${latestRun.verification_checks.filter((c) => c.healthy).length}/${latestRun.verification_checks.length} Probes Passed`
                    : "Verified Healthy"}
                </b>
              </div>
            </div>

            {latestRun?.verification_checks?.length ? (
              <div className="table-scroll full-width">
                <table>
                  <thead>
                    <tr>
                      <th>Verification Probe</th>
                      <th>Status</th>
                      <th>Latency</th>
                      <th>Error Rate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {latestRun.verification_checks.map((c) => (
                      <tr key={c.sample}>
                        <td className="mono">Sample #{c.sample}</td>
                        <td>
                          <StatusPill text={c.healthy ? "passed" : "failed"} />
                        </td>
                        <td className="mono">{c.latency_ms}ms</td>
                        <td className="mono">{c.error_rate_pct}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}

            <details>
              <summary>
                Technical Appendix: Evidence ({bundle.evidence.length}) &amp;
                Logs ({bundle.logs.length})
              </summary>
              <div className="stack full-width" style={{ marginTop: 10 }}>
                {bundle.evidence.slice(0, 6).map((ev) => (
                  <div className="code" key={ev.id}>
                    <StatusPill text={ev.evidence_type} />{" "}
                    <strong>{ev.title}</strong> — {ev.summary}
                  </div>
                ))}
                {bundle.logs.slice(0, 5).map((l) => (
                  <div className="code" key={l.id}>
                    <small className="mono">{formatUtcTime(l.logged_at)}</small>{" "}
                    [{l.level}] {l.message}
                  </div>
                ))}
              </div>
            </details>
          </section>

          <section className="panel content-card">
            <div className="eyebrow">
              <Sparkles size={12} /> ADAPTION AI POSTMORTEM COPILOT
            </div>
            <p>Ask Adaption AI follow-up questions about how {inc.incident_code} was resolved.</p>
            <div className="chat-history">
              {turns.map((t) => (
                <div key={t.id}>
                  <b>{t.question}</b>
                  <p>{t.answer}</p>
                </div>
              ))}
            </div>
            <form
              className="composer"
              onSubmit={(e) => {
                e.preventDefault();
                void askCopilot(question);
              }}
            >
              <input
                aria-label="Ask Adaption SRE Copilot"
                placeholder={`Ask Adaption AI about ${inc.incident_code} resolution…`}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                maxLength={600}
              />
              <button
                type="submit"
                className="primary"
                disabled={asking || !question.trim()}
              >
                <Send size={15} />
                {asking ? "Thinking…" : "Ask"}
              </button>
            </form>
          </section>
        </>
      )}

      {bundle && inc && !isResolved && (
        <>
          {/* Clear separation: Raw Verified Evidence vs AI Interpretation */}
          <div className="two-col">
            <section className="panel content-card">
              <div className="eyebrow">
                <Database size={12} /> RAW VERIFIED TELEMETRY &amp; LOGS (OBSERVED FACTS)
              </div>
              <h2>
                {inc.incident_code} · {bundle.service.name}
              </h2>
              <p>{inc.summary}</p>
              <div className="info-grid">
                <div>
                  <small>Observed Latency</small>
                  <b>{Math.round(bundle.service.latency_ms)} ms</b>
                </div>
                <div>
                  <small>Observed CPU / Mem</small>
                  <b>
                    {bundle.service.telemetry_mode === "external_probe" &&
                    !bundle.service.metadata?.runtime_telemetry
                      ? "Agent N/A"
                      : `${Math.round(bundle.service.cpu_pct)}% / ${Math.round(bundle.service.memory_pct)}%`}
                  </b>
                </div>
                <div>
                  <small>Error Rate</small>
                  <b>{bundle.service.error_rate_pct}%</b>
                </div>
                <div>
                  <small>Correlated Alerts</small>
                  <b>{bundle.alerts.length}</b>
                </div>
              </div>

              <div className="panel-head full-width wrap">
                <strong>Cited Evidence Records ({bundle.evidence.length})</strong>
                {bundle.evidence.length > 3 && (
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => setShowAllEvidence((v) => !v)}
                  >
                    {showAllEvidence
                      ? "Show less (3)"
                      : `Show all (${bundle.evidence.length})`}
                  </button>
                )}
              </div>
              <small className="muted">
                Saved telemetry receipts used so the AI only states real measured facts.
              </small>
              <div className="stack full-width">
                {bundle.evidence
                  .slice(0, showAllEvidence ? bundle.evidence.length : 3)
                  .map((ev) => (
                    <div className="code" key={ev.id}>
                      <div className="inline">
                        <StatusPill text={ev.evidence_type} />
                        <small className="mono muted">{ev.reference_id.slice(0, 14)}</small>
                      </div>
                      <div>{ev.title}</div>
                      <small className="muted">{ev.summary}</small>
                    </div>
                  ))}
              </div>
            </section>

            <section className="panel content-card">
              <div className="eyebrow">
                <Sparkles size={12} /> AI STRUCTURED ENGINEERING REPORT (HYPOTHESIS)
              </div>
              {inc.ai_status === "pending" ? (
                <div className="stack full-width">
                  <p>
                    AI root-cause analysis has not been run for {inc.incident_code} yet.
                    Click <strong>Run AI Root-Cause Investigation</strong> to invoke Gemini
                    against verified telemetry, logs, dependencies, and Knowledge Base
                    precedents.
                  </p>
                </div>
              ) : (
                <div className="stack full-width">
                  <div className="inline">
                    <StatusPill text={inc.ai_status} />
                    <span className="mono muted">model: {inc.ai_model}</span>
                    <span className="mono purple">
                      confidence:{" "}
                      {inc.ai_confidence !== null
                        ? `${Math.round(inc.ai_confidence * 100)}%`
                        : "—"}
                    </span>
                  </div>

                  <h3>{inc.ai_root_cause}</h3>

                  {report?.uncertainty_note && (
                    <div className="notice">
                      <AlertTriangle size={14} />
                      <span>{report.uncertainty_note}</span>
                    </div>
                  )}

                  <SmartStrategyPanel strategy={report?.smart_remediation_strategy} />
                  <CloudProofPanel proof={report?.last_execution_proof} />

                  {report?.recommended_action && (
                    <div className="code row-between full-width wrap">
                      <div className="inline">
                        <ShieldCheck size={14} className="green" />
                        <strong>
                          Safe Action: {getFriendlyActionName(report.recommended_action.action_id)}
                        </strong>
                      </div>
                      <small className="mono muted">
                        {report.recommended_action.action_id}
                      </small>
                    </div>
                  )}

                  {report?.adaption_evaluation && (
                    <div className="code full-width stack">
                      <div className="panel-head full-width wrap">
                        <div className="inline">
                          <StatusPill text={report.adaption_evaluation.verdict} />
                          <strong>
                            AI Quality Check ({report.adaption_evaluation.overall_score}/100)
                          </strong>
                        </div>
                        <small className="mono muted">
                          {report.adaption_evaluation.model}
                        </small>
                      </div>
                      <p>{report.adaption_evaluation.judge_critique}</p>
                    </div>
                  )}

                  {(inc.ai_verification_plan?.length > 0 ||
                    inc.ai_alternative_causes?.length > 0) && (
                    <details>
                      <summary className="muted">
                        Verification Steps ({inc.ai_verification_plan?.length ?? 0}) &amp;
                        Other Possibilities ({inc.ai_alternative_causes?.length ?? 0})
                      </summary>
                      <div className="stack full-width" style={{ marginTop: 8 }}>
                        {inc.ai_verification_plan?.map((step, i) => (
                          <div className="code" key={i}>
                            {i + 1}. {step}
                          </div>
                        ))}
                        {inc.ai_alternative_causes?.map((alt, i) => (
                          <p key={i}>• Possible other cause: {alt}</p>
                        ))}
                      </div>
                    </details>
                  )}
                </div>
              )}
            </section>
          </div>

          {/* Historical Knowledge Base Precedents + Adaption AI SRE Copilot */}
          <div className="two-col">
            <section className="panel content-card">
              <div className="panel-head full-width wrap">
                <div className="panel-name">
                  <BookOpen size={16} className="purple" />
                  <h3>Adaption AI Historical Intelligence</h3>
                </div>
                <button
                  type="button"
                  className="secondary"
                  disabled={analyzingHistory}
                  onClick={() => void runHistoryAnalysis(inc.id, copilotModel)}
                >
                  <RefreshCw size={13} className={analyzingHistory ? "spin" : ""} />
                  {analyzingHistory ? "Analyzing History…" : "Analyze Full History"}
                </button>
              </div>

              {analyzingHistory && !historyAnalysis ? (
                <p className="muted">
                  Adaption AI is synthesizing all past incidents, remediation outcomes, and
                  Knowledge Base postmortems…
                </p>
              ) : historyAnalysis ? (
                <div className="stack full-width">
                  <div className="inline wrap">
                    <StatusPill text={historyAnalysis.status} />
                    <span className="pill purple mono">{historyAnalysis.model}</span>
                    <small className="mono muted">
                      Analyzed {historyAnalysis.records_analyzed.incidents} incidents ·{" "}
                      {historyAnalysis.records_analyzed.remediation_runs} runs ·{" "}
                      {historyAnalysis.records_analyzed.kb_entries} KB entries ·{" "}
                      confidence: {historyAnalysis.pattern_confidence}
                    </small>
                  </div>

                  <p>{historyAnalysis.executive_summary}</p>

                  <div className="two-col full-width">
                    <div className="code">
                      <small className="green">What Worked Before</small>
                      <p>{historyAnalysis.effective_precedents}</p>
                    </div>
                    <div className="code">
                      <small className="amber">What Didn&apos;t Work</small>
                      <p>{historyAnalysis.failed_approaches_to_avoid}</p>
                    </div>
                  </div>

                  <div className="notice full-width">
                    <Sparkles size={14} className="purple" />
                    <span>
                      <strong>Takeaway:</strong> {historyAnalysis.recommended_lesson}
                    </span>
                  </div>

                  <details className="full-width">
                    <summary className="muted">
                      Show recurring patterns ({historyAnalysis.recurring_patterns.length})
                    </summary>
                    <div className="code full-width stack" style={{ marginTop: 8 }}>
                      {historyAnalysis.recurring_patterns.map((pat, idx) => (
                        <p key={idx}>• {pat}</p>
                      ))}
                    </div>
                  </details>
                </div>
              ) : (
                <p className="muted">
                  Click Analyze Full History to synthesize historical patterns with Adaption AI.
                </p>
              )}

              {bundle.historicalKb.length > 0 && (
                <details className="full-width">
                  <summary>
                    Raw Knowledge Base Postmortems ({bundle.historicalKb.length})
                  </summary>
                  <div className="stack full-width" style={{ marginTop: 8 }}>
                    {bundle.historicalKb.slice(0, 5).map((kb) => (
                      <div className="code full-width" key={kb.id}>
                        <div className="inline">
                          <StatusPill text={kb.remediation_action} />
                          <small className="mono">{kb.resolution_seconds}s MTTR</small>
                        </div>
                        <strong>{kb.service_name}: {kb.problem_pattern}</strong>
                        <p>{kb.root_cause}</p>
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </section>

            <section className="panel content-card">
              <div className="panel-head full-width wrap">
                <div className="eyebrow">
                  <Sparkles size={12} /> ADAPTION AI SRE COPILOT (READ-ONLY GROUNDED Q&amp;A)
                </div>
                <select
                  aria-label="Adaption Reply AI Model"
                  value={copilotModel}
                  onChange={(e) => setCopilotModel(e.target.value)}
                >
                  {ADAPTION_ALLOWED_MODELS.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </div>
              <p>
                Ask Adaption AI questions grounded strictly in {inc.incident_code} metrics,
                logs, and dependency telemetry.
              </p>

              <div className="inline">
                {[
                  "What evidence confirms the root cause?",
                  "Which downstream services are impacted?",
                  "What happens if we execute the recommended action?",
                ].map((preset) => (
                  <button
                    type="button"
                    key={preset}
                    className="secondary"
                    disabled={asking}
                    onClick={() => askCopilot(preset)}
                  >
                    {preset}
                  </button>
                ))}
              </div>

              <div className="chat-history">
                {turns.map((t) => (
                  <div key={t.id}>
                    <b>{t.question}</b>
                    <p>{t.answer}</p>
                    <small className="mono purple">
                      {t.model} · {t.status} · {inc.incident_code}
                    </small>
                  </div>
                ))}
              </div>

              <form
                className="composer"
                onSubmit={(e) => {
                  e.preventDefault();
                  void askCopilot(question);
                }}
              >
                <input
                  aria-label="Ask Adaption SRE Copilot"
                  placeholder={`Ask Adaption AI (${copilotModel}) about ${inc.incident_code}…`}
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  maxLength={600}
                />
                <button
                  type="submit"
                  className="primary"
                  disabled={asking || !question.trim()}
                >
                  <Send size={15} />
                  {asking ? "Thinking…" : "Ask"}
                </button>
              </form>
            </section>
          </div>

          <section className="panel content-card">
            <div className="panel-head full-width wrap">
              <div className="panel-name">
                <h3>Recent Error &amp; Event Logs</h3>
                <span className="count">{bundle.logs.length}</span>
              </div>
              {bundle.logs.length > 2 && (
                <button
                  type="button"
                  className="secondary"
                  onClick={() => setShowAllLogs((v) => !v)}
                >
                  {showAllLogs ? "Show less (2)" : `Show all (${bundle.logs.length})`}
                </button>
              )}
            </div>
            <div className="stack full-width">
              {bundle.logs.slice(0, showAllLogs ? bundle.logs.length : 2).map((l) => (
                <div className="log-entry" key={l.id}>
                  <div className="log-row-static">
                    <small className="mono">{formatUtcTime(l.logged_at)}</small>
                    <StatusPill text={l.level} />
                    <span>{l.message}</span>
                    <small className="mono muted">{l.trace_id}</small>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
