"use client";

import { useEffect, useRef } from "react";
import {
  CheckCircle2,
  AlertTriangle,
  Info,
  X,
  Sparkles,
  CloudCog,
  Wrench,
  ShieldCheck,
} from "lucide-react";
import type {
  CloudExecutionProof,
  SmartRemediationStrategy,
} from "@/lib/sentinel/types";

export type SentinelPage =
  | "Overview"
  | "Services"
  | "Incidents"
  | "AI Investigation"
  | "Recovery Center"
  | "Observability"
  | "Topology Map"
  | "Knowledge Base"
  | "AI Evaluation"
  | "Settings";

export const SENTINEL_PAGES: SentinelPage[] = [
  "Overview",
  "Services",
  "Incidents",
  "AI Investigation",
  "Recovery Center",
  "Observability",
  "Topology Map",
  "Knowledge Base",
  "AI Evaluation",
  "Settings",
];

export interface ToastNotice {
  id: number;
  kind: "success" | "error" | "info";
  message: string;
}

export function StatusPill({ text }: { text: string }) {
  const normalized = text.trim();
  const key = normalized.toLowerCase();
  const color =
    key === "healthy" ||
    key === "resolved" ||
    key === "passed" ||
    key === "approved" ||
    key === "succeeded" ||
    key === "completed" ||
    key === "pass" ||
    key === "tp" ||
    key === "tn"
      ? "green"
      : key === "critical" ||
          key === "unhealthy" ||
          key === "failed" ||
          key === "rejected" ||
          key === "fail" ||
          key === "fp" ||
          key === "fn" ||
          key === "error"
        ? "red"
        : key === "high" ||
            key === "degraded" ||
            key === "awaiting_approval" ||
            key === "awaiting approval" ||
            key === "pending" ||
            key === "warn" ||
            key === "fallback"
          ? "amber"
          : key === "investigating" ||
              key === "executing" ||
              key === "verifying" ||
              key === "ai"
            ? "purple"
            : key === "recovering" || key === "low" || key === "teal"
              ? "teal"
              : "blue";

  const label = normalized.replaceAll("_", " ");
  return (
    <span className={`pill ${color}`}>
      <i className="dot" />
      {label}
    </span>
  );
}

export function Modal({
  title,
  close,
  children,
  wide = false,
}: {
  title: string;
  close: () => void;
  children: React.ReactNode;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el && !el.open) {
      el.showModal();
    }
  }, []);

  return (
    <dialog
      ref={ref}
      aria-label={title}
      className={`modal ${wide ? "modal-wide" : ""}`}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      onClick={(e) => {
        if (e.target === ref.current) close();
      }}
    >
      <div className="modal-inner">
        <div className="panel-head">
          <h2>{title}</h2>
          <button
            type="button"
            className="icon-btn"
            onClick={close}
            aria-label="Close dialog"
          >
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}

export function ToastBanner({
  toast,
  dismiss,
}: {
  toast: ToastNotice | null;
  dismiss: () => void;
}) {
  if (!toast) return null;
  const Icon =
    toast.kind === "success"
      ? CheckCircle2
      : toast.kind === "error"
        ? AlertTriangle
        : Info;

  return (
    <div
      role="status"
      aria-live="polite"
      className={`toast-banner ${toast.kind}`}
    >
      <Icon size={16} />
      <span>{toast.message}</span>
      <button
        type="button"
        className="icon-btn"
        onClick={dismiss}
        aria-label="Dismiss notification"
      >
        <X size={14} />
      </button>
    </div>
  );
}

export function formatUtcTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toISOString().slice(11, 19) + " UTC";
  } catch {
    return String(iso);
  }
}

export function formatShortDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  } catch {
    return String(iso);
  }
}

export function SmartStrategyPanel({
  strategy,
}: {
  strategy?: SmartRemediationStrategy | null;
}) {
  if (!strategy) return null;
  return (
    <div className="code full-width stack">
      <div className="panel-head full-width wrap">
        <div className="inline">
          <Sparkles size={14} className="purple" />
          <strong>AI Smart Remediation Strategy: {strategy.strategy_title}</strong>
        </div>
        <span className="pill purple">{strategy.diagnosis_category}</span>
      </div>
      <p>
        <strong>Why this solves this issue:</strong> {strategy.why_this_fits_issue}
      </p>
      <div className="two-col full-width">
        <div>
          <small className="green">
            <Wrench size={11} /> Automated Steps Sentinel Executes:
          </small>
          {strategy.automated_steps.map((step, i) => (
            <p key={i}>
              {i + 1}. {step}
            </p>
          ))}
        </div>
        <div>
          <small className="blue">Recommended Code / Config Fix in Your App:</small>
          <p>{strategy.application_level_fix}</p>
          <small className="muted" style={{ display: "block", marginTop: 4 }}>
            <ShieldCheck size={11} /> Safeguard: {strategy.safeguard_mechanism}
          </small>
        </div>
      </div>
    </div>
  );
}

export function CloudProofPanel({
  proof,
}: {
  proof?: CloudExecutionProof | null;
}) {
  if (!proof) return null;
  return (
    <div className="code full-width stack">
      <div className="panel-head full-width wrap">
        <div className="inline">
          <CloudCog size={14} className={proof.real_changes_applied ? "green" : "amber"} />
          <strong>Live Cloud / Website Execution Proof</strong>
        </div>
        <StatusPill text={proof.real_changes_applied ? "passed" : "warn"} />
      </div>
      <p>
        <strong>
          {proof.real_changes_applied
            ? "Applied directly to your live infrastructure:"
            : "HTTP Warmup & Managed State (attach Vercel Project/Token or Recovery Webhook in Services for live server restart/rollback):"}
        </strong>{" "}
        <span className="mono">{proof.summary}</span>
      </p>
      {proof.vercel_action?.deployment_id && (
        <div className="inline wrap mono">
          <small>Operation: {proof.vercel_action.operation}</small>
          <small>Deployment: {proof.vercel_action.deployment_id}</small>
          <small>State: {proof.vercel_action.ready_state ?? "TRIGGERED"}</small>
        </div>
      )}
      {proof.warmup_action && (
        <small className="mono muted">
          Live Warmup Probes: {proof.warmup_action.requests_sent} sent ·{" "}
          {proof.warmup_action.before_latency_ms ?? "—"}ms -&gt;{" "}
          {proof.warmup_action.warm_latency_ms ?? "—"}ms · HTTP OK:{" "}
          {proof.warmup_action.all_http_ok ? "Yes" : "No"}
        </small>
      )}
      <div className="stack">
        {proof.steps_executed.map((st, idx) => (
          <small key={idx} className="mono">
            [{st.status.toUpperCase()}] {st.step}: {st.detail}
          </small>
        ))}
      </div>
    </div>
  );
}
