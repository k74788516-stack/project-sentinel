"use client";

import { useEffect, useRef } from "react";
import { CheckCircle2, AlertTriangle, Info, X } from "lucide-react";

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
