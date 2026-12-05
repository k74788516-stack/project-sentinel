"use client";

import { useState } from "react";
import { Lock, ShieldCheck, ArrowRight, UserPlus, LogIn, Sparkles } from "lucide-react";

export function AuthGate({ onAuthenticated }: { onAuthenticated: () => void }) {
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submitCredentials(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const payload =
        mode === "signin"
          ? { mode: "signin", email, password }
          : { mode: "signup", email, password, displayName, workspaceName };

      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !json.ok) {
        setError(json.error || "Authentication failed.");
        return;
      }
      onAuthenticated();
    } catch {
      setError("Network error while authenticating.");
    } finally {
      setBusy(false);
    }
  }

  async function launchDemoSandbox() {
    setBusy(true);
    setError("");
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "demo_viewer" }),
      });
      const json = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !json.ok) {
        setError(json.error || "Demo sandbox session failed.");
        return;
      }
      onAuthenticated();
    } catch {
      setError("Unable to reach authentication server.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-backdrop">
      <div className="auth-card panel">
        <div className="auth-brand">
          <svg width="34" height="37" viewBox="0 0 36 40" fill="none" aria-hidden="true">
            <path d="M18 2 34 11 25 16 18 12 9 17 2 13Z" fill="#c1a5ff" />
            <path d="M2 16 18 25 33 16 33 24 18 33 2 24Z" fill="#a37afa" />
            <path d="M3 27 18 35 33 27 18 39Z" fill="#7854cc" />
          </svg>
          <div>
            <div className="eyebrow">PROJECT SENTINEL · TRIVORA 2026</div>
            <h1>Autonomous Operations Control Plane</h1>
          </div>
        </div>

        <p className="muted">
          Row-level security enforced via Supabase Auth &amp; PostgreSQL. Sign in with
          verified operator credentials, provision an isolated workspace, or explore the
          read-only Demo Sandbox.
        </p>

        <div className="metric-tabs">
          <button
            type="button"
            className={mode === "signin" ? "selected" : ""}
            onClick={() => {
              setMode("signin");
              setError("");
            }}
          >
            <LogIn size={12} /> Operator Sign In
          </button>
          <button
            type="button"
            className={mode === "signup" ? "selected" : ""}
            onClick={() => {
              setMode("signup");
              setError("");
            }}
          >
            <UserPlus size={12} /> Provision New Workspace
          </button>
        </div>

        <form className="stack" onSubmit={submitCredentials}>
          {mode === "signup" && (
            <>
              <label className="field">
                Operator Name
                <input
                  required
                  minLength={2}
                  maxLength={48}
                  placeholder="Jordan Lee"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                />
              </label>
              <label className="field">
                Workspace Name
                <input
                  minLength={2}
                  maxLength={48}
                  placeholder="Core Infrastructure"
                  value={workspaceName}
                  onChange={(e) => setWorkspaceName(e.target.value)}
                />
              </label>
            </>
          )}
          <label className="field">
            Work Email
            <input
              type="email"
              required
              placeholder="operator@company.io"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </label>
          <label className="field">
            Password
            <input
              type="password"
              required
              minLength={mode === "signup" ? 8 : 6}
              placeholder="••••••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          {error && (
            <div className="notice red" role="alert">
              <Lock size={14} />
              <span>{error}</span>
            </div>
          )}
          <button type="submit" className="primary auth-submit" disabled={busy}>
            {mode === "signin"
              ? "Sign in to Workspace"
              : "Create Clean Real-Only Workspace"}
          </button>
        </form>

        <div className="auth-divider">
          <span>ISOLATED DEMO PREVIEW (NO ADMIN PRIVILEGES)</span>
        </div>

        <button
          type="button"
          className="secondary auth-sso-btn"
          disabled={busy}
          onClick={launchDemoSandbox}
        >
          <Sparkles size={15} />
          {busy ? "Opening Demo Viewer…" : "Explore Read-Only Demo Sandbox (Viewer Role)"}
          <ArrowRight size={14} />
        </button>
        <small className="muted" style={{ textAlign: "center", display: "block" }}>
          Strictly read-only seeded workspace access. Cannot view customer accounts, run cloud rollouts, inject faults, or edit settings.
        </small>

        <div className="auth-footer">
          <ShieldCheck size={14} className="green" />
          <span>HTTP-only session cookies · PostgreSQL RLS · Server-side Gemini AI</span>
        </div>
      </div>
    </div>
  );
}
