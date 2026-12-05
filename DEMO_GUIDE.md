# Live Walkthrough & Operations Guide — Project Sentinel

## 1. Sign In & Initial Control Plane Inspection
1. Open the deployed application URL.
2. Click **Continue with Lead SRE SSO (Alex Morgan)** (or register a new isolated workspace under **Provision New Workspace**).
3. Review the **Overview** dashboard:
   - KPI cards reflect live PostgreSQL service availability, active incidents, latency, error rate, verified recoveries, and MTTR.
   - Notice `INC-2044` on **Database Service** (`high` severity, `DETECTED` state) ready for triage, alongside resolved Knowledge Base history.

## 2. End-to-End Autonomous Self-Healing Flow
1. **Trigger Fault Injection** (or probe a service in **Services**):
   - Click **Inject Fault** in the top navigation or hero panel.
   - Select **High CPU Saturation** on **Background Worker** (or **Error Rate Spike** on **Payment Service**) and click **Inject Fault & Trigger Detection**.
   - Sentinel writes anomalous metric samples and correlated logs to PostgreSQL, triggers the Anomaly Engine, correlates alerts across service dependencies, and opens the new 14-section Incident Dossier.
2. **Gemini Root-Cause Investigation**:
   - Click **Run Gemini Investigation** (or open **AI Investigation**).
   - Inspect the split view: **Verified Telemetry & Logs** on the left vs. **AI Structured Engineering Report** on the right (including Confidence score, Uncertainty note, Alternative hypotheses, and Allowlisted recommendation).
   - Ask a follow-up question in the **Gemini SRE Copilot** panel.
3. **Human-Governed Approval & Execution**:
   - Navigate to **Recovery Center**.
   - Review the staged allowlisted action, add an approval note, and click **Approve Recovery Action**.
   - Click **Execute Approved Action** — Sentinel enforces the idempotency lock, records `before_metrics`, and mutates persisted service state.
4. **3-Sample Recovery Verification**:
   - Click **Verify Service Recovery (3-Sample Probe)**.
   - Sentinel collects 3 consecutive verification telemetry samples (plus live `/api/health` probe timing), displays **Before vs. After** deltas, marks the incident **RESOLVED** with computed MTTR, resolves open alerts, and saves the postmortem into **Knowledge Base**.

## 3. Demonstrating Failed Verification & Fallback Rollback
1. Open **Inject Fault**, select **Error Rate Spike** on **Payment Service**, and check **Simulate persistent release regression**.
2. Run **Gemini Investigation** and approve an initial action such as `restart_service`.
3. Execute and run **3-Sample Verification** — Sentinel detects that error rates persist, refuses to mark the incident resolved, records verification failure, and automatically proposes `rollback_release` awaiting fresh operator authorization.
4. Approve, execute, and verify `rollback_release` to watch the service revert to the prior stable version and pass verification.

## 4. Resetting to Baseline
- Click **Restore Baseline** in **Overview** or **Settings** at any time to return all 7 services and telemetry tables to a clean operational state.
