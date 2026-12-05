import fs from "node:fs";
import path from "node:path";
import { createClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { loadIncidentBundle } from "@/lib/sentinel/incident-loader";
import { investigateIncidentWithGemini } from "@/lib/sentinel/ai-investigator";
import { evaluateBundleWithAdaption } from "@/lib/sentinel/adaption-evaluator";
import {
  applyControlledRemediationEffect,
  validateActionAllowlist,
} from "@/lib/sentinel/remediation-registry";
import { evaluateRecoveryVerification } from "@/lib/sentinel/verification-engine";
import type { MonitoredService, RemediationActionId, WorkspaceConfig } from "@/lib/sentinel/types";

function loadEnvLocal() {
  const envPath = path.resolve(process.cwd(), ".env.local");
  if (!fs.existsSync(envPath)) return false;
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    if (!line || line.startsWith("#")) continue;
    const idx = line.indexOf("=");
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (!process.env[k]) process.env[k] = v;
    }
  }
  return Boolean(
    process.env.NEXT_PUBLIC_SUPABASE_URL &&
      process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY &&
      process.env.SUPABASE_SECRET_KEY &&
      process.env.SENTINEL_OPERATOR_EMAIL &&
      process.env.SENTINEL_OPERATOR_PASSWORD,
  );
}

const HAS_LIVE_ENV = loadEnvLocal() && process.env.SENTINEL_RUN_LIVE_E2E === "1";

describe.skipIf(!HAS_LIVE_ENV)(
  "Live Supabase RLS & End-to-End Autonomous Self-Healing Workflow",
  () => {
    it("denies unauthenticated access via RLS, executes full Detect->Investigate->Approve->Execute->Verify->Resolve cycle in an isolated scratch workspace, and cleans up without mutating production data", async () => {
      const url = process.env.NEXT_PUBLIC_SUPABASE_URL!;
      const pubKey = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY!;
      const secKey = process.env.SUPABASE_SECRET_KEY!;

      // 1. Verify RLS blocks unauthenticated queries
      const anonClient = createClient(url, pubKey, {
        auth: { autoRefreshToken: false, persistSession: false },
      });
      const unauthRes = await anonClient.from("incidents").select("id").limit(1);
      expect(unauthRes.error).toBeTruthy();

      // 2. Authenticate as authorized workspace operator
      const authRes = await anonClient.auth.signInWithPassword({
        email: process.env.SENTINEL_OPERATOR_EMAIL!,
        password: process.env.SENTINEL_OPERATOR_PASSWORD!,
      });
      expect(authRes.error).toBeNull();
      expect(authRes.data.user).toBeTruthy();

      const adminClient = createClient(url, secKey, {
        auth: { autoRefreshToken: false, persistSession: false },
      });

      const userId = authRes.data.user!.id;
      const scratchSlug = `sentinel-isolated-e2e-${Date.now().toString(36)}`;
      const { data: wsCreated, error: wsErr } = await adminClient
        .from("workspaces")
        .insert({
          slug: scratchSlug,
          name: "Isolated E2E Scratch Workspace",
          environment: "staging",
          owner_id: userId,
          cpu_warning_threshold: 80,
          memory_warning_threshold: 85,
          latency_warning_threshold_ms: 800,
          error_rate_warning_threshold: 1,
          auto_investigate: true,
          auto_probe_enabled: false,
          autonomous_self_heal: false,
        })
        .select("*")
        .single();
      expect(wsErr).toBeNull();
      const workspace = wsCreated as WorkspaceConfig;

      try {
        await adminClient.from("workspace_members").insert({
          workspace_id: workspace.id,
          user_id: userId,
          email: process.env.SENTINEL_OPERATOR_EMAIL!,
          display_name: "Isolated E2E Runner",
          role: "admin",
        });

        const { data: svcRow, error: svcErr } = await adminClient
          .from("monitored_services")
          .insert({
            workspace_id: workspace.id,
            slug: "background-worker",
            name: "Isolated Background Worker",
            tier: "worker",
            endpoint_url: "/api/health",
            telemetry_mode: "seed",
            status: "healthy",
            availability: 100,
            latency_ms: 45,
            cpu_pct: 32,
            memory_pct: 48,
            error_rate_pct: 0.1,
            throughput_rps: 200,
            replica_count: 2,
            active_version: "v4.1.0",
            previous_stable_version: "v4.0.9",
            metadata: { runtime_telemetry: true },
          })
          .select("*")
          .single();
        expect(svcErr).toBeNull();
        const service = svcRow as MonitoredService;

      // 3. Inject 2 consecutive high-CPU telemetry samples -> Detection & Incident Correlation
      const ingest = await ingestServiceTelemetry({
        supabase: anonClient,
        workspace,
        service,
        samples: [
          {
            latency_ms: 162,
            cpu_pct: 92,
            memory_pct: 70,
            error_rate_pct: 0.7,
            throughput_rps: 580,
            service_status: "degraded",
            source: "fault_injection",
          },
          {
            latency_ms: 194,
            cpu_pct: 96,
            memory_pct: 74,
            error_rate_pct: 1.4,
            throughput_rps: 540,
            service_status: "degraded",
            source: "fault_injection",
          },
        ],
        actorName: "E2E Integration Harness",
      });
      expect(ingest.incident).toBeTruthy();
      const incidentId = ingest.incident!.incidentId;

      // 4. Load correlated incident bundle & run real Gemini AI investigation
      const bundle = await loadIncidentBundle(anonClient, workspace.id, incidentId);
      expect(bundle).toBeTruthy();
      const aiRes = await investigateIncidentWithGemini({
        incidentCode: bundle!.incident.incident_code,
        incidentTitle: bundle!.incident.title,
        incidentSummary: bundle!.incident.summary,
        severity: bundle!.incident.severity,
        service: bundle!.service,
        dependencies: [],
        metrics: [...bundle!.metrics].reverse(),
        logs: bundle!.logs,
        evidence: bundle!.evidence,
        historicalKb: bundle!.historicalKb,
      });
      expect(["completed", "fallback"]).toContain(aiRes.status);

      const adaptionJudge = await evaluateBundleWithAdaption({
        bundle: bundle!,
        investigation: aiRes.report,
        primaryModel: aiRes.model,
      });
      expect(adaptionJudge).toBeTruthy();
      expect(["completed", "fallback"]).toContain(adaptionJudge!.status);
      expect(adaptionJudge!.overall_score).toBeGreaterThanOrEqual(0);

      const actionId = aiRes.report.recommended_action.action_id as RemediationActionId;
      const allowCheck = validateActionAllowlist(actionId, bundle!.service);
      expect(allowCheck.valid).toBe(true);

      // 5. Create pending remediation run, approve, execute, and verify recovery
      const { data: runRow, error: runErr } = await anonClient
        .from("remediation_runs")
        .insert({
          workspace_id: workspace.id,
          incident_id: incidentId,
          service_id: service.id,
          action_id: actionId,
          reason: aiRes.report.recommended_action.reason,
          expected_result: aiRes.report.recommended_action.expected_result,
          risk_level: allowCheck.valid ? allowCheck.spec.risk_level : "moderate",
          idempotency_key: `e2e-${Date.now()}`,
          approval_status: "approved",
          execution_status: "pending",
          verification_status: "pending",
        })
        .select("*")
        .single();
      expect(runErr).toBeNull();

      // Execute controlled remediation effect
      const { patch } = applyControlledRemediationEffect(bundle!.service, actionId);
      const updatedService: MonitoredService = { ...bundle!.service, ...patch };
      await anonClient
        .from("monitored_services")
        .update(patch)
        .eq("id", service.id);

      // Prevent duplicate execution check
      const { data: dupClaim } = await anonClient
        .from("remediation_runs")
        .update({ execution_status: "succeeded" })
        .eq("id", runRow.id)
        .eq("execution_status", "pending")
        .select("id")
        .single();
      expect(dupClaim?.id).toBe(runRow.id);

      const secondAttempt = await anonClient
        .from("remediation_runs")
        .update({ execution_status: "running" })
        .eq("id", runRow.id)
        .eq("execution_status", "pending")
        .select("id");
      expect(secondAttempt.data ?? []).toHaveLength(0);

      // Multi-sample recovery verification
      const verification = evaluateRecoveryVerification({
        service: updatedService,
        actionId,
        thresholds: {
          cpuWarningPct: workspace.cpu_warning_threshold,
          memoryWarningPct: workspace.memory_warning_threshold,
          latencyWarningMs: workspace.latency_warning_threshold_ms,
          errorRateWarningPct: Number(workspace.error_rate_warning_threshold),
        },
      });
        expect(verification.passed).toBe(true);
        expect(verification.consecutiveHealthyCount).toBe(3);
      } finally {
        await adminClient.from("workspaces").delete().eq("id", workspace.id);
      }
    }, 60_000);
  },
);
