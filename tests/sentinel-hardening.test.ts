import { NextRequest } from "next/server";
import dns from "node:dns/promises";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import type {
  MonitoredService,
  RemediationActionId,
  WorkspaceConfig,
} from "@/lib/sentinel/types";

// ---------------------------------------------------------------------------
// Hoisted mocks for Next/Supabase/RateLimit isolation (ZERO production DB calls)
// ---------------------------------------------------------------------------
const mocks = vi.hoisted(() => ({
  getWorkspaceSession: vi.fn(),
  createUserSupabaseClient: vi.fn(),
  createAdminSupabaseClient: vi.fn(),
}));

vi.mock("@/lib/supabase/server", () => ({
  getWorkspaceSession: mocks.getWorkspaceSession,
  createUserSupabaseClient: mocks.createUserSupabaseClient,
  createAdminSupabaseClient: mocks.createAdminSupabaseClient,
}));

import { POST as sessionPost } from "@/app/api/auth/session/route";
import { POST as approvePost } from "@/app/api/remediation/approve/route";
import { POST as executePost } from "@/app/api/remediation/execute/route";
import { POST as verifyPost } from "@/app/api/remediation/verify/route";
import { POST as autoFixPost } from "@/app/api/incidents/[id]/auto-fix/route";
import { POST as investigatePost } from "@/app/api/incidents/[id]/investigate/route";
import { POST as historyPost } from "@/app/api/incidents/[id]/history-analysis/route";
import { POST as servicesPost } from "@/app/api/services/route";
import { PATCH as servicePatch } from "@/app/api/services/[id]/route";
import { POST as probePost } from "@/app/api/services/[id]/probe/route";
import { POST as verifyDomainPost } from "@/app/api/services/[id]/verify-domain/route";
import { POST as probeAllPost } from "@/app/api/services/probe-all/route";
import { POST as stressTestPost } from "@/app/api/telemetry/stress-test/route";
import { POST as faultInjectPost } from "@/app/api/telemetry/fault-inject/route";
import { POST as resetPost } from "@/app/api/telemetry/reset/route";
import { POST as autoEscalatePost } from "@/app/api/incidents/auto-escalate/route";
import { POST as evaluationPost } from "@/app/api/evaluation/route";
import { PATCH as settingsPatch } from "@/app/api/workspace/settings/route";
import { POST as metricsPost } from "@/app/api/telemetry/metrics/route";
import { GET as cronMonitorGet } from "@/app/api/cron/monitor/route";

import {
  buildDomainVerificationToken,
  encryptCloudSecret,
  executeRealCloudRemediation,
  generateWebhookSecret,
  signWebhookPayload,
  verifyDomainOwnership,
  verifyExternalServiceRecovery,
  verifyWebhookHmacSignature,
} from "@/lib/sentinel/cloud-control";
import {
  ACTION_REGISTRY,
  applyControlledRemediationEffect,
  evaluateActionProviderCapability,
} from "@/lib/sentinel/remediation-registry";
import {
  MAX_AUTONOMOUS_ATTEMPTS,
  recoverStaleExecutingRuns,
  runAutoFixWorkflow,
} from "@/lib/sentinel/auto-fix";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { evaluateRecoveryVerification } from "@/lib/sentinel/verification-engine";
import { ingestServiceTelemetry } from "@/lib/sentinel/telemetry-ingest";
import { evaluateSampleAnomalies } from "@/lib/sentinel/anomaly-engine";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { verifyCronAuthorization } from "@/lib/sentinel/security";

type Row = Record<string, unknown>;

function createStatefulMockSupabase(initialTables?: Record<string, Row[]>) {
  const tables: Record<string, Row[]> = {
    workspaces: [],
    workspace_members: [],
    workspace_api_keys: [],
    monitored_services: [],
    service_dependencies: [],
    metric_samples: [],
    log_entries: [],
    alerts: [],
    incidents: [],
    incident_evidence: [],
    incident_affected_services: [],
    remediation_runs: [],
    approvals: [],
    audit_logs: [],
    knowledge_base_entries: [],
    ...initialTables,
  };
  let idSeq = 1;
  const rpcMock = vi.fn(async () => ({ data: [{ allowed: true, remaining: 10, retry_after_ms: 0 }], error: null }));

  class QueryBuilder {
    private table: string;
    private mode: "select" | "insert" | "update" | "delete" = "select";
    private insertPayloads: Row[] = [];
    private updatePatch: Row | null = null;
    private filters: Array<(r: Row) => boolean> = [];
    private orderCol: string | null = null;
    private orderAsc = true;
    private limitNum: number | null = null;
    private wantHead = false;
    private wantCount = false;

    constructor(table: string) {
      this.table = table;
    }

    select(_cols?: string, opts?: { count?: "exact"; head?: boolean }) {
      if (opts?.head) this.wantHead = true;
      if (opts?.count) this.wantCount = true;
      return this;
    }

    insert(payload: Row | Row[]) {
      this.mode = "insert";
      this.insertPayloads = Array.isArray(payload) ? payload : [payload];
      return this;
    }

    update(patch: Row) {
      this.mode = "update";
      this.updatePatch = patch;
      return this;
    }

    delete() {
      this.mode = "delete";
      return this;
    }

    eq(col: string, val: unknown) {
      this.filters.push((r) => r[col] === val);
      return this;
    }

    neq(col: string, val: unknown) {
      this.filters.push((r) => r[col] !== val);
      return this;
    }

    in(col: string, vals: unknown[]) {
      const set = new Set(vals);
      this.filters.push((r) => set.has(r[col]));
      return this;
    }

    gte(col: string, val: unknown) {
      this.filters.push((r) => String(r[col] ?? "") >= String(val ?? ""));
      return this;
    }

    lte(col: string, val: unknown) {
      this.filters.push((r) => String(r[col] ?? "") <= String(val ?? ""));
      return this;
    }

    gt(col: string, val: unknown) {
      this.filters.push((r) => String(r[col] ?? "") > String(val ?? ""));
      return this;
    }

    lt(col: string, val: unknown) {
      this.filters.push((r) => String(r[col] ?? "") < String(val ?? ""));
      return this;
    }

    is(col: string, val: unknown) {
      this.filters.push((r) => (r[col] ?? null) === val);
      return this;
    }

    or() {
      return this;
    }

    order(col: string, opts?: { ascending?: boolean }) {
      this.orderCol = col;
      this.orderAsc = opts?.ascending !== false;
      return this;
    }

    limit(n: number) {
      this.limitNum = n;
      return this;
    }

    private execute() {
      const store = tables[this.table] ?? (tables[this.table] = []);
      const matches = (r: Row) => this.filters.every((fn) => fn(r));

      if (this.mode === "insert") {
        const now = new Date().toISOString();
        const created = this.insertPayloads.map((p) => {
          const row: Row = {
            id: p.id ?? `00000000-0000-4000-8000-${String(idSeq++).padStart(12, "0")}`,
            created_at: p.created_at ?? now,
            updated_at: p.updated_at ?? now,
            ...p,
          };
          store.push(row);
          return row;
        });
        return { data: created, count: created.length, error: null };
      }

      if (this.mode === "update") {
        const updated: Row[] = [];
        const now = new Date().toISOString();
        for (const r of store) {
          if (matches(r)) {
            Object.assign(r, this.updatePatch, { updated_at: now });
            updated.push({ ...r });
          }
        }
        return { data: updated, count: updated.length, error: null };
      }

      if (this.mode === "delete") {
        const kept: Row[] = [];
        const removed: Row[] = [];
        for (const r of store) {
          if (matches(r)) removed.push(r);
          else kept.push(r);
        }
        tables[this.table] = kept;
        return { data: removed, count: removed.length, error: null };
      }

      let res = store.filter(matches).map((r) => ({ ...r }));
      if (this.orderCol) {
        const col = this.orderCol;
        const dir = this.orderAsc ? 1 : -1;
        res.sort((a, b) => String(a[col] ?? "").localeCompare(String(b[col] ?? "")) * dir);
      }
      const totalCount = res.length;
      if (this.limitNum !== null) {
        res = res.slice(0, this.limitNum);
      }
      if (this.wantHead) {
        return { data: null, count: this.wantCount ? totalCount : null, error: null };
      }
      return { data: res, count: this.wantCount ? totalCount : null, error: null };
    }

    async single() {
      const res = this.execute();
      const first = Array.isArray(res.data) ? res.data[0] ?? null : null;
      return {
        data: first,
        error: first ? null : { message: "Row not found" },
      };
    }

    async maybeSingle() {
      const res = this.execute();
      const first = Array.isArray(res.data) ? res.data[0] ?? null : null;
      return { data: first, error: null };
    }

    then<TResult1 = unknown>(
      onfulfilled?: ((value: { data: Row[] | null; count: number | null; error: null }) => TResult1 | PromiseLike<TResult1>) | null,
    ) {
      const res = this.execute();
      return Promise.resolve(res).then(onfulfilled);
    }
  }

  return {
    tables,
    rpcMock,
    client: {
      from: (table: string) => new QueryBuilder(table),
      rpc: rpcMock,
    } as unknown as SupabaseClient,
  };
}

function makeWorkspace(overrides?: Partial<WorkspaceConfig>): WorkspaceConfig {
  return {
    id: "11111111-1111-4111-8111-111111111111",
    slug: "isolated-test-ws",
    name: "Isolated Test Workspace",
    environment: "staging",
    cpu_warning_threshold: 80,
    memory_warning_threshold: 85,
    latency_warning_threshold_ms: 800,
    error_rate_warning_threshold: 1,
    auto_investigate: true,
    auto_probe_enabled: true,
    autonomous_self_heal: true,
    ...overrides,
  };
}

function makeService(overrides?: Partial<MonitoredService>): MonitoredService {
  return {
    id: "22222222-2222-4222-8222-222222222222",
    workspace_id: "11111111-1111-4111-8111-111111111111",
    slug: "web-portal",
    name: "Web Portal API",
    tier: "api",
    endpoint_url: "https://api.example.com/health",
    recovery_webhook_url: null,
    telemetry_mode: "external_probe",
    status: "healthy",
    availability: 100,
    latency_ms: 140,
    cpu_pct: null,
    memory_pct: null,
    error_rate_pct: 0,
    throughput_rps: 0,
    replica_count: 1,
    active_version: "v2.0.0",
    previous_stable_version: "v1.9.9",
    last_http_status: 200,
    last_checked_at: new Date().toISOString(),
    metadata: {
      runtime_telemetry: false,
      domain_verified: true,
    },
    ...overrides,
  };
}

function jsonReq(url: string, method: string, body?: unknown, headers?: Record<string, string>) {
  return new NextRequest(url, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

describe("FIX 1 — Production Authentication & Role Isolation", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("unconditionally disables unauthenticated operator_sso (403 OPERATOR_SSO_DISABLED)", async () => {
    const res = await sessionPost(
      jsonReq("https://sentinel.test/api/auth/session", "POST", { mode: "operator_sso" }),
    );
    const json = (await res.json()) as { code?: string };
    expect(res.status).toBe(403);
    expect(json.code).toBe("OPERATOR_SSO_DISABLED");
  });

  it("enforces demo_viewer strictly as non-operating viewer and rejects admin privilege escalation", async () => {
    const prevEmail = process.env.SENTINEL_DEMO_EMAIL;
    const prevPass = process.env.SENTINEL_DEMO_PASSWORD;
    process.env.SENTINEL_DEMO_EMAIL = "demo-viewer@sentinel-ops.io";
    process.env.SENTINEL_DEMO_PASSWORD = "DemoOnlyPass_2026!";

    const signOutMock = vi.fn(async () => ({ error: null }));
    const signInMock = vi.fn(async () => ({
      data: { user: { id: "demo-uid-1", email: "demo-viewer@sentinel-ops.io" } },
      error: null,
    }));

    mocks.createUserSupabaseClient.mockResolvedValue({
      auth: { signInWithPassword: signInMock, signOut: signOutMock },
    });

    try {
      // Misconfigured viewer accidentally granted admin -> MUST sign out and reject 403
      mocks.getWorkspaceSession.mockResolvedValueOnce({
        canOperate: true,
        user: { id: "demo-uid-1" },
        member: {
          email: "demo-viewer@sentinel-ops.io",
          display_name: "Demo",
          role: "admin",
        },
        workspace: makeWorkspace(),
      });
      const escalatedRes = await sessionPost(
        jsonReq("https://sentinel.test/api/auth/session", "POST", { mode: "demo_viewer" }),
      );
      expect(escalatedRes.status).toBe(403);
      expect(signOutMock).toHaveBeenCalledTimes(1);

      // Proper isolated viewer session -> 200 with role="viewer"
      mocks.getWorkspaceSession.mockResolvedValueOnce({
        canOperate: false,
        user: { id: "demo-uid-1" },
        member: {
          email: "demo-viewer@sentinel-ops.io",
          display_name: "Public Demo Viewer",
          role: "viewer",
        },
        workspace: makeWorkspace({ slug: "platform-ops" }),
      });
      const validRes = await sessionPost(
        jsonReq("https://sentinel.test/api/auth/session", "POST", { mode: "demo_viewer" }),
      );
      expect(validRes.status).toBe(200);
      const validJson = (await validRes.json()) as { user?: { role: string } };
      expect(validJson.user?.role).toBe("viewer");
    } finally {
      if (prevEmail === undefined) delete process.env.SENTINEL_DEMO_EMAIL;
      else process.env.SENTINEL_DEMO_EMAIL = prevEmail;
      if (prevPass === undefined) delete process.env.SENTINEL_DEMO_PASSWORD;
      else process.env.SENTINEL_DEMO_PASSWORD = prevPass;
    }
  });

  it("blocks unauthenticated requests (401) and read-only viewer mutations (403) across all privileged routes", async () => {
    const uuid = "33333333-3333-4333-8333-333333333333";
    const ctx = { params: Promise.resolve({ id: uuid }) };

    const calls = [
      () => approvePost(jsonReq("https://sentinel.test/api/remediation/approve", "POST", { remediationRunId: uuid, decision: "approved" })),
      () => executePost(jsonReq("https://sentinel.test/api/remediation/execute", "POST", { remediationRunId: uuid })),
      () => verifyPost(jsonReq("https://sentinel.test/api/remediation/verify", "POST", { remediationRunId: uuid })),
      () => autoFixPost(jsonReq(`https://sentinel.test/api/incidents/${uuid}/auto-fix`, "POST"), ctx),
      () => investigatePost(jsonReq(`https://sentinel.test/api/incidents/${uuid}/investigate`, "POST"), ctx),
      () => historyPost(jsonReq(`https://sentinel.test/api/incidents/${uuid}/history-analysis`, "POST", {}), ctx),
      () => servicesPost(jsonReq("https://sentinel.test/api/services", "POST", { name: "Test" })),
      () => servicePatch(jsonReq(`https://sentinel.test/api/services/${uuid}`, "PATCH", { endpointUrl: "https://example.com" }), ctx),
      () => probePost(jsonReq(`https://sentinel.test/api/services/${uuid}/probe`, "POST"), ctx),
      () => verifyDomainPost(jsonReq(`https://sentinel.test/api/services/${uuid}/verify-domain`, "POST"), ctx),
      () => probeAllPost(jsonReq("https://sentinel.test/api/services/probe-all", "POST")),
      () => stressTestPost(jsonReq("https://sentinel.test/api/telemetry/stress-test", "POST", { preset: "light" })),
      () => faultInjectPost(jsonReq("https://sentinel.test/api/telemetry/fault-inject", "POST", { scenarioId: "high_cpu" })),
      () => resetPost(jsonReq("https://sentinel.test/api/telemetry/reset", "POST")),
      () => autoEscalatePost(jsonReq("https://sentinel.test/api/incidents/auto-escalate", "POST")),
      () => evaluationPost(jsonReq("https://sentinel.test/api/evaluation", "POST", {})),
      () => settingsPatch(jsonReq("https://sentinel.test/api/workspace/settings", "PATCH", { autonomousSelfHeal: false })),
    ];

    // 1. Unauthenticated -> all return 401
    mocks.getWorkspaceSession.mockResolvedValue(null);
    for (const invoke of calls) {
      const res = await invoke();
      expect(res.status).toBe(401);
    }

    // 2. Demo Viewer (canOperate = false, role = "viewer") -> all return 403
    mocks.getWorkspaceSession.mockResolvedValue({
      canOperate: false,
      user: { id: "viewer-1" },
      member: {
        user_id: "viewer-1",
        email: "demo-viewer@sentinel-ops.io",
        display_name: "Demo Viewer",
        role: "viewer",
      },
      workspace: makeWorkspace(),
      supabase: createStatefulMockSupabase().client,
    });
    for (const invoke of calls) {
      const res = await invoke();
      expect(res.status).toBe(403);
    }
  });
});

describe("FIX 2 — Atomic Recovery Locks, Duplicate Prevention & Stale Execution Recovery", () => {
  it("prevents duplicate approvals and Step 3 -> Step 4 fallthrough under concurrent auto-fix execution", async () => {
    const ws = makeWorkspace();
    const svc = makeService({
      telemetry_mode: "seed",
      endpoint_url: "/api/health",
      cpu_pct: 94,
      latency_ms: 40,
      error_rate_pct: 0.2,
    });
    const incId = "44444444-4444-4444-8444-444444444444";
    const runId = "55555555-5555-4555-8555-555555555555";

    const db = createStatefulMockSupabase({
      workspaces: [ws as unknown as Row],
      monitored_services: [svc as unknown as Row],
      incidents: [
        {
          id: incId,
          workspace_id: ws.id,
          service_id: svc.id,
          incident_code: "INC-9001",
          title: "Worker CPU saturation",
          summary: "CPU 94%",
          severity: "high",
          status: "AWAITING_APPROVAL",
          ai_status: "completed",
          ai_model: "gemini-2.5-flash",
          ai_root_cause: "Worker saturation",
          ai_raw_report: null,
          detected_at: new Date(Date.now() - 40_000).toISOString(),
        },
      ],
      remediation_runs: [
        {
          id: runId,
          workspace_id: ws.id,
          incident_id: incId,
          service_id: svc.id,
          action_id: "restart_service",
          reason: "Restart worker",
          expected_result: "Normal CPU",
          risk_level: "moderate",
          idempotency_key: "key-1",
          approval_status: "pending",
          execution_status: "pending",
          verification_status: "pending",
          created_by: "AI",
        },
      ],
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );

    try {
      const member = {
        user_id: "op-1",
        display_name: "Test Operator",
        email: "op@sentinel.test",
        role: "admin",
      };

      const [r1, r2] = await Promise.all([
        runAutoFixWorkflow({
          supabase: db.client,
          workspace: ws,
          member,
          incidentIdOrCode: incId,
          appOrigin: "https://sentinel.test",
        }),
        runAutoFixWorkflow({
          supabase: db.client,
          workspace: ws,
          member,
          incidentIdOrCode: incId,
          appOrigin: "https://sentinel.test",
        }),
      ]);

      // Strictly 1 approval row created despite simultaneous requests
      expect(db.tables.approvals).toHaveLength(1);
      // One request wins lock & resolves cleanly; loser gets inProgress conflict & never verifies
      const winners = [r1, r2].filter((r) => Boolean(r?.passed));
      const conflicts = [r1, r2].filter((r) => Boolean(r?.inProgress && r?.conflict && !r?.passed));
      expect(winners).toHaveLength(1);
      expect(conflicts).toHaveLength(1);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("recovers stale interrupted running runs (>90s) without clearing fresh active locks", async () => {
    const ws = makeWorkspace();
    const staleDate = new Date(Date.now() - 180_000).toISOString();
    const freshDate = new Date(Date.now() - 10_000).toISOString();

    const db = createStatefulMockSupabase({
      incidents: [
        { id: "inc-stale", workspace_id: ws.id, incident_code: "INC-STALE", status: "EXECUTING" },
        { id: "inc-fresh", workspace_id: ws.id, incident_code: "INC-FRESH", status: "EXECUTING" },
      ],
      remediation_runs: [
        {
          id: "run-stale",
          workspace_id: ws.id,
          incident_id: "inc-stale",
          service_id: "svc-1",
          action_id: "restart_service",
          execution_status: "running",
          updated_at: staleDate,
          created_at: staleDate,
        },
        {
          id: "run-fresh",
          workspace_id: ws.id,
          incident_id: "inc-fresh",
          service_id: "svc-1",
          action_id: "restart_service",
          execution_status: "running",
          updated_at: freshDate,
          created_at: freshDate,
        },
      ],
    });

    const recovered = await recoverStaleExecutingRuns(db.client, ws.id, 90_000);
    expect(recovered).toBe(1);

    const staleRun = db.tables.remediation_runs.find((r) => r.id === "run-stale")!;
    const freshRun = db.tables.remediation_runs.find((r) => r.id === "run-fresh")!;
    const staleInc = db.tables.incidents.find((i) => i.id === "inc-stale")!;
    const freshInc = db.tables.incidents.find((i) => i.id === "inc-fresh")!;

    expect(staleRun.execution_status).toBe("failed");
    expect(staleRun.verification_status).toBe("failed");
    expect(staleInc.status).toBe("FAILED");
    expect(freshRun.execution_status).toBe("running");
    expect(freshInc.status).toBe("EXECUTING");
    expect(db.tables.audit_logs.some((a) => a.event_type === "STALE_EXECUTION_RECOVERED")).toBe(true);
  });
});

describe("FIX 3 & FIX 4 — Honest Cloud Capabilities, Vercel Deployment Readiness & Persistent Regression", () => {
  it("evaluates all 5 remediation capabilities honestly (never disguising Vercel redeploy as worker scale, pool flush, or node drain)", () => {
    const vercelService = makeService({
      metadata: {
        domain_verified: true,
        vercel_project_id: "prj_123",
        vercel_token_enc: encryptCloudSecret("vcp_dummy_token"),
      },
      recovery_webhook_url: null,
    });

    expect(evaluateActionProviderCapability(vercelService, "restart_service")).toMatchObject({
      supported: true,
      executionMode: "real_cloud",
    });
    expect(evaluateActionProviderCapability(vercelService, "rollback_release")).toMatchObject({
      supported: true,
      executionMode: "real_cloud",
    });
    for (const hookRequiredAction of [
      "scale_worker",
      "recycle_connection_pool",
      "drain_unhealthy_node",
    ] as RemediationActionId[]) {
      const cap = evaluateActionProviderCapability(vercelService, hookRequiredAction);
      expect(cap.supported).toBe(false);
      expect(cap.executionMode).toBe("unsupported");
    }

    const webhookService = makeService({
      recovery_webhook_url: "https://ops.example.com/hook",
      metadata: { domain_verified: true },
    });
    for (const actionId of Object.keys(ACTION_REGISTRY) as RemediationActionId[]) {
      expect(evaluateActionProviderCapability(webhookService, actionId).supported).toBe(true);
    }

    const seedService = makeService({
      telemetry_mode: "seed",
      endpoint_url: "/api/health",
      metadata: { runtime_telemetry: true },
    });
    expect(evaluateActionProviderCapability(seedService, "recycle_connection_pool")).toMatchObject({
      supported: true,
      executionMode: "simulated",
    });
  });

  it("holds BUILDING Vercel rollouts as pending_rollout instead of marking succeeded, fails ERROR/CANCELED, and passes only on READY", async () => {
    const svc = makeService({
      metadata: {
        domain_verified: true,
        vercel_project_id: "prj_live",
        vercel_token_enc: encryptCloudSecret("vcp_test_tok"),
      },
    });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      // 1. list READY deployments
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            deployments: [{ uid: "dpl_old", name: "app", url: "old.vercel.app" }],
          }),
          { status: 200 },
        ),
      )
      // 2. trigger redeploy -> returns new dpl_new
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ id: "dpl_new", url: "new.vercel.app", readyState: "BUILDING" }),
          { status: 200 },
        ),
      )
      // 3. status poll stays BUILDING within waitMaxMs
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ readyState: "BUILDING" }), { status: 200 }),
      );

    try {
      const proof = await executeRealCloudRemediation({
        service: svc,
        actionId: "restart_service",
        incidentId: "inc-1",
        remediationRunId: "run-1",
        approvedByEmail: "sre@sentinel.test",
        vercelWaitMaxMs: 50,
      });

      expect(proof.pending_rollout).toBe(true);
      expect(proof.real_changes_applied).toBe(false);
      expect(proof.vercel_action?.ready_state).toBe("BUILDING");
      expect(proof.steps_executed.some((s) => s.status === "pending")).toBe(true);

      // Step 4 refuses to verify older container while BUILDING
      fetchSpy.mockResolvedValueOnce(
        new Response(JSON.stringify({ readyState: "BUILDING" }), { status: 200 }),
      );
      const stillBuilding = await verifyExternalServiceRecovery({
        service: svc,
        actionId: "restart_service",
        incidentTitle: "Latency spike",
        thresholds: { cpuWarningPct: 80, memoryWarningPct: 85, latencyWarningMs: 1000, errorRateWarningPct: 2 },
        cloudProof: proof,
      });
      expect(stillBuilding.outcome.passed).toBe(false);
      expect(stillBuilding.outcome.awaitingRollout).toBe(true);
      expect(stillBuilding.outcome.checks).toHaveLength(0);

      // Failed deployment (ERROR) fails verification cleanly
      fetchSpy.mockResolvedValueOnce(
        new Response(JSON.stringify({ readyState: "ERROR" }), { status: 200 }),
      );
      const errored = await verifyExternalServiceRecovery({
        service: svc,
        actionId: "restart_service",
        incidentTitle: "Latency spike",
        thresholds: { cpuWarningPct: 80, memoryWarningPct: 85, latencyWarningMs: 1000, errorRateWarningPct: 2 },
        cloudProof: proof,
      });
      expect(errored.outcome.passed).toBe(false);
      expect(errored.outcome.awaitingRollout).toBe(false);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("retains persistent_fault during restart_service and clears it strictly after verified rollback_release", () => {
    const buggyService = makeService({
      telemetry_mode: "seed",
      endpoint_url: "/api/health",
      cpu_pct: 95,
      error_rate_pct: 5,
      latency_ms: 600,
      metadata: { runtime_telemetry: true, persistent_fault: true },
    });

    const restartEff = applyControlledRemediationEffect(buggyService, "restart_service");
    expect(restartEff.patch.metadata?.persistent_fault).toBeUndefined();
    const afterRestartSvc: MonitoredService = { ...buggyService, ...restartEff.patch };
    expect(afterRestartSvc.metadata?.persistent_fault).toBe(true);

    const thresholds = {
      cpuWarningPct: 80,
      memoryWarningPct: 85,
      latencyWarningMs: 500,
      errorRateWarningPct: 1,
    };

    const restartVer = evaluateRecoveryVerification({
      service: afterRestartSvc,
      actionId: "restart_service",
      thresholds,
      liveProbeLatencyMs: 30,
      liveProbeOk: true,
    });
    expect(restartVer.passed).toBe(false);
    expect(restartVer.alternativeActionId).toBe("rollback_release");

    // Only rollback_release clears persistent regression once verified healthy
    const rollbackEff = applyControlledRemediationEffect(afterRestartSvc, "rollback_release");
    const afterRollbackSvc: MonitoredService = { ...afterRestartSvc, ...rollbackEff.patch };
    const rollbackVer = evaluateRecoveryVerification({
      service: afterRollbackSvc,
      actionId: "rollback_release",
      thresholds,
      liveProbeLatencyMs: 25,
      liveProbeOk: true,
    });
    expect(rollbackVer.passed).toBe(true);
    expect(rollbackVer.consecutiveHealthyCount).toBe(3);
  });
});

describe("FIX 5 — Domain Ownership Verification & Webhook HMAC-SHA256 Signatures", () => {
  it("verifies ownership via DNS TXT or /.well-known and rejects unverified domain probing & stress testing", async () => {
    const token = buildDomainVerificationToken("ws-1", "app.customer.test");
    expect(token).toMatch(/^sentinel-verify=[a-f0-9]{28}$/);

    const lookupSpy = vi
      .spyOn(dns, "lookup")
      .mockResolvedValue([{ address: "93.184.216.34", family: 4 }] as never);
    const txtSpy = vi
      .spyOn(dns, "resolveTxt")
      .mockResolvedValueOnce([[token]]);

    try {
      const dnsOk = await verifyDomainOwnership({
        endpointUrl: "https://app.customer.test/health",
        expectedToken: token,
      });
      expect(dnsOk.verified).toBe(true);
      expect(dnsOk.method).toBe("dns_txt");
    } finally {
      txtSpy.mockRestore();
      lookupSpy.mockRestore();
    }

    // Well-known HTTPS fallback check
    const lookupSpyWk = vi
      .spyOn(dns, "lookup")
      .mockResolvedValue([{ address: "93.184.216.34", family: 4 }] as never);
    const txtSpyWk = vi.spyOn(dns, "resolveTxt").mockRejectedValue(new Error("ENOTFOUND"));
    const fetchWk = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(token, { status: 200 }));
    try {
      const wkOk = await verifyDomainOwnership({
        endpointUrl: "https://app.customer.test/health",
        expectedToken: token,
      });
      expect(wkOk.verified).toBe(true);
      expect(wkOk.method).toBe("well_known");
    } finally {
      fetchWk.mockRestore();
      txtSpyWk.mockRestore();
      lookupSpyWk.mockRestore();
    }

    // Unverified external URL must fail probe & stress-test with 403 DOMAIN_UNVERIFIED
    const unverifiedSvc = makeService({ metadata: { domain_verified: false } });
    const db = createStatefulMockSupabase({
      monitored_services: [unverifiedSvc as unknown as Row],
    });
    const probeRes = await probeAndIngestService({
      supabase: db.client,
      workspace: makeWorkspace(),
      service: unverifiedSvc,
      appOrigin: "https://sentinel.test",
      actorName: "Tester",
    });
    expect(probeRes.healthy).toBe(false);
    expect(probeRes.httpStatus).toBe(403);

    mocks.getWorkspaceSession.mockResolvedValue({
      canOperate: true,
      user: { id: "op-1" },
      member: { user_id: "op-1", email: "op@sentinel.test", display_name: "Op", role: "admin" },
      workspace: makeWorkspace(),
      supabase: db.client,
    });

    const routeProbeRes = await probePost(
      jsonReq(`https://sentinel.test/api/services/${unverifiedSvc.id}/probe`, "POST"),
      { params: Promise.resolve({ id: unverifiedSvc.id }) },
    );
    expect(routeProbeRes.status).toBe(403);
    expect(((await routeProbeRes.json()) as { code?: string }).code).toBe("DOMAIN_UNVERIFIED");

    const stressRes = await stressTestPost(
      jsonReq("https://sentinel.test/api/telemetry/stress-test", "POST", { preset: "light" }),
    );
    expect(stressRes.status).toBe(403);
    expect(((await stressRes.json()) as { code?: string }).code).toBe("DOMAIN_UNVERIFIED");
  });

  it("signs outbound webhook payloads with HMAC-SHA256 and enforces receiver verification + replay protection", async () => {
    const secret = generateWebhookSecret();
    expect(secret.startsWith("snt_whsec_")).toBe(true);

    const payload = JSON.stringify({ event: "remediation.execute", action_id: "scale_worker" });
    const nowSec = Math.floor(Date.now() / 1000);
    const { timestamp, signature } = signWebhookPayload({
      secret,
      rawBody: payload,
      timestampSeconds: nowSec,
    });

    expect(
      verifyWebhookHmacSignature({
        secret,
        rawBody: payload,
        timestampHeader: timestamp,
        signatureHeader: signature,
        nowSeconds: nowSec + 15,
      }).valid,
    ).toBe(true);

    // Tampered payload rejected
    expect(
      verifyWebhookHmacSignature({
        secret,
        rawBody: payload.replace("scale_worker", "drop_db"),
        timestampHeader: timestamp,
        signatureHeader: signature,
        nowSeconds: nowSec,
      }).valid,
    ).toBe(false);

    // Expired timestamp replay rejected
    expect(
      verifyWebhookHmacSignature({
        secret,
        rawBody: payload,
        timestampHeader: String(nowSec - 600),
        signatureHeader: signature,
        maxAgeSeconds: 300,
        nowSeconds: nowSec,
      }).valid,
    ).toBe(false);

    // Verify outbound executeRealCloudRemediation sends X-Sentinel-Signature-256 header
    const lookupSpy = vi
      .spyOn(dns, "lookup")
      .mockResolvedValue([{ address: "93.184.216.34", family: 4 }] as never);
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ accepted: true }), { status: 202 }));

    try {
      const svc = makeService({
        recovery_webhook_url: "https://ops.example.com/recover",
        metadata: {
          domain_verified: true,
          webhook_secret_enc: encryptCloudSecret(secret),
        },
      });
      const proof = await executeRealCloudRemediation({
        service: svc,
        actionId: "scale_worker",
        incidentId: "inc-h",
        remediationRunId: "run-h",
        approvedByEmail: "op@sentinel.test",
      });
      expect(proof.webhook_action?.signed).toBe(true);
      expect(proof.webhook_action?.http_status).toBe(202);
      const hookCall = fetchSpy.mock.calls.find(([url]) =>
        String(url).includes("ops.example.com/recover"),
      );
      expect(hookCall).toBeTruthy();
      const hdrs = (hookCall?.[1]?.headers ?? {}) as Record<string, string>;
      expect(
        verifyWebhookHmacSignature({
          secret,
          rawBody: String(hookCall?.[1]?.body ?? ""),
          timestampHeader: hdrs["X-Sentinel-Timestamp"],
          signatureHeader: hdrs["X-Sentinel-Signature-256"],
        }).valid,
      ).toBe(true);
    } finally {
      fetchSpy.mockRestore();
      lookupSpy.mockRestore();
    }
  });
});

describe("FIX 6 & FIX 7 — Cron Monitoring, Null Metrics, Accurate Availability & Distributed Rate Limiting", () => {
  it("authenticates /api/cron/monitor with constant-time CRON_SECRET and executes unattended monitoring & escalation", async () => {
    expect(verifyCronAuthorization("Bearer test", undefined).code).toBe("CRON_NOT_CONFIGURED");
    expect(verifyCronAuthorization("Bearer wrong", "secret-abc").code).toBe("UNAUTHORIZED");
    expect(verifyCronAuthorization("Bearer secret-abc", "secret-abc").authorized).toBe(true);

    const prevCron = process.env.CRON_SECRET;
    process.env.CRON_SECRET = "cron-super-secret-2026";

    try {
      const unauth = await cronMonitorGet(
        jsonReq("https://sentinel.test/api/cron/monitor", "GET"),
      );
      expect(unauth.status).toBe(401);

      const ws = makeWorkspace({ auto_probe_enabled: true, autonomous_self_heal: false });
      const db = createStatefulMockSupabase({
        workspaces: [ws as unknown as Row],
        workspace_members: [
          {
            workspace_id: ws.id,
            user_id: "op-cron",
            display_name: "Ops Lead",
            email: "ops@sentinel.test",
            role: "admin",
          },
        ],
        monitored_services: [
          makeService({
            id: "svc-unverified",
            workspace_id: ws.id,
            name: "Unverified External",
            endpoint_url: "https://unverified.example.com",
            metadata: { domain_verified: false },
          }) as unknown as Row,
        ],
      });
      mocks.createAdminSupabaseClient.mockReturnValue(db.client);

      const authRes = await cronMonitorGet(
        jsonReq("https://sentinel.test/api/cron/monitor", "GET", undefined, {
          authorization: "Bearer cron-super-secret-2026",
        }),
      );
      expect(authRes.status).toBe(200);
      const authJson = (await authRes.json()) as {
        ok: boolean;
        summary: Array<{ probedCount: number; skippedUnverifiedCount: number }>;
      };
      expect(authJson.ok).toBe(true);
      expect(authJson.summary[0].probedCount).toBe(0);
      expect(authJson.summary[0].skippedUnverifiedCount).toBe(1);
    } finally {
      if (prevCron === undefined) delete process.env.CRON_SECRET;
      else process.env.CRON_SECRET = prevCron;
    }
  });

  it("keeps CPU/Memory explicitly null on external-probe-only endpoints and calculates accurate proportional 24h availability", async () => {
    const evalNull = evaluateSampleAnomalies({
      sample: {
        latency_ms: 120,
        cpu_pct: null,
        memory_pct: null,
        error_rate_pct: 0,
        throughput_rps: 0,
      },
      recentBaseline: [],
      thresholds: { cpuWarningPct: 80, memoryWarningPct: 85, latencyWarningMs: 1000, errorRateWarningPct: 1 },
      serviceName: "External Site",
      recentConsecutiveAnomalies: 0,
    });
    expect(evalNull.deviations.some((a) => a.metric_name === "cpu_pct")).toBe(false);
    expect(evalNull.deviations.some((a) => a.metric_name === "memory_pct")).toBe(false);

    const ws = makeWorkspace();
    const svc = makeService({
      telemetry_mode: "external_probe",
      metadata: { runtime_telemetry: false, domain_verified: true },
    });
    const db = createStatefulMockSupabase({
      workspaces: [ws as unknown as Row],
      monitored_services: [svc as unknown as Row],
    });

    // Ingest one healthy sample + one 100% outage sample -> proportional 50% availability, null CPU/Mem preserved
    const ing = await ingestServiceTelemetry({
      supabase: db.client,
      workspace: ws,
      service: svc,
      samples: [
        { latency_ms: 120, cpu_pct: null, memory_pct: null, error_rate_pct: 0, throughput_rps: 0, source: "probe" },
        { latency_ms: 5000, cpu_pct: null, memory_pct: null, error_rate_pct: 100, throughput_rps: 0, service_status: "unhealthy", source: "probe" },
      ],
    });
    expect(ing.insertedCount).toBe(2);
    expect(db.tables.monitored_services[0].availability).toBe(50);
    expect(db.tables.monitored_services[0].cpu_pct).toBeNull();
    expect(db.tables.monitored_services[0].memory_pct).toBeNull();

    // POST /api/telemetry/metrics accepts nullable CPU/Mem explicitly
    mocks.getWorkspaceSession.mockResolvedValue({
      canOperate: true,
      user: { id: "op-1" },
      member: { user_id: "op-1", email: "op@sentinel.test", display_name: "Op", role: "admin" },
      workspace: ws,
      supabase: db.client,
    });
    const metricRes = await metricsPost(
      jsonReq("https://sentinel.test/api/telemetry/metrics", "POST", {
        serviceSlug: svc.slug,
        samples: [{ latency_ms: 110, cpu_pct: null, memory_pct: null, error_rate_pct: 0 }],
      }),
    );
    expect(metricRes.status).toBe(200);
  });

  it("caps retries at MAX_AUTONOMOUS_ATTEMPTS = 2 (escalating to operator), verifies 3 consecutive probes, and enforces distributed rate limiting", async () => {
    expect(MAX_AUTONOMOUS_ATTEMPTS).toBe(2);

    // Verify 3-check verification & retry escalation cap after 2 failed attempts
    const ws = makeWorkspace();
    const svc = makeService({
      telemetry_mode: "seed",
      endpoint_url: "/api/health",
      cpu_pct: 96,
      error_rate_pct: 4.5,
      latency_ms: 950,
      metadata: { runtime_telemetry: true, persistent_fault: true },
    });
    const incId = "77777777-7777-4777-8777-777777777777";
    const runId = "88888888-8888-4888-8888-888888888888";
    const dbEsc = createStatefulMockSupabase({
      workspaces: [ws as unknown as Row],
      monitored_services: [svc as unknown as Row],
      incidents: [
        {
          id: incId,
          workspace_id: ws.id,
          service_id: svc.id,
          incident_code: "INC-ESC-2",
          title: "Persistent fault escalation",
          summary: "Persistent regression",
          severity: "high",
          status: "AWAITING_APPROVAL",
          ai_status: "completed",
          ai_model: "gemini-2.5-flash",
          ai_root_cause: "Canary regression",
          detected_at: new Date(Date.now() - 45_000).toISOString(),
        },
      ],
      remediation_runs: [
        // 1 prior failed attempt
        {
          id: "88888888-8888-4888-8888-888888888881",
          workspace_id: ws.id,
          incident_id: incId,
          service_id: svc.id,
          action_id: "scale_worker",
          approval_status: "approved",
          execution_status: "succeeded",
          verification_status: "failed",
          created_at: new Date(Date.now() - 20_000).toISOString(),
        },
        // 2nd active attempt -> restart_service fails due to persistent_fault -> hits limit (2) and stops
        {
          id: runId,
          workspace_id: ws.id,
          incident_id: incId,
          service_id: svc.id,
          action_id: "restart_service",
          approval_status: "pending",
          execution_status: "pending",
          verification_status: "pending",
          reason: "Restart attempt",
          expected_result: "Recovery",
          risk_level: "moderate",
          idempotency_key: "esc-key-2",
          created_by: "AI",
        },
      ],
    });
    const fetchEscSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );
    try {
      const escOutcome = await runAutoFixWorkflow({
        supabase: dbEsc.client,
        workspace: ws,
        member: { user_id: "op-1", display_name: "Op", email: "op@sentinel.test", role: "admin" },
        incidentIdOrCode: incId,
        appOrigin: "https://sentinel.test",
      });
      expect(escOutcome?.passed).toBe(false);
      expect(escOutcome?.exhaustedRetries).toBe(true);
      expect(escOutcome?.alternativeActionId).toBeNull();
      expect(
        dbEsc.tables.audit_logs.some((a) => a.event_type === "RECOVERY_ESCALATED_TO_OPERATOR"),
      ).toBe(true);
    } finally {
      fetchEscSpy.mockRestore();
    }

    const prevUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const prevSec = process.env.SUPABASE_SECRET_KEY;
    process.env.NEXT_PUBLIC_SUPABASE_URL = "https://mock.supabase.co";
    process.env.SUPABASE_SECRET_KEY = "sb_secret_mock";

    const db = createStatefulMockSupabase();
    db.rpcMock.mockResolvedValueOnce({
      data: [{ allowed: false, remaining: 0, retry_after_ms: 15_000 }],
      error: null,
    });
    mocks.createAdminSupabaseClient.mockReturnValue(db.client);

    try {
      const rl = await checkDistributedRateLimit("test-dist-key", 5, 60_000);
      expect(rl.allowed).toBe(false);
      expect(rl.distributed).toBe(true);
      expect(rl.retryAfterMs).toBe(15_000);
    } finally {
      if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_URL;
      else process.env.NEXT_PUBLIC_SUPABASE_URL = prevUrl;
      if (prevSec === undefined) delete process.env.SUPABASE_SECRET_KEY;
      else process.env.SUPABASE_SECRET_KEY = prevSec;
    }
  });

  it("preserves connected HTTPS services during Restore Baseline and runs Real Stress Test even in baseline /api/health mode", async () => {
    const ws = makeWorkspace();
    const realSvc = makeService({
      slug: "fixmycampus",
      name: "FixMyCampus",
      endpoint_url: "https://fixmycampus.example.com",
      status: "degraded",
      error_rate_pct: 5,
      metadata: {
        domain_verified: true,
        vercel_project_id: "prj_fx_1",
        persistent_fault: true,
      },
    });

    const dbReset = createStatefulMockSupabase({
      workspaces: [ws as unknown as Row],
      monitored_services: [realSvc as unknown as Row],
      incidents: [{ id: "inc-old", workspace_id: ws.id, status: "DETECTED" }],
      alerts: [{ id: "alt-old", workspace_id: ws.id, status: "open" }],
    });
    mocks.createAdminSupabaseClient.mockReturnValue(dbReset.client);
    mocks.getWorkspaceSession.mockResolvedValue({
      canOperate: true,
      user: { id: "op-admin" },
      member: {
        user_id: "op-admin",
        email: "op@sentinel.test",
        display_name: "Admin",
        role: "admin",
      },
      workspace: ws,
      supabase: dbReset.client,
    });

    const lookupSpy = vi
      .spyOn(dns, "lookup")
      .mockResolvedValue([{ address: "93.184.216.34", family: 4 }] as never);
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));

    try {
      // 1. Restore Baseline preserves FixMyCampus & Vercel config while clearing incidents/faults
      const resetRes = await resetPost(
        jsonReq("https://sentinel.test/api/telemetry/reset", "POST"),
      );
      expect(resetRes.status).toBe(200);
      const resetJson = (await resetRes.json()) as {
        ok: boolean;
        preservedServices: boolean;
        servicesCount: number;
      };
      expect(resetJson.ok).toBe(true);
      expect(resetJson.preservedServices).toBe(true);
      expect(resetJson.servicesCount).toBe(1);
      expect(dbReset.tables.monitored_services[0].slug).toBe("fixmycampus");
      expect(dbReset.tables.monitored_services[0].metadata).toMatchObject({
        domain_verified: true,
        vercel_project_id: "prj_fx_1",
      });
      expect(
        (dbReset.tables.monitored_services[0].metadata as Record<string, unknown>)
          .persistent_fault,
      ).toBeUndefined();
      expect(dbReset.tables.incidents).toHaveLength(0);
      expect(dbReset.tables.alerts).toHaveLength(0);

      // 2. Real Stress Test works cleanly when workspace contains only baseline /api/health services
      const baselineSvc = makeService({
        id: "base-gw",
        slug: "api-gateway",
        name: "API Gateway",
        tier: "edge",
        endpoint_url: "/api/health",
        telemetry_mode: "seed",
        cpu_pct: 34,
        memory_pct: 51,
        metadata: { runtime_telemetry: true },
      });
      const dbStress = createStatefulMockSupabase({
        workspaces: [ws as unknown as Row],
        monitored_services: [baselineSvc as unknown as Row],
      });
      mocks.getWorkspaceSession.mockResolvedValue({
        canOperate: true,
        user: { id: "op-admin" },
        member: {
          user_id: "op-admin",
          email: "op@sentinel.test",
          display_name: "Admin",
          role: "admin",
        },
        workspace: ws,
        supabase: dbStress.client,
      });

      const stressRes = await stressTestPost(
        jsonReq("http://localhost:3000/api/telemetry/stress-test", "POST", {
          preset: "light",
          autoInvestigateNow: false,
        }),
      );
      expect(stressRes.status).toBe(200);
      const stressJson = (await stressRes.json()) as {
        ok: boolean;
        summary: {
          targetServiceName: string;
          targetUrl: string;
          totalRequests: number;
          okRequests: number;
        };
      };
      expect(stressJson.ok).toBe(true);
      expect(stressJson.summary.targetServiceName).toBe("API Gateway");
      expect(stressJson.summary.targetUrl).toBe("http://localhost:3000/api/health");
      expect(stressJson.summary.totalRequests).toBe(45);
      expect(stressJson.summary.okRequests).toBe(45);
    } finally {
      fetchSpy.mockRestore();
      lookupSpy.mockRestore();
    }
  });
});
