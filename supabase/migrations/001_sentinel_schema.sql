-- Project Sentinel: Core Relational Schema (PostgreSQL / Supabase)
-- Includes 12 core entities + knowledge base + indexes + updated_at triggers

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Trigger function to automatically maintain updated_at columns
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- 1. workspaces
CREATE TABLE IF NOT EXISTS public.workspaces (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging')),
  cpu_warning_threshold INTEGER NOT NULL DEFAULT 80 CHECK (cpu_warning_threshold BETWEEN 1 AND 100),
  memory_warning_threshold INTEGER NOT NULL DEFAULT 85 CHECK (memory_warning_threshold BETWEEN 1 AND 100),
  latency_warning_threshold_ms INTEGER NOT NULL DEFAULT 150 CHECK (latency_warning_threshold_ms BETWEEN 10 AND 10000),
  error_rate_warning_threshold NUMERIC(5,2) NOT NULL DEFAULT 1.00 CHECK (error_rate_warning_threshold >= 0 AND error_rate_warning_threshold <= 100),
  auto_investigate BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. workspace_members
CREATE TABLE IF NOT EXISTS public.workspace_members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  user_id UUID NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'sre' CHECK (role IN ('admin', 'sre', 'operator', 'viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (workspace_id, user_id)
);

-- 3. monitored_services
CREATE TABLE IF NOT EXISTS public.monitored_services (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  tier TEXT NOT NULL DEFAULT 'core',
  endpoint_url TEXT,
  status TEXT NOT NULL DEFAULT 'healthy' CHECK (status IN ('healthy', 'degraded', 'unhealthy', 'recovering')),
  availability NUMERIC(5,2) NOT NULL DEFAULT 99.95,
  latency_ms NUMERIC(10,2) NOT NULL DEFAULT 25.00,
  cpu_pct NUMERIC(5,2) NOT NULL DEFAULT 30.00,
  memory_pct NUMERIC(5,2) NOT NULL DEFAULT 45.00,
  error_rate_pct NUMERIC(6,3) NOT NULL DEFAULT 0.020,
  throughput_rps NUMERIC(10,2) NOT NULL DEFAULT 240.00,
  replica_count INTEGER NOT NULL DEFAULT 2 CHECK (replica_count >= 0),
  active_version TEXT NOT NULL DEFAULT 'v2.4.1',
  previous_stable_version TEXT NOT NULL DEFAULT 'v2.4.0',
  last_checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (workspace_id, slug)
);

-- 4. service_dependencies
CREATE TABLE IF NOT EXISTS public.service_dependencies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  source_service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  target_service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  dependency_type TEXT NOT NULL DEFAULT 'sync_http' CHECK (dependency_type IN ('sync_http', 'async_queue', 'database', 'auth', 'inference')),
  criticality TEXT NOT NULL DEFAULT 'high' CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (workspace_id, source_service_id, target_service_id)
);

-- 5. metric_samples
CREATE TABLE IF NOT EXISTS public.metric_samples (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  latency_ms NUMERIC(10,2) NOT NULL,
  cpu_pct NUMERIC(5,2) NOT NULL,
  memory_pct NUMERIC(5,2) NOT NULL,
  error_rate_pct NUMERIC(6,3) NOT NULL,
  throughput_rps NUMERIC(10,2) NOT NULL DEFAULT 100.00,
  is_anomalous BOOLEAN NOT NULL DEFAULT FALSE,
  anomaly_score NUMERIC(8,3) NOT NULL DEFAULT 0.000,
  source TEXT NOT NULL DEFAULT 'telemetry_api' CHECK (source IN ('probe', 'telemetry_api', 'fault_injection', 'verification', 'baseline_seed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. incidents (created before log_entries / alerts so FK references succeed cleanly)
CREATE TABLE IF NOT EXISTS public.incidents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  incident_code TEXT NOT NULL,
  service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL DEFAULT 'DETECTED' CHECK (status IN ('DETECTED', 'INVESTIGATING', 'AWAITING_APPROVAL', 'EXECUTING', 'VERIFYING', 'RESOLVED', 'FAILED')),
  assigned_to TEXT NOT NULL DEFAULT 'Sentinel SRE',
  summary TEXT NOT NULL,
  ai_root_cause TEXT,
  ai_confidence NUMERIC(4,3),
  ai_alternative_causes JSONB NOT NULL DEFAULT '[]'::jsonb,
  ai_verification_plan JSONB NOT NULL DEFAULT '[]'::jsonb,
  ai_raw_report JSONB,
  ai_model TEXT,
  ai_status TEXT NOT NULL DEFAULT 'pending' CHECK (ai_status IN ('pending', 'completed', 'fallback', 'failed')),
  resolution_summary TEXT,
  mttr_seconds INTEGER,
  detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (workspace_id, incident_code)
);

-- 6. log_entries
CREATE TABLE IF NOT EXISTS public.log_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  incident_id UUID REFERENCES public.incidents(id) ON DELETE SET NULL,
  level TEXT NOT NULL CHECK (level IN ('DEBUG', 'INFO', 'WARN', 'ERROR', 'CRITICAL')),
  message TEXT NOT NULL,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  logged_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. alerts
CREATE TABLE IF NOT EXISTS public.alerts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  incident_id UUID REFERENCES public.incidents(id) ON DELETE SET NULL,
  fingerprint TEXT NOT NULL,
  metric_name TEXT NOT NULL,
  observed_value NUMERIC(10,3) NOT NULL,
  threshold_value NUMERIC(10,3) NOT NULL,
  baseline_mean NUMERIC(10,3) NOT NULL DEFAULT 0,
  z_score NUMERIC(8,3) NOT NULL DEFAULT 0,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'suppressed')),
  title TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  triggered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. incident_evidence
CREATE TABLE IF NOT EXISTS public.incident_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
  evidence_type TEXT NOT NULL CHECK (evidence_type IN ('metric', 'log', 'alert', 'dependency', 'historical_kb', 'probe')),
  reference_id TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. remediation_runs
CREATE TABLE IF NOT EXISTS public.remediation_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
  service_id UUID NOT NULL REFERENCES public.monitored_services(id) ON DELETE CASCADE,
  action_id TEXT NOT NULL CHECK (action_id IN ('restart_service', 'scale_worker', 'rollback_release', 'recycle_connection_pool', 'drain_unhealthy_node')),
  reason TEXT NOT NULL,
  expected_result TEXT NOT NULL,
  risk_level TEXT NOT NULL DEFAULT 'moderate' CHECK (risk_level IN ('low', 'moderate', 'high')),
  idempotency_key TEXT NOT NULL UNIQUE,
  approval_status TEXT NOT NULL DEFAULT 'pending' CHECK (approval_status IN ('pending', 'approved', 'rejected')),
  execution_status TEXT NOT NULL DEFAULT 'pending' CHECK (execution_status IN ('pending', 'running', 'succeeded', 'failed')),
  verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verifying', 'passed', 'failed')),
  before_metrics JSONB,
  after_metrics JSONB,
  verification_checks JSONB NOT NULL DEFAULT '[]'::jsonb,
  verification_summary TEXT,
  created_by TEXT NOT NULL DEFAULT 'Sentinel AI Investigator',
  executed_at TIMESTAMPTZ,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. approvals
CREATE TABLE IF NOT EXISTS public.approvals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  remediation_run_id UUID NOT NULL REFERENCES public.remediation_runs(id) ON DELETE CASCADE,
  incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
  decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
  operator_user_id UUID NOT NULL,
  operator_name TEXT NOT NULL,
  operator_email TEXT NOT NULL,
  comment TEXT,
  decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 12. audit_logs
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  incident_id UUID REFERENCES public.incidents(id) ON DELETE SET NULL,
  remediation_run_id UUID REFERENCES public.remediation_runs(id) ON DELETE SET NULL,
  actor_id UUID,
  actor_name TEXT NOT NULL,
  event_type TEXT NOT NULL,
  summary TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 13. knowledge_base_entries (Operational Knowledge Base)
CREATE TABLE IF NOT EXISTS public.knowledge_base_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  incident_id UUID REFERENCES public.incidents(id) ON DELETE SET NULL,
  service_name TEXT NOT NULL,
  problem_pattern TEXT NOT NULL,
  root_cause TEXT NOT NULL,
  remediation_action TEXT NOT NULL,
  verification_outcome TEXT NOT NULL,
  resolution_seconds INTEGER NOT NULL DEFAULT 180,
  evidence_tags JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for scalable queries & time-series lookups
CREATE INDEX IF NOT EXISTS idx_workspace_members_user ON public.workspace_members(user_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_monitored_services_ws ON public.monitored_services(workspace_id, status);
CREATE INDEX IF NOT EXISTS idx_metric_samples_ws_svc_time ON public.metric_samples(workspace_id, service_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_metric_samples_ws_time ON public.metric_samples(workspace_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_log_entries_ws_time ON public.log_entries(workspace_id, logged_at DESC);
CREATE INDEX IF NOT EXISTS idx_log_entries_incident ON public.log_entries(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_ws_status ON public.alerts(workspace_id, status, triggered_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON public.alerts(workspace_id, fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_incidents_ws_status ON public.incidents(workspace_id, status, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_incident_evidence_inc ON public.incident_evidence(incident_id);
CREATE INDEX IF NOT EXISTS idx_remediation_runs_inc ON public.remediation_runs(incident_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_run ON public.approvals(remediation_run_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ws_time ON public.audit_logs(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_kb_ws_svc ON public.knowledge_base_entries(workspace_id, service_name, created_at DESC);

-- Triggers for updated_at
DROP TRIGGER IF EXISTS trg_workspaces_updated_at ON public.workspaces;
CREATE TRIGGER trg_workspaces_updated_at BEFORE UPDATE ON public.workspaces FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_workspace_members_updated_at ON public.workspace_members;
CREATE TRIGGER trg_workspace_members_updated_at BEFORE UPDATE ON public.workspace_members FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_monitored_services_updated_at ON public.monitored_services;
CREATE TRIGGER trg_monitored_services_updated_at BEFORE UPDATE ON public.monitored_services FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_incidents_updated_at ON public.incidents;
CREATE TRIGGER trg_incidents_updated_at BEFORE UPDATE ON public.incidents FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_alerts_updated_at ON public.alerts;
CREATE TRIGGER trg_alerts_updated_at BEFORE UPDATE ON public.alerts FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_remediation_runs_updated_at ON public.remediation_runs;
CREATE TRIGGER trg_remediation_runs_updated_at BEFORE UPDATE ON public.remediation_runs FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
