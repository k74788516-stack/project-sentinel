-- Project Sentinel: External Website Onboarding, Per-Workspace API Keys, and Webhook Support

ALTER TABLE public.monitored_services
  ADD COLUMN IF NOT EXISTS recovery_webhook_url TEXT,
  ADD COLUMN IF NOT EXISTS telemetry_mode TEXT NOT NULL DEFAULT 'seed'
    CHECK (telemetry_mode IN ('external_probe', 'external_push', 'hybrid', 'seed')),
  ADD COLUMN IF NOT EXISTS last_http_status INTEGER;

CREATE TABLE IF NOT EXISTS public.workspace_api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT 'Primary Ingestion Key',
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_workspace_api_keys_ws
  ON public.workspace_api_keys(workspace_id, revoked_at);

CREATE INDEX IF NOT EXISTS idx_workspace_api_keys_hash
  ON public.workspace_api_keys(key_hash);

ALTER TABLE public.workspace_api_keys ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS workspace_api_keys_select ON public.workspace_api_keys;
CREATE POLICY workspace_api_keys_select ON public.workspace_api_keys FOR SELECT
  USING (public.is_workspace_member(workspace_id));

DROP POLICY IF EXISTS workspace_api_keys_write ON public.workspace_api_keys;
CREATE POLICY workspace_api_keys_write ON public.workspace_api_keys FOR ALL
  USING (public.can_operate_workspace(workspace_id))
  WITH CHECK (public.can_operate_workspace(workspace_id));

REVOKE ALL ON public.workspace_api_keys FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.workspace_api_keys TO authenticated, service_role;
