-- Project Sentinel: Row Level Security (RLS) + Baseline Infrastructure Seed

CREATE OR REPLACE FUNCTION public.is_workspace_member(ws_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.workspace_members wm
    WHERE wm.workspace_id = ws_id
      AND wm.user_id = auth.uid()
  );
$$;

CREATE OR REPLACE FUNCTION public.can_operate_workspace(ws_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.workspace_members wm
    WHERE wm.workspace_id = ws_id
      AND wm.user_id = auth.uid()
      AND wm.role IN ('admin', 'sre', 'operator')
  );
$$;

-- Enable RLS across all workspace tables
ALTER TABLE public.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspace_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.monitored_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.service_dependencies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.metric_samples ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.log_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.remediation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.knowledge_base_entries ENABLE ROW LEVEL SECURITY;

-- Workspaces policies
DROP POLICY IF EXISTS workspaces_select ON public.workspaces;
CREATE POLICY workspaces_select ON public.workspaces FOR SELECT
  USING (public.is_workspace_member(id));

DROP POLICY IF EXISTS workspaces_update ON public.workspaces;
CREATE POLICY workspaces_update ON public.workspaces FOR UPDATE
  USING (public.can_operate_workspace(id))
  WITH CHECK (public.can_operate_workspace(id));

-- Workspace members policies
DROP POLICY IF EXISTS workspace_members_select ON public.workspace_members;
CREATE POLICY workspace_members_select ON public.workspace_members FOR SELECT
  USING (public.is_workspace_member(workspace_id));

-- Helper macro pattern for all workspace-scoped tables
DROP POLICY IF EXISTS monitored_services_select ON public.monitored_services;
CREATE POLICY monitored_services_select ON public.monitored_services FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS monitored_services_write ON public.monitored_services;
CREATE POLICY monitored_services_write ON public.monitored_services FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS service_dependencies_select ON public.service_dependencies;
CREATE POLICY service_dependencies_select ON public.service_dependencies FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS service_dependencies_write ON public.service_dependencies;
CREATE POLICY service_dependencies_write ON public.service_dependencies FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS metric_samples_select ON public.metric_samples;
CREATE POLICY metric_samples_select ON public.metric_samples FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS metric_samples_write ON public.metric_samples;
CREATE POLICY metric_samples_write ON public.metric_samples FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS log_entries_select ON public.log_entries;
CREATE POLICY log_entries_select ON public.log_entries FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS log_entries_write ON public.log_entries;
CREATE POLICY log_entries_write ON public.log_entries FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS alerts_select ON public.alerts;
CREATE POLICY alerts_select ON public.alerts FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS alerts_write ON public.alerts;
CREATE POLICY alerts_write ON public.alerts FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS incidents_select ON public.incidents;
CREATE POLICY incidents_select ON public.incidents FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS incidents_write ON public.incidents;
CREATE POLICY incidents_write ON public.incidents FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS incident_evidence_select ON public.incident_evidence;
CREATE POLICY incident_evidence_select ON public.incident_evidence FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS incident_evidence_write ON public.incident_evidence;
CREATE POLICY incident_evidence_write ON public.incident_evidence FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS remediation_runs_select ON public.remediation_runs;
CREATE POLICY remediation_runs_select ON public.remediation_runs FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS remediation_runs_write ON public.remediation_runs;
CREATE POLICY remediation_runs_write ON public.remediation_runs FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS approvals_select ON public.approvals;
CREATE POLICY approvals_select ON public.approvals FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS approvals_write ON public.approvals;
CREATE POLICY approvals_write ON public.approvals FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS audit_logs_select ON public.audit_logs;
CREATE POLICY audit_logs_select ON public.audit_logs FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS audit_logs_write ON public.audit_logs;
CREATE POLICY audit_logs_write ON public.audit_logs FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));

DROP POLICY IF EXISTS knowledge_base_entries_select ON public.knowledge_base_entries;
CREATE POLICY knowledge_base_entries_select ON public.knowledge_base_entries FOR SELECT USING (public.is_workspace_member(workspace_id));
DROP POLICY IF EXISTS knowledge_base_entries_write ON public.knowledge_base_entries;
CREATE POLICY knowledge_base_entries_write ON public.knowledge_base_entries FOR ALL USING (public.can_operate_workspace(workspace_id)) WITH CHECK (public.can_operate_workspace(workspace_id));
