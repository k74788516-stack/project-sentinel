-- Project Sentinel: Persist per-workspace Auto-Probe preference

ALTER TABLE public.workspaces
  ADD COLUMN IF NOT EXISTS auto_probe_enabled BOOLEAN NOT NULL DEFAULT FALSE;
