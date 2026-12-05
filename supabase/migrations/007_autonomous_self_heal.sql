-- Project Sentinel: 30-Second Autonomous Self-Heal Escalation Policy

ALTER TABLE public.workspaces
  ADD COLUMN IF NOT EXISTS autonomous_self_heal BOOLEAN NOT NULL DEFAULT TRUE;
