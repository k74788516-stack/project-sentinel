# Database Schema & Row Level Security — Project Sentinel

Database migrations live in `supabase/migrations/`:
- `001_sentinel_schema.sql` — Tables, foreign keys, constraints, indexes, and `updated_at` triggers
- `002_rls_and_seed.sql` — Row Level Security helper functions and per-table policies
- `003_seed_functions.sql` — Idempotent `seed_workspace_baseline(workspace_id, operator_name)` RPC
- `004_grants.sql` — Least-privilege role grants (`authenticated` + `service_role`, zero `anon` table access)

---

## Entity Relationship Summary

| Table | Purpose | Key Constraints & Indexes |
|---|---|---|
| `workspaces` | Tenant workspace & SLO thresholds | Unique `slug`, `environment IN ('production','staging')`, positive threshold bounds |
| `workspace_members` | Maps Supabase Auth users to workspace roles | Unique `(workspace_id, user_id)`, `role IN ('admin','sre','operator','viewer')` |
| `monitored_services` | Tracked microservice fleet & live metrics | Unique `(workspace_id, slug)`, `status IN ('healthy','degraded','unhealthy','recovering')` |
| `service_dependencies` | Directed dependency edges across services | Unique `(workspace_id, source_service_id, target_service_id)` |
| `metric_samples` | Time-series operational telemetry | Indexed `(workspace_id, service_id, recorded_at DESC)` |
| `log_entries` | Structured service logs & trace IDs | Indexed `(workspace_id, logged_at DESC)` and `(incident_id)` |
| `alerts` | Threshold/z-score alerts with deduplication | Indexed `(workspace_id, fingerprint, status)` |
| `incidents` | Correlated incident lifecycle records | Unique `(workspace_id, incident_code)`, 7-state lifecycle check |
| `incident_evidence` | Verifiable telemetry/log/KB citations | FK `incident_id`, `evidence_type` check |
| `remediation_runs` | Allowlisted recovery plans & outcomes | Unique `idempotency_key`, strict `action_id` check |
| `approvals` | Immutable operator sign-off records | Records `operator_user_id`, email, decision, timestamp |
| `audit_logs` | Chronological operations & security ledger | Indexed `(workspace_id, created_at DESC)` |
| `knowledge_base_entries` | Historical verified postmortem repository | Indexed `(workspace_id, service_name, created_at DESC)` |

---

## Row Level Security (RLS)

All 13 tables enforce `ENABLE ROW LEVEL SECURITY`. Access is evaluated via `SECURITY DEFINER` helpers:
- `public.is_workspace_member(ws_id)`: permits `SELECT` only when `auth.uid()` belongs to `workspace_members` for `ws_id`.
- `public.can_operate_workspace(ws_id)`: permits mutations only when the member's role is `admin`, `sre`, or `operator`.
- `anon` role is explicitly revoked from all tables in `public`.
