# Cloud Deployment Guide — Project Sentinel

## Production Cloud Topology

```
GitHub Repository ──► Vercel (Next.js App + Server Routes) ──► Supabase PostgreSQL (Auth + RLS)
                                      │
                                      └──► Google Gemini API (Server-Side RCA & Copilot)
```

---

## Step 1: Supabase Database Provisioning

1. Create or select a Supabase project.
2. Apply migrations in `supabase/migrations/` sequentially:
   - `001_sentinel_schema.sql`
   - `002_rls_and_seed.sql`
   - `003_seed_functions.sql`
   - `004_grants.sql`
3. Create an initial operator user in Supabase Auth (or use `/api/auth/session` `signup`), attach them to the `platform-ops` workspace in `workspace_members` with `role = 'admin'`, and invoke `SELECT public.seed_workspace_baseline(<workspace_id>, <display_name>);`.

## Step 2: Vercel Environment Variables

Configure these environment variables in your Vercel Project Settings (Production & Preview):

| Variable | Visibility | Purpose |
|---|---|---|
| `NEXT_PUBLIC_SUPABASE_URL` | Public | Supabase project URL |
| `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` | Public | Browser-safe RLS publishable key |
| `SUPABASE_SECRET_KEY` | Secret (Server-Only) | Workspace onboarding & machine telemetry ingest |
| `GEMINI_API_KEY` | Secret (Server-Only) | Gemini AI investigation & copilot |
| `GEMINI_MODEL` | Server | Primary model (`gemini-3.5-flash-lite`) |
| `ADAPTION_API_KEY` | Secret (Server-Only) | Adaption Labs cross-model AI Judge (`api.prod.adaptionlabs.ai`) |
| `ADAPTION_MODEL` | Server | Default judge model (`qwen3.8-27b`) |
| `SENTINEL_INGEST_TOKEN` | Secret (Server-Only) | Machine-to-machine `x-sentinel-ingest-token` header |
| `SENTINEL_OPERATOR_EMAIL` | Secret (Server-Only) | Provisioned Lead SRE SSO operator email |
| `SENTINEL_OPERATOR_PASSWORD` | Secret (Server-Only) | Provisioned Lead SRE SSO password |

## Step 3: Post-Deploy Verification

1. Verify `GET https://<your-domain>/api/health` returns `200 OK` with `checks.database.connected: true` and `checks.ai_provider.configured: true`.
2. Sign in via the Control Plane UI and run an end-to-end **Fault Inject → AI Investigate → Approve → Execute → Verify** cycle.
