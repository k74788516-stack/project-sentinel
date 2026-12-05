# Security & Reliability Architecture — Project Sentinel

## Core Safeguards

1. **Server-Side Secret Isolation**:
   - Browser code receives only `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`.
   - `SUPABASE_SECRET_KEY`, `GEMINI_API_KEY`, `SENTINEL_INGEST_TOKEN`, and `SENTINEL_OPERATOR_PASSWORD` are strictly server-only environment variables.
2. **Authentication & Row Level Security**:
   - Sessions are established via Supabase Auth SSR HTTP-only cookies (`@supabase/ssr`).
   - All workspace tables enforce PostgreSQL Row Level Security (`is_workspace_member`, `can_operate_workspace`).
   - Anonymous (`anon`) database privileges are explicitly revoked.
3. **Strict Remediation Allowlist Policy Engine**:
   - AI recommendations are validated against `ACTION_REGISTRY` (`restart_service`, `scale_worker`, `rollback_release`, `recycle_connection_pool`, `drain_unhealthy_node`) and target service eligibility (`validateActionAllowlist`).
   - Arbitrary shell commands, OS execution, or unallowlisted actions are rejected with HTTP `400/403`.
4. **Human Approval & Atomic Idempotency**:
   - Remediation execution requires `approval_status === 'approved'`, recorded with operator UUID, email, timestamp, and optional justification in `approvals`.
   - Atomic SQL conditional update (`WHERE execution_status = 'pending'`) prevents duplicate or concurrent remediation execution.
5. **Input Validation, Rate Limiting, & Redaction**:
   - All API route handlers validate request bodies via Zod schemas.
   - Sliding-window rate limiting guards auth, AI investigation, telemetry ingest, probing, and remediation endpoints.
   - `redactSensitiveText()` strips API keys, Bearer tokens, and secrets from ingested logs and error payloads.
   - Security HTTP headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `Permissions-Policy`) are enforced globally via `next.config.mjs`.
6. **SSRF Prevention**:
   - Live HTTP health probes (`POST /api/services/[id]/probe`) only probe relative `/api/health` paths on the verified application origin, preventing arbitrary URL fetching.
