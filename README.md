# Project Sentinel — Autonomous Operations Intelligence

**TRIVORA 2026 Hackathon Submission**

Project Sentinel is an AI-powered autonomous Site Reliability Engineering (SRE) control plane built with **Next.js App Router**, **React**, **TypeScript**, **Supabase PostgreSQL (with Row Level Security)**, and **Google Gemini**. Instead of stopping at passive monitoring alerts, Sentinel executes an auditable, human-governed self-healing lifecycle:

**DETECT → CORRELATE → INVESTIGATE → APPROVE → RECOVER → VERIFY**

---

## Core Capabilities

1. **Service Fleet & Live Probing (`/services`, `POST /api/services/[id]/probe`)**:
   Tracks availability, p95 latency, CPU, memory, error rate, throughput, active release version, and replica counts across 7 interconnected microservices (`API Gateway`, `Authentication Service`, `Payment Service`, `Database Service`, `Background Worker`, `Notification Service`, `AI Inference Engine`).
2. **Deterministic Anomaly Detection (`lib/sentinel/anomaly-engine.ts`)**:
   Combines configurable SLO thresholds with rolling mean/standard-deviation z-score checks, consecutive-sample noise gating, and duplicate fingerprint suppression.
3. **Incident Correlation & Blast Radius Analysis (`lib/sentinel/correlation-engine.ts`)**:
   Groups related alerts across service dependency edges into unified incidents (`DETECTED → INVESTIGATING → AWAITING_APPROVAL → EXECUTING → VERIFYING → RESOLVED | FAILED`) with complete evidence linking.
4. **Gemini Evidence-Grounded Investigation (`lib/sentinel/ai-investigator.ts`)**:
   Produces structured JSON root-cause analyses strictly validated with Zod, cross-checked against actual database evidence IDs, and paired with an interactive SRE Operations Copilot (`POST /api/incidents/[id]/assistant`).
5. **Controlled Self-Healing & Multi-Sample Verification (`lib/sentinel/remediation-registry.ts`, `lib/sentinel/verification-engine.ts`)**:
   Enforces a strict server-side action allowlist (`restart_service`, `scale_worker`, `rollback_release`, `recycle_connection_pool`, `drain_unhealthy_node`), human operator authorization, atomic idempotency locks, and 3-sample consecutive recovery verification before resolving incidents and recording postmortems to the Knowledge Base.
6. **Chaos & Fault Injection + Live Evaluation (`POST /api/telemetry/fault-inject`, `GET /api/evaluation`)**:
   Reproducible failure scenarios (including persistent release regression verification failures) and live Precision/Recall/F1 benchmarking on labeled datasets.

---

## Local Setup

1. **Install dependencies**:
   ```bash
   npm install
   ```
2. **Configure environment variables**:
   Copy `.env.example` to `.env.local` and supply your Supabase, Gemini, and operator configuration values.
3. **Apply Supabase migrations**:
   Run the SQL files in `supabase/migrations/` in order (`001_sentinel_schema.sql`, `002_rls_and_seed.sql`, `003_seed_functions.sql`, `004_grants.sql`) against your PostgreSQL instance.
4. **Run verification & start dev server**:
   ```bash
   npm run typecheck
   npm run lint
   npm test
   npm run dev
   ```

---

## Documentation Index

- [ARCHITECTURE.md](./ARCHITECTURE.md) — System design, data flow, and scalability architecture
- [DATABASE_SCHEMA.md](./DATABASE_SCHEMA.md) — Normalized schema, indexes, and RLS policies
- [AI_IMPLEMENTATION.md](./AI_IMPLEMENTATION.md) — Gemini structured outputs, evidence grounding, and fallbacks
- [SECURITY.md](./SECURITY.md) — Threat model, allowlists, auth, and secret handling
- [DEPLOYMENT.md](./DEPLOYMENT.md) — GitHub, Vercel, and Supabase cloud deployment guide
- [EVALUATION.md](./EVALUATION.md) — Anomaly confusion matrix and AI quality methodology
- [DEMO_GUIDE.md](./DEMO_GUIDE.md) — Step-by-step live walkthrough & verification steps
