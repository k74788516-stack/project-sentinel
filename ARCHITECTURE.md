# System Architecture — Project Sentinel

## Architectural Overview

Project Sentinel is designed as a serverless-compatible, multi-tenant Autonomous Operations platform built on Next.js App Router, Supabase PostgreSQL (Auth + RLS), and Google Gemini.

```mermaid
flowchart LR
  subgraph Client["Frontend Control Plane (Next.js + React + Recharts + ReactFlow)"]
    UI["Overview / Services / Incidents / Recovery / Observability / Evaluation"]
  end

  subgraph API["Next.js Server Route Handlers (Zod + Rate Limiting)"]
    Auth["/api/auth/session"]
    Ingest["/api/telemetry/* & /api/services/[id]/probe"]
    Investigate["/api/incidents/[id]/investigate & /assistant"]
    Remediate["/api/remediation/approve | execute | verify"]
    Eval["/api/evaluation & /api/dashboard"]
  end

  subgraph Core["Deterministic & AI Engines (lib/sentinel/*)"]
    Anomaly["Anomaly Engine\n(Rolling Stats + Thresholds)"]
    Correlate["Correlation Engine\n(Dependency Graph + Dedupe)"]
    Gemini["Gemini RCA Investigator\n(Strict Zod + Evidence Cross-Check)"]
    Allowlist["Allowlist & Idempotency Guard"]
    Verify["3-Sample Verification State Machine"]
  end

  subgraph Data["Cloud Persistence & External AI"]
    Supa[("Supabase PostgreSQL\n13 Tables + RLS")]
    GemAPI["Google Gemini API\n(Server-Only Key)"]
  end

  UI --> Auth & Ingest & Investigate & Remediate & Eval
  Ingest --> Anomaly --> Correlate --> Supa
  Investigate --> Gemini --> GemAPI
  Gemini --> Supa
  Remediate --> Allowlist --> Verify --> Supa
```

---

## Operational Data Flow

1. **Telemetry Collection**: Metrics and logs arrive via `POST /api/telemetry/metrics`, `POST /api/telemetry/logs`, live internal HTTP health probes (`POST /api/services/[id]/probe`), or controlled Chaos & Fault Injection (`POST /api/telemetry/fault-inject`).
2. **Deterministic Anomaly Detection**: `evaluateSampleAnomalies()` computes rolling mean and standard deviation across the prior 20 samples, verifies consecutive-sample persistence (rejecting transient single-blip noise unless critical), and assigns severity.
3. **Incident Correlation**: `correlateAndCreateIncident()` suppresses duplicate open alert fingerprints and maps anomalies across `service_dependencies` into unified incidents with linked metric, log, alert, and historical Knowledge Base evidence.
4. **AI Investigation**: `investigateIncidentWithGemini()` invokes Gemini server-side with bounded context, validates the response against `AIInvestigationOutputSchema`, verifies cited `evidence_id` values against persisted records, and falls back deterministically if the model is unavailable.
5. **Controlled Remediation & Verification**: Operators approve or reject proposed allowlisted actions (`approvals`). Execution enforces an atomic idempotency lock (`execution_status = 'pending' -> 'running'`). Verification runs 3 consecutive health/threshold measurements before resolving the incident and storing a postmortem in `knowledge_base_entries`.

---

## Cost & Scalability Considerations

- **Serverless-First**: Zero permanent in-memory worker daemons or background polling threads; all state transitions live in PostgreSQL.
- **Bounded AI Context**: Investigation prompts cap telemetry windows (top 8 metrics, 8 logs, 10 evidence records, 4 KB matches) to keep Gemini latency low and token spend predictable.
- **Scale Beyond Prototype**:
  - Partition `metric_samples` and `log_entries` by time (`pg_partman` or Timescale retention policies).
  - Route high-throughput OTLP telemetry through a queued ingestion worker (Upstash Kafka / SQS) batch-inserting into `metric_samples`.
  - Replace simulated controlled remediation adapters with signed webhook runners or Kubernetes operator CRDs behind the existing `ACTION_REGISTRY` policy gate.
