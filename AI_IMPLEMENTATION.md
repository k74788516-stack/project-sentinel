# AI Implementation — Project Sentinel

## Model Selection & Server-Side Integration

Project Sentinel integrates Google Gemini exclusively inside server-side Next.js modules (`lib/sentinel/ai-investigator.ts`), using `process.env.GEMINI_API_KEY`. The browser never receives or sends AI credentials.

- **Primary Model**: `gemini-3.5-flash-lite` (configured via `GEMINI_MODEL`, with ordered fallbacks `gemini-3.1-flash-lite` and `gemini-3.8-flash`).
- **Response Format**: Enforced JSON mode (`responseMimeType: "application/json"`, `temperature: 0.15`) with an 18-second `AbortController` timeout.

---

## Grounded Evidence Protocol

1. **Bounded Telemetry Payload**: Before calling Gemini, `investigateIncidentWithGemini()` serializes:
   - Incident metadata and current affected service snapshot
   - Up to 8 recent `metric_samples` (with their UUID `evidence_id`)
   - Up to 8 recent redacted `log_entries` (with their UUID `evidence_id`)
   - Up to 10 `incident_evidence` items
   - Direct upstream/downstream `service_dependencies`
   - Up to 4 relevant postmortems from `knowledge_base_entries`
2. **Strict Schema Validation**: Every model response is parsed through `AIInvestigationOutputSchema` (Zod), verifying:
   - `incident_summary`, `likely_root_cause`, `confidence` (`0..1`)
   - `supporting_evidence[]` with `evidence_type`, `evidence_id`, and `explanation`
   - `recommended_action.action_id` constrained strictly to `RemediationActionIdSchema`
   - `verification_plan[]`
3. **Citation Verification**: Cited `evidence_id` values are cross-checked against the actual UUIDs/codes supplied in the prompt. If a model cites an unknown ID, unverified entries are filtered out, primary verified evidence is re-attached, and `confidence` is capped (`<= 0.55`) with an explicit `uncertainty_note`.
4. **Graceful Deterministic Fallback**: If the Gemini API fails or returns malformed output, `buildFallbackInvestigation()` produces a deterministic diagnosis clearly labeled `ai_status: "fallback"` and `model: "deterministic-fallback-v1"`, keeping monitoring and recovery operational without misrepresenting fallback output as LLM output.
5. **Interactive SRE Copilot (`POST /api/incidents/[id]/assistant`)**: Powered by **Adaption Labs Responses API** (`gemma-4-26b-a4b-it` default, switchable to `deepseek-v4-flash`, `qwen3.8-27b`, or `glm-5.3-flash`), answering operator questions strictly from the active incident's verified logs, metrics, dependencies, and Knowledge Base context.

---

## Cross-Model AI Quality Judge (Adaption Labs API)

To fulfill responsible AI governance and eliminate self-evaluation bias ("LLM grading itself"), Project Sentinel pairs Google Gemini RCA with an **independent Adaption Labs evaluator** (`lib/sentinel/adaption-evaluator.ts`, using `process.env.ADAPTION_API_KEY`):

- **Endpoint**: `POST https://api.prod.adaptionlabs.ai/api/v1/responses` (server-side only; `pt_live_...` token is never exposed to the browser and is explicitly scrubbed from error logs).
- **Independent Judge Models**: `qwen3.8-27b` primary with ordered fallbacks (`deepseek-v4-flash`, `gemma-4-26b-a4b-it`, `glm-5.3-flash`), switchable directly in the **AI Evaluation** tab.
- **Persisted Audit Output**: Stores Adaption's `PASS`/`WARN`/`FAIL` verdict, `0–100` rubric scores (`grounding_score`, `reasoning_score`, `action_safety_score`, `clarity_score`), `hallucination_risk`, critique, and safer action suggestion inside `incidents.ai_raw_report.adaption_evaluation` + `audit_logs` (`ADAPTION_EVALUATION_COMPLETED`), and supports **Adaptive Data JSONL** export for continuous model alignment.
