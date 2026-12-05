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
5. **Interactive SRE Copilot (`POST /api/incidents/[id]/assistant`)**: Answers operator questions strictly from the active incident's verified logs, metrics, dependencies, and Knowledge Base context.
