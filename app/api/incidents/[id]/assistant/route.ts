import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { loadIncidentBundle } from "@/lib/sentinel/incident-loader";
import { askIncidentAssistant } from "@/lib/sentinel/ai-investigator";
import { ADAPTION_ALLOWED_MODELS } from "@/lib/sentinel/adaption-evaluator";
import { checkDistributedRateLimit } from "@/lib/sentinel/rate-limit";
import { safeErrorResponse } from "@/lib/sentinel/security";

export const maxDuration = 60;

const AssistantQuestionSchema = z.object({
  question: z.string().trim().min(2).max(600),
  model: z.enum(ADAPTION_ALLOWED_MODELS).optional(),
});

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }

  const rl = await checkDistributedRateLimit(`assistant:${session.user.id}`, 30, 60_000);
  if (!rl.allowed) {
    return safeErrorResponse(429, "Assistant rate limit exceeded.", "RATE_LIMITED");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = AssistantQuestionSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(400, "Provide a valid question (2–600 characters).", "VALIDATION_ERROR");
  }

  const { id } = await context.params;
  const bundle = await loadIncidentBundle(
    session.supabase,
    session.workspace.id,
    id,
  );

  if (!bundle) {
    return safeErrorResponse(404, "Incident not found.", "NOT_FOUND");
  }

  const dependencies = bundle.affectedServices
    .filter((a) => a.relationship !== "primary_affected")
    .map((a) => `${a.service.name} (${a.relationship})`);

  const reply = await askIncidentAssistant({
    question: parsed.data.question,
    preferredModel: parsed.data.model,
    ctx: {
      incidentCode: bundle.incident.incident_code,
      incidentTitle: bundle.incident.title,
      incidentSummary: bundle.incident.summary,
      severity: bundle.incident.severity,
      service: bundle.service,
      dependencies,
      metrics: [...bundle.metrics].reverse(),
      logs: bundle.logs,
      evidence: bundle.evidence,
      historicalKb: bundle.historicalKb,
    },
  });

  return NextResponse.json({
    ok: true,
    incidentCode: bundle.incident.incident_code,
    answer: reply.answer,
    model: reply.model,
    status: reply.status,
  });
}
