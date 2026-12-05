import { NextRequest, NextResponse } from "next/server";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { loadIncidentBundle } from "@/lib/sentinel/incident-loader";
import { sanitizeBundleForClient } from "@/lib/sentinel/cloud-control";
import { safeErrorResponse } from "@/lib/sentinel/security";

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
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

  return NextResponse.json(sanitizeBundleForClient(bundle));
}
