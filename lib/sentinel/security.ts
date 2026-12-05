import crypto from "node:crypto";
import { NextResponse } from "next/server";

const SECRET_PATTERNS = [
  /(Bearer\s+)[A-Za-z0-9._\-]+/gi,
  /(sbp_)[A-Za-z0-9_\-]+/gi,
  /(sb_secret_)[A-Za-z0-9_\-]+/gi,
  /(ghp_|github_pat_)[A-Za-z0-9_\-]+/gi,
  /(glsa_)[A-Za-z0-9_\-]+/gi,
  /(vcp_)[A-Za-z0-9_\-]+/gi,
  /(pt_live_)[A-Za-z0-9_\-]+/gi,
  /(snt_live_)[A-Za-z0-9_\-]+/gi,
  /(AQ\.Ab8)[A-Za-z0-9._\-]+/gi,
  /(AIza)[A-Za-z0-9_\-]+/gi,
  /(password|secret|token|api_key|apikey)["']?\s*[:=]\s*["']?[^\s"',}]+/gi,
];

export function redactSensitiveText(input: string): string {
  let out = input;
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, "[REDACTED]");
  }
  return out;
}

export function redactObject(
  obj: Record<string, unknown>,
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (/(secret|token|password|api_?key|authorization)/i.test(k)) {
      clean[k] = "[REDACTED]";
    } else if (typeof v === "string") {
      clean[k] = redactSensitiveText(v);
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      clean[k] = redactObject(v as Record<string, unknown>);
    } else {
      clean[k] = v;
    }
  }
  return clean;
}

export function safeErrorResponse(
  status: number,
  message: string,
  code = "SENTINEL_ERROR",
) {
  return NextResponse.json(
    {
      error: redactSensitiveText(message),
      code,
    },
    { status },
  );
}

export function isValidUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
    value,
  );
}

export function verifyCronAuthorization(
  authorizationHeader: string | null | undefined,
  configuredSecret: string | undefined,
): { authorized: boolean; code: "OK" | "CRON_NOT_CONFIGURED" | "UNAUTHORIZED" } {
  const expected = configuredSecret?.trim();
  if (!expected) {
    return { authorized: false, code: "CRON_NOT_CONFIGURED" };
  }
  const rawHeader = authorizationHeader?.trim() ?? "";
  const presented = rawHeader.toLowerCase().startsWith("bearer ")
    ? rawHeader.slice(7).trim()
    : "";
  if (!presented) {
    return { authorized: false, code: "UNAUTHORIZED" };
  }
  const digestA = crypto.createHash("sha256").update(presented).digest();
  const digestB = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(digestA, digestB)
    ? { authorized: true, code: "OK" }
    : { authorized: false, code: "UNAUTHORIZED" };
}
