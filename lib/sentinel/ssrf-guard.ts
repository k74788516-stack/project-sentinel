import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "169.254.169.254",
]);

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized.startsWith("::ffff:")) {
    return isPrivateOrReservedIp(normalized.slice(7));
  }

  if (net.isIPv4(normalized)) {
    const parts = normalized.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  if (net.isIPv6(normalized)) {
    if (normalized === "::" || normalized === "::1") return true;
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // ULA
    if (
      normalized.startsWith("fe8") ||
      normalized.startsWith("fe9") ||
      normalized.startsWith("fea") ||
      normalized.startsWith("feb")
    ) {
      return true; // link-local
    }
    return false;
  }

  return true;
}

export async function validateSafeExternalHttpsUrl(
  rawUrl: string,
  options?: { skipDnsLookup?: boolean },
): Promise<{ valid: true; url: URL } | { valid: false; reason: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: "Invalid URL format." };
  }

  if (parsed.protocol !== "https:") {
    return {
      valid: false,
      reason: "External endpoints must use HTTPS (https://).",
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      reason: "Credentials inside URLs are not permitted.",
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost")
  ) {
    return {
      valid: false,
      reason: `Hostname "${host}" is blocked by SSRF policy.`,
    };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return {
        valid: false,
        reason: "Private or reserved IP targets are blocked by SSRF policy.",
      };
    }
    return { valid: true, url: parsed };
  }

  if (!options?.skipDnsLookup) {
    try {
      const records = await dns.lookup(host, { all: true });
      if (!records.length) {
        return { valid: false, reason: `DNS resolution returned no addresses for ${host}.` };
      }
      for (const rec of records) {
        if (isPrivateOrReservedIp(rec.address)) {
          return {
            valid: false,
            reason: `Target "${host}" resolved to a restricted network IP and was blocked.`,
          };
        }
      }
    } catch {
      return {
        valid: false,
        reason: `Could not resolve hostname "${host}". Check the domain spelling.`,
      };
    }
  }

  return { valid: true, url: parsed };
}

export interface LiveProbeMeasurement {
  ok: boolean;
  httpStatus: number;
  latencyMs: number;
  errorMessage?: string;
}

export async function executeSafeHttpsProbe(
  targetUrl: string,
): Promise<LiveProbeMeasurement> {
  const checked = await validateSafeExternalHttpsUrl(targetUrl);
  if (!checked.valid) {
    return {
      ok: false,
      httpStatus: 400,
      latencyMs: 0,
      errorMessage: checked.reason,
    };
  }

  const started = Date.now();
  try {
    const res = await fetch(checked.url.toString(), {
      method: "GET",
      redirect: "follow",
      cache: "no-store",
      signal: AbortSignal.timeout(7000),
      headers: {
        "User-Agent": "ProjectSentinel-HealthProbe/1.0",
        Accept: "application/json, text/html;q=0.8, */*;q=0.5",
      },
    });
    const latencyMs = Math.max(4, Date.now() - started);
    // Cancel body stream immediately after headers so large HTML pages don't waste memory
    await res.body?.cancel().catch(() => {});

    const ok = res.status >= 200 && res.status < 400;
    return {
      ok,
      httpStatus: res.status,
      latencyMs,
      ...(ok ? {} : { errorMessage: `Endpoint returned HTTP ${res.status}` }),
    };
  } catch (err) {
    const latencyMs = Math.max(4, Date.now() - started);
    return {
      ok: false,
      httpStatus: 503,
      latencyMs,
      errorMessage: err instanceof Error ? err.message : "Probe request timed out or failed",
    };
  }
}
