import { createAdminSupabaseClient } from "@/lib/supabase/server";

interface RateBucket {
  timestamps: number[];
}

const buckets = new Map<string, RateBucket>();

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
  distributed?: boolean;
}

/**
 * In-memory sliding-window rate limiter used for unit tests and local fallback
 * when PostgreSQL admin credentials are unavailable.
 */
export function checkRateLimit(
  key: string,
  maxRequests = 60,
  windowMs = 60_000,
): RateLimitResult {
  const now = Date.now();
  const cutoff = now - windowMs;

  if (buckets.size > 2000) {
    for (const [k, b] of buckets.entries()) {
      if (b.timestamps.every((t) => t < cutoff)) {
        buckets.delete(k);
      }
    }
  }

  const bucket = buckets.get(key) ?? { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((t) => t >= cutoff);

  if (bucket.timestamps.length >= maxRequests) {
    const oldest = bucket.timestamps[0] ?? now;
    return {
      allowed: false,
      remaining: 0,
      retryAfterMs: Math.max(1000, oldest + windowMs - now),
      distributed: false,
    };
  }

  bucket.timestamps.push(now);
  buckets.set(key, bucket);

  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - bucket.timestamps.length),
    retryAfterMs: 0,
    distributed: false,
  };
}

/**
 * Distributed serverless rate limiter backed by PostgreSQL (`public.consume_rate_limit` RPC).
 * Synchronizes request budgets across concurrent Vercel Serverless instances and safely falls
 * back to per-process in-memory sliding window if database RPC is unavailable (e.g. unit tests).
 */
export async function checkDistributedRateLimit(
  key: string,
  maxRequests = 60,
  windowMs = 60_000,
): Promise<RateLimitResult> {
  if (!process.env.NEXT_PUBLIC_SUPABASE_URL || !process.env.SUPABASE_SECRET_KEY) {
    return checkRateLimit(key, maxRequests, windowMs);
  }

  try {
    const admin = createAdminSupabaseClient();
    const { data, error } = await admin.rpc("consume_rate_limit", {
      p_key: key,
      p_max_requests: maxRequests,
      p_window_ms: windowMs,
    });

    const row = Array.isArray(data) ? data[0] : data;
    if (!error && row && typeof row.allowed === "boolean") {
      return {
        allowed: row.allowed,
        remaining: Number(row.remaining ?? 0),
        retryAfterMs: Number(row.retry_after_ms ?? 0),
        distributed: true,
      };
    }
  } catch {
    // Graceful fallback if DB connection temporarily fails
  }

  return checkRateLimit(key, maxRequests, windowMs);
}
