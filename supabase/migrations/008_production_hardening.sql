-- Project Sentinel: Production Hardening Migration (Strictly Additive & Safe)
-- 1. Allow NULL cpu_pct / memory_pct on external probe-only services without agent metrics
-- 2. Add distributed rate-limit storage & atomic PostgreSQL RPC for serverless instances

ALTER TABLE public.monitored_services
  ALTER COLUMN cpu_pct DROP NOT NULL,
  ALTER COLUMN memory_pct DROP NOT NULL;

ALTER TABLE public.metric_samples
  ALTER COLUMN cpu_pct DROP NOT NULL,
  ALTER COLUMN memory_pct DROP NOT NULL;

CREATE TABLE IF NOT EXISTS public.rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  window_start_ms BIGINT NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 1,
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_expires
  ON public.rate_limit_buckets(expires_at);

ALTER TABLE public.rate_limit_buckets ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.rate_limit_buckets FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.rate_limit_buckets TO service_role;

CREATE OR REPLACE FUNCTION public.consume_rate_limit(
  p_key TEXT,
  p_max_requests INTEGER,
  p_window_ms INTEGER
)
RETURNS TABLE(allowed BOOLEAN, remaining INTEGER, retry_after_ms INTEGER)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now_ms BIGINT := FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT;
  v_count INTEGER;
  v_win_start BIGINT;
BEGIN
  DELETE FROM public.rate_limit_buckets
  WHERE expires_at < NOW() - INTERVAL '1 hour';

  INSERT INTO public.rate_limit_buckets (bucket_key, window_start_ms, request_count, expires_at)
  VALUES (
    p_key,
    v_now_ms,
    1,
    clock_timestamp() + ((p_window_ms || ' milliseconds')::INTERVAL)
  )
  ON CONFLICT (bucket_key) DO UPDATE SET
    window_start_ms = CASE
      WHEN (v_now_ms - public.rate_limit_buckets.window_start_ms) >= p_window_ms
        THEN v_now_ms
      ELSE public.rate_limit_buckets.window_start_ms
    END,
    request_count = CASE
      WHEN (v_now_ms - public.rate_limit_buckets.window_start_ms) >= p_window_ms
        THEN 1
      ELSE public.rate_limit_buckets.request_count + 1
    END,
    expires_at = CASE
      WHEN (v_now_ms - public.rate_limit_buckets.window_start_ms) >= p_window_ms
        THEN clock_timestamp() + ((p_window_ms || ' milliseconds')::INTERVAL)
      ELSE public.rate_limit_buckets.expires_at
    END
  RETURNING public.rate_limit_buckets.request_count, public.rate_limit_buckets.window_start_ms
  INTO v_count, v_win_start;

  IF v_count <= p_max_requests THEN
    RETURN QUERY SELECT TRUE, GREATEST(0, p_max_requests - v_count), 0;
  ELSE
    RETURN QUERY SELECT FALSE, 0, GREATEST(1000, (v_win_start + p_window_ms - v_now_ms)::INTEGER);
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.consume_rate_limit(TEXT, INTEGER, INTEGER) FROM anon, authenticated;
GRANT EXECUTE ON FUNCTION public.consume_rate_limit(TEXT, INTEGER, INTEGER) TO service_role;
