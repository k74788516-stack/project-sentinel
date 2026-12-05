-- Project Sentinel: Idempotent Workspace Seeding & Reset Function

CREATE OR REPLACE FUNCTION public.seed_workspace_baseline(
  p_workspace_id UUID,
  p_operator_name TEXT DEFAULT 'Sentinel SRE'
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_gw UUID;
  v_auth UUID;
  v_pay UUID;
  v_db UUID;
  v_worker UUID;
  v_notif UUID;
  v_ai UUID;
  v_inc_active UUID;
  v_inc_res1 UUID;
  v_inc_res2 UUID;
  v_inc_res3 UUID;
  v_alert1 UUID;
  v_metric1 UUID;
  v_log1 UUID;
  v_run1 UUID;
  v_i INTEGER;
  v_ts TIMESTAMPTZ;
BEGIN
  -- Clear existing operational telemetry for clean baseline restore
  DELETE FROM public.audit_logs WHERE workspace_id = p_workspace_id;
  DELETE FROM public.approvals WHERE workspace_id = p_workspace_id;
  DELETE FROM public.remediation_runs WHERE workspace_id = p_workspace_id;
  DELETE FROM public.incident_evidence WHERE workspace_id = p_workspace_id;
  DELETE FROM public.alerts WHERE workspace_id = p_workspace_id;
  DELETE FROM public.log_entries WHERE workspace_id = p_workspace_id;
  DELETE FROM public.metric_samples WHERE workspace_id = p_workspace_id;
  DELETE FROM public.incidents WHERE workspace_id = p_workspace_id;
  DELETE FROM public.knowledge_base_entries WHERE workspace_id = p_workspace_id;
  DELETE FROM public.service_dependencies WHERE workspace_id = p_workspace_id;
  DELETE FROM public.monitored_services WHERE workspace_id = p_workspace_id;

  -- Insert 7 core enterprise microservices
  INSERT INTO public.monitored_services (
    workspace_id, slug, name, tier, endpoint_url, status, availability,
    latency_ms, cpu_pct, memory_pct, error_rate_pct, throughput_rps,
    replica_count, active_version, previous_stable_version, last_checked_at, metadata
  ) VALUES
    (p_workspace_id, 'api-gateway', 'API Gateway', 'edge', '/api/health', 'healthy', 99.96, 28.4, 34.0, 51.0, 0.040, 840.0, 3, 'v3.2.1', 'v3.2.0', NOW(), '{"region":"ap-south-1","runtime":"edge-node"}'::jsonb),
    (p_workspace_id, 'auth-service', 'Authentication Service', 'security', '/api/health?service=auth', 'healthy', 99.99, 19.2, 24.0, 42.0, 0.010, 410.0, 3, 'v2.8.4', 'v2.8.3', NOW(), '{"region":"ap-south-1","runtime":"node-22"}'::jsonb),
    (p_workspace_id, 'payment-service', 'Payment Service', 'core', '/api/health?service=payment', 'healthy', 99.94, 46.5, 41.0, 57.0, 0.030, 195.0, 3, 'v4.1.0', 'v4.0.9', NOW(), '{"region":"ap-south-1","runtime":"go-1.24"}'::jsonb),
    (p_workspace_id, 'database-service', 'Database Service', 'data', '/api/health?service=database', 'degraded', 99.42, 168.0, 79.0, 82.0, 1.450, 620.0, 2, 'v17.6.1', 'v17.6.0', NOW(), '{"region":"ap-south-1","pool_max":120,"pool_active":114}'::jsonb),
    (p_workspace_id, 'background-worker', 'Background Worker', 'compute', '/api/health?service=worker', 'healthy', 99.91, 52.0, 44.0, 59.0, 0.050, 310.0, 4, 'v2.5.2', 'v2.5.1', NOW(), '{"region":"ap-south-1","queue_depth":18}'::jsonb),
    (p_workspace_id, 'notification-service', 'Notification Service', 'messaging', '/api/health?service=notifications', 'healthy', 99.97, 31.8, 22.0, 38.0, 0.020, 145.0, 2, 'v1.9.3', 'v1.9.2', NOW(), '{"region":"ap-south-1","channels":["email","webhook"]}'::jsonb),
    (p_workspace_id, 'ai-inference-engine', 'AI Inference Engine', 'intelligence', '/api/health?service=ai', 'healthy', 99.95, 84.0, 39.0, 49.0, 0.010, 48.0, 2, 'v1.4.0', 'v1.3.8', NOW(), '{"region":"ap-south-1","provider":"gemini"}'::jsonb);

  SELECT id INTO v_gw FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'api-gateway';
  SELECT id INTO v_auth FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'auth-service';
  SELECT id INTO v_pay FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'payment-service';
  SELECT id INTO v_db FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'database-service';
  SELECT id INTO v_worker FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'background-worker';
  SELECT id INTO v_notif FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'notification-service';
  SELECT id INTO v_ai FROM public.monitored_services WHERE workspace_id = p_workspace_id AND slug = 'ai-inference-engine';

  -- Service dependency graph
  INSERT INTO public.service_dependencies (workspace_id, source_service_id, target_service_id, dependency_type, criticality) VALUES
    (p_workspace_id, v_gw, v_auth, 'auth', 'critical'),
    (p_workspace_id, v_gw, v_pay, 'sync_http', 'critical'),
    (p_workspace_id, v_gw, v_ai, 'inference', 'high'),
    (p_workspace_id, v_pay, v_db, 'database', 'critical'),
    (p_workspace_id, v_auth, v_db, 'database', 'critical'),
    (p_workspace_id, v_pay, v_worker, 'async_queue', 'high'),
    (p_workspace_id, v_worker, v_db, 'database', 'high'),
    (p_workspace_id, v_worker, v_notif, 'async_queue', 'medium');

  -- 30-point baseline metric history across services over last 60 minutes
  FOR v_i IN 0..29 LOOP
    v_ts := NOW() - ((29 - v_i) * INTERVAL '2 minutes');

    INSERT INTO public.metric_samples (workspace_id, service_id, recorded_at, latency_ms, cpu_pct, memory_pct, error_rate_pct, throughput_rps, is_anomalous, anomaly_score, source)
    VALUES
      (p_workspace_id, v_gw, v_ts, ROUND((26 + SIN(v_i * 0.4) * 5)::numeric, 2), ROUND((33 + COS(v_i * 0.35) * 4)::numeric, 2), ROUND((50 + SIN(v_i * 0.2) * 3)::numeric, 2), 0.04, ROUND((820 + SIN(v_i * 0.5) * 45)::numeric, 2), FALSE, 0.12, 'baseline_seed'),
      (p_workspace_id, v_auth, v_ts, ROUND((18 + COS(v_i * 0.3) * 3)::numeric, 2), ROUND((23 + SIN(v_i * 0.4) * 3)::numeric, 2), ROUND((41 + COS(v_i * 0.25) * 2)::numeric, 2), 0.01, ROUND((405 + COS(v_i * 0.4) * 25)::numeric, 2), FALSE, 0.08, 'baseline_seed'),
      (p_workspace_id, v_pay, v_ts, ROUND((44 + SIN(v_i * 0.45) * 6)::numeric, 2), ROUND((39 + COS(v_i * 0.3) * 5)::numeric, 2), ROUND((56 + SIN(v_i * 0.18) * 3)::numeric, 2), 0.03, ROUND((190 + SIN(v_i * 0.3) * 18)::numeric, 2), FALSE, 0.10, 'baseline_seed'),
      (p_workspace_id, v_db, v_ts,
        CASE WHEN v_i >= 27 THEN 168.0 + (v_i - 27) * 6 ELSE ROUND((22 + SIN(v_i * 0.3) * 4)::numeric, 2) END,
        CASE WHEN v_i >= 27 THEN 79.0 + (v_i - 27) * 2 ELSE ROUND((36 + COS(v_i * 0.25) * 4)::numeric, 2) END,
        CASE WHEN v_i >= 27 THEN 82.0 ELSE ROUND((61 + SIN(v_i * 0.2) * 3)::numeric, 2) END,
        CASE WHEN v_i >= 27 THEN 1.450 ELSE 0.020 END,
        ROUND((610 + COS(v_i * 0.35) * 30)::numeric, 2),
        v_i >= 27,
        CASE WHEN v_i >= 27 THEN 3.650 ELSE 0.150 END,
        'baseline_seed'
      ),
      (p_workspace_id, v_worker, v_ts, ROUND((50 + COS(v_i * 0.4) * 6)::numeric, 2), ROUND((42 + SIN(v_i * 0.3) * 5)::numeric, 2), ROUND((58 + COS(v_i * 0.2) * 3)::numeric, 2), 0.05, ROUND((305 + SIN(v_i * 0.4) * 20)::numeric, 2), FALSE, 0.11, 'baseline_seed'),
      (p_workspace_id, v_notif, v_ts, ROUND((31 + SIN(v_i * 0.35) * 4)::numeric, 2), ROUND((21 + COS(v_i * 0.3) * 3)::numeric, 2), ROUND((37 + SIN(v_i * 0.2) * 2)::numeric, 2), 0.02, ROUND((140 + COS(v_i * 0.3) * 12)::numeric, 2), FALSE, 0.09, 'baseline_seed'),
      (p_workspace_id, v_ai, v_ts, ROUND((82 + COS(v_i * 0.3) * 8)::numeric, 2), ROUND((38 + SIN(v_i * 0.25) * 4)::numeric, 2), ROUND((48 + COS(v_i * 0.18) * 3)::numeric, 2), 0.01, ROUND((46 + SIN(v_i * 0.3) * 6)::numeric, 2), FALSE, 0.07, 'baseline_seed');
  END LOOP;

  -- Capture latest anomalous DB metric id for evidence linking
  SELECT id INTO v_metric1
  FROM public.metric_samples
  WHERE workspace_id = p_workspace_id AND service_id = v_db AND is_anomalous = TRUE
  ORDER BY recorded_at DESC
  LIMIT 1;

  -- Create 1 active high-severity incident awaiting AI investigation / approval + 3 resolved historical incidents
  INSERT INTO public.incidents (
    workspace_id, incident_code, service_id, title, severity, status, assigned_to,
    summary, ai_status, detected_at
  ) VALUES (
    p_workspace_id, 'INC-2044', v_db, 'Database connection pool saturation & query queue latency',
    'high', 'DETECTED', p_operator_name,
    'Database Service p95 latency climbed to 168 ms with pool saturation (114/120 active connections) and 1.45% timeout errors across consecutive samples.',
    'pending', NOW() - INTERVAL '4 minutes'
  ) RETURNING id INTO v_inc_active;

  INSERT INTO public.incidents (
    workspace_id, incident_code, service_id, title, severity, status, assigned_to,
    summary, ai_root_cause, ai_confidence, ai_alternative_causes, ai_verification_plan,
    ai_model, ai_status, resolution_summary, mttr_seconds, detected_at, resolved_at
  ) VALUES
    (
      p_workspace_id, 'INC-2043', v_worker, 'Background Worker queue backlog CPU spike',
      'high', 'RESOLVED', p_operator_name,
      'Asynchronous webhook retry storm saturated 2 worker pods at 93% CPU.',
      'Unbounded retry burst on dead-letter queue consumers saturated worker CPU cores.',
      0.930,
      '["Sudden upstream webhook flood from batch settlement job"]'::jsonb,
      '["Verify worker CPU < 65%", "Verify queue processing latency < 80 ms", "Verify zero failed jobs over 3 samples"]'::jsonb,
      'gemini-3.5-flash-lite', 'completed',
      'Scaled Background Worker from 2 to 4 replicas and verified 3 consecutive healthy samples.',
      165, NOW() - INTERVAL '5 hours', NOW() - INTERVAL '4 hours 57 minutes'
    ),
    (
      p_workspace_id, 'INC-2042', v_pay, 'Payment Service v4.1.1 regression elevated 5xx rate',
      'critical', 'RESOLVED', p_operator_name,
      'Error rate jumped to 4.8% immediately following deployment v4.1.1.',
      'Serialization schema mismatch in v4.1.1 caused settlement handler exceptions.',
      0.960,
      '["Downstream card processor timeout"]'::jsonb,
      '["Confirm rollback to v4.1.0", "Confirm error rate < 0.2%", "Confirm latency < 75 ms"]'::jsonb,
      'gemini-3.5-flash-lite', 'completed',
      'Rolled back Payment Service to stable release v4.1.0; error rate dropped from 4.8% to 0.03%.',
      210, NOW() - INTERVAL '18 hours', NOW() - INTERVAL '17 hours 56 minutes'
    ),
    (
      p_workspace_id, 'INC-2041', v_gw, 'API Gateway keep-alive descriptor exhaustion',
      'medium', 'RESOLVED', p_operator_name,
      'Edge ingress experienced intermittent 502 spikes and 210 ms p95 latency.',
      'Stale upstream keep-alive sockets accumulated after regional network blip.',
      0.890,
      '["TLS handshake CPU saturation"]'::jsonb,
      '["Check gateway health endpoint", "Check p95 latency < 50 ms", "Check 502 error rate < 0.1%"]'::jsonb,
      'gemini-3.5-flash-lite', 'completed',
      'Performed rolling restart of API Gateway nodes and verified healthy edge routing.',
      142, NOW() - INTERVAL '2 days', NOW() - INTERVAL '2 days' + INTERVAL '2 minutes 22 seconds'
    );

  SELECT id INTO v_inc_res1 FROM public.incidents WHERE workspace_id = p_workspace_id AND incident_code = 'INC-2043';
  SELECT id INTO v_inc_res2 FROM public.incidents WHERE workspace_id = p_workspace_id AND incident_code = 'INC-2042';
  SELECT id INTO v_inc_res3 FROM public.incidents WHERE workspace_id = p_workspace_id AND incident_code = 'INC-2041';

  -- Open alert for INC-2044
  INSERT INTO public.alerts (
    workspace_id, service_id, incident_id, fingerprint, metric_name,
    observed_value, threshold_value, baseline_mean, z_score,
    severity, status, title, details, triggered_at
  ) VALUES (
    p_workspace_id, v_db, v_inc_active, 'database-service:latency_ms', 'latency_ms',
    168.000, 150.000, 23.400, 11.820,
    'high', 'open', 'Database Service latency exceeded threshold (168 ms vs 150 ms)',
    '{"consecutive_anomalies":3,"pool_active":114,"pool_max":120}'::jsonb, NOW() - INTERVAL '4 minutes'
  ) RETURNING id INTO v_alert1;

  -- Logs for active incident & healthy services
  INSERT INTO public.log_entries (workspace_id, service_id, incident_id, level, message, request_id, trace_id, metadata, logged_at)
  VALUES
    (p_workspace_id, v_db, v_inc_active, 'ERROR', 'pgbouncer pool wait queue exceeded 140ms (active=114/120, waiting=19)', 'req-db-9041', 'tr-8841a', '{"pool":"primary_rw","wait_ms":148}'::jsonb, NOW() - INTERVAL '4 minutes'),
    (p_workspace_id, v_pay, v_inc_active, 'WARN', 'Upstream database query latency degraded (168ms); circuit threshold approaching', 'req-pay-3312', 'tr-8841a', '{"dependency":"database-service"}'::jsonb, NOW() - INTERVAL '3 minutes'),
    (p_workspace_id, v_gw, NULL, 'INFO', 'Edge health probe HTTP 200 OK in 28.4ms across 3 replicas', 'req-gw-1102', 'tr-1091c', '{"replicas":3}'::jsonb, NOW() - INTERVAL '2 minutes'),
    (p_workspace_id, v_auth, NULL, 'INFO', 'JWKS key rotation check verified; token latency 19.2ms', 'req-auth-4421', 'tr-1092d', '{"cache_hit":0.994}'::jsonb, NOW() - INTERVAL '2 minutes'),
    (p_workspace_id, v_worker, v_inc_res1, 'INFO', 'Autoscaled worker pool from 2 to 4 replicas; backlog drained', 'req-wk-8201', 'tr-7712b', '{"replicas":4}'::jsonb, NOW() - INTERVAL '4 hours 57 minutes');

  SELECT id INTO v_log1 FROM public.log_entries WHERE workspace_id = p_workspace_id AND incident_id = v_inc_active AND level = 'ERROR' LIMIT 1;

  -- Link evidence to INC-2044
  INSERT INTO public.incident_evidence (workspace_id, incident_id, evidence_type, reference_id, title, summary, payload)
  VALUES
    (p_workspace_id, v_inc_active, 'metric', COALESCE(v_metric1::text, 'metric-db-latest'), 'Database latency & pool saturation spike', 'Latency jumped from 23.4ms baseline to 168.0ms (z=11.82) with 1.45% query errors.', '{"latency_ms":168,"cpu_pct":79,"memory_pct":82,"error_rate_pct":1.45}'::jsonb),
    (p_workspace_id, v_inc_active, 'alert', v_alert1::text, 'Correlated latency threshold alert', '3 consecutive anomalous database latency samples detected.', '{"z_score":11.82}'::jsonb),
    (p_workspace_id, v_inc_active, 'log', COALESCE(v_log1::text, 'log-db-err'), 'PgBouncer connection pool contention log', 'pgbouncer pool wait queue exceeded 140ms (active=114/120, waiting=19)', '{"wait_ms":148}'::jsonb);

  -- Historical Knowledge Base entries
  INSERT INTO public.knowledge_base_entries (
    workspace_id, incident_id, service_name, problem_pattern, root_cause,
    remediation_action, verification_outcome, resolution_seconds, evidence_tags
  ) VALUES
    (p_workspace_id, v_inc_res1, 'Background Worker', 'High CPU > 90% with growing dead-letter queue depth', 'Unbounded retry burst on dead-letter queue consumers saturated worker CPU cores.', 'scale_worker', 'Passed 3 consecutive health probes; CPU stabilized at 44%.', 165, '["high_cpu","queue_backlog","scale_worker"]'::jsonb),
    (p_workspace_id, v_inc_res2, 'Payment Service', 'Error rate spike > 3% immediately post-deployment', 'Serialization schema mismatch in v4.1.1 caused settlement handler exceptions.', 'rollback_release', 'Passed 3 consecutive verification checks after rollback to v4.1.0; error rate 0.03%.', 210, '["error_spike","deployment_regression","rollback_release"]'::jsonb),
    (p_workspace_id, v_inc_res3, 'API Gateway', 'Elevated p95 latency > 180ms with intermittent 502 responses', 'Stale upstream keep-alive sockets accumulated after transient network drop.', 'restart_service', 'Passed 3 consecutive edge latency checks (< 35ms) with 0.04% error rate.', 142, '["high_latency","502_errors","restart_service"]'::jsonb),
    (p_workspace_id, NULL, 'Database Service', 'Connection pool saturation > 90% causing query wait queue latency', 'Idle transaction connections leaked by batch clients exhausted PgBouncer pool slots.', 'recycle_connection_pool', 'Drained idle pool connections; active connections dropped to 42/120 and latency returned to 24ms.', 128, '["pool_saturation","high_latency","recycle_connection_pool"]'::jsonb);

  -- Completed historical remediation run for INC-2043 so Recovery Center shows executed history immediately
  INSERT INTO public.remediation_runs (
    workspace_id, incident_id, service_id, action_id, reason, expected_result, risk_level,
    idempotency_key, approval_status, execution_status, verification_status,
    before_metrics, after_metrics, verification_checks, verification_summary,
    created_by, executed_at, verified_at
  ) VALUES (
    p_workspace_id, v_inc_res1, v_worker, 'scale_worker',
    'Scale Background Worker replicas from 2 to 4 to absorb dead-letter queue retry surge.',
    'Worker CPU utilization drops below 60% and queue backlog clears.', 'low',
    'seed-rem-' || p_workspace_id::text || '-2043', 'approved', 'succeeded', 'passed',
    '{"cpu_pct":93,"latency_ms":214,"error_rate_pct":1.2}'::jsonb,
    '{"cpu_pct":44,"latency_ms":52,"error_rate_pct":0.05}'::jsonb,
    '[{"sample":1,"healthy":true,"latency_ms":55,"cpu_pct":47,"error_rate_pct":0.06},{"sample":2,"healthy":true,"latency_ms":53,"cpu_pct":45,"error_rate_pct":0.05},{"sample":3,"healthy":true,"latency_ms":52,"cpu_pct":44,"error_rate_pct":0.05}]'::jsonb,
    'Verified 3/3 consecutive healthy samples. CPU reduced by 49 percentage points.',
    'Sentinel AI Investigator', NOW() - INTERVAL '4 hours 58 minutes', NOW() - INTERVAL '4 hours 57 minutes'
  ) RETURNING id INTO v_run1;

  -- Audit log trail
  INSERT INTO public.audit_logs (workspace_id, incident_id, remediation_run_id, actor_name, event_type, summary, details, created_at)
  VALUES
    (p_workspace_id, v_inc_active, NULL, 'Anomaly Detection Engine', 'INCIDENT_DETECTED', 'Detected INC-2044 on Database Service (p95 latency 168ms, z=11.82)', '{"incident_code":"INC-2044","severity":"high"}'::jsonb, NOW() - INTERVAL '4 minutes'),
    (p_workspace_id, v_inc_res1, v_run1, p_operator_name, 'REMEDIATION_VERIFIED', 'Verified recovery for INC-2043 after scaling Background Worker to 4 replicas', '{"mttr_seconds":165}'::jsonb, NOW() - INTERVAL '4 hours 57 minutes'),
    (p_workspace_id, v_inc_res2, NULL, p_operator_name, 'INCIDENT_RESOLVED', 'Rolled back Payment Service to v4.1.0 resolving INC-2042', '{"mttr_seconds":210}'::jsonb, NOW() - INTERVAL '17 hours 56 minutes');
END;
$$;
