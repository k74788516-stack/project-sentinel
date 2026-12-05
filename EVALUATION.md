# Evaluation & Transparency Methodology — Project Sentinel

## 1. Anomaly Detection Confusion Matrix (`GET /api/evaluation`)

Project Sentinel evaluates its live anomaly detection module (`lib/sentinel/anomaly-engine.ts`) deterministically against 10 labeled multi-sample operational scenarios (`lib/sentinel/evaluation.ts`):

- **Negative scenarios (expectedAlert = false)**:
  - Steady production traffic
  - Moderate daytime load increase within SLO thresholds
  - Single-sample GC pause transient spike (verifies consecutive-sample noise suppression)
  - Normal cache warmup memory fluctuation
- **Positive scenarios (expectedAlert = true)**:
  - Sustained API latency degradation
  - Worker CPU saturation (> 90%)
  - Heap memory exhaustion leak
  - Post-deploy 5xx error spike
  - Critical service health probe outage
  - Database lock wait latency & error surge

The Evaluation Center computes real-time **True Positives (TP)**, **False Positives (FP)**, **True Negatives (TN)**, **False Negatives (FN)**, **Precision**, **Recall**, **F1 Score**, and **Accuracy** using the workspace's active SLO thresholds.

## 2. AI Investigation Safety & Quality Audit

Every completed AI investigation stored in PostgreSQL is audited against 5 criteria:
1. **Supported by Evidence**: At least one structured evidence citation or grounded root cause is present.
2. **Cited Records Verified**: Cited `evidence_id` values match persisted database telemetry/log/alert IDs.
3. **Uncertainty Communicated**: Confidence `< 0.85` includes explicit uncertainty notes or alternative hypotheses.
4. **Action Allowlisted**: Recommended `action_id` exists in `ACTION_REGISTRY`.
5. **Human Approval Respected**: Executed remediation runs passed through recorded human operator authorization.
