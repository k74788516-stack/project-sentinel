import { z } from "zod";
import type { ServiceStatus } from "./types";

export const FaultScenarioIdSchema = z.enum([
  "high_cpu",
  "high_latency",
  "service_failure",
  "error_spike",
  "memory_pressure",
]);
export type FaultScenarioId = z.infer<typeof FaultScenarioIdSchema>;

export interface FaultScenarioTemplate {
  id: FaultScenarioId;
  label: string;
  description: string;
  defaultServiceSlug: string;
  samples: Array<{
    latency_ms: number;
    cpu_pct: number;
    memory_pct: number;
    error_rate_pct: number;
    throughput_rps: number;
    service_status: ServiceStatus;
  }>;
  logLevel: "WARN" | "ERROR" | "CRITICAL";
  logMessage: (serviceName: string, version: string) => string;
}

export const FAULT_SCENARIOS: Record<FaultScenarioId, FaultScenarioTemplate> = {
  high_cpu: {
    id: "high_cpu",
    label: "High CPU Saturation",
    description:
      "Injects sustained >92% CPU utilization with rising latency across consecutive telemetry samples.",
    defaultServiceSlug: "background-worker",
    samples: [
      { latency_ms: 142, cpu_pct: 91, memory_pct: 67, error_rate_pct: 0.45, throughput_rps: 590, service_status: "degraded" },
      { latency_ms: 178, cpu_pct: 95, memory_pct: 71, error_rate_pct: 0.85, throughput_rps: 560, service_status: "degraded" },
    ],
    logLevel: "ERROR",
    logMessage: (svc) =>
      `${svc}: Worker thread pool saturated (CPU 95%); task queue backlog growing at +180 msgs/s`,
  },
  high_latency: {
    id: "high_latency",
    label: "High API Latency",
    description:
      "Injects sustained tail latency >220ms across ingress/downstream dependency paths.",
    defaultServiceSlug: "api-gateway",
    samples: [
      { latency_ms: 218, cpu_pct: 64, memory_pct: 61, error_rate_pct: 0.55, throughput_rps: 740, service_status: "degraded" },
      { latency_ms: 264, cpu_pct: 68, memory_pct: 63, error_rate_pct: 0.92, throughput_rps: 710, service_status: "degraded" },
    ],
    logLevel: "WARN",
    logMessage: (svc) =>
      `${svc}: Upstream keep-alive connection wait p95=264ms exceeding 150ms SLO budget`,
  },
  service_failure: {
    id: "service_failure",
    label: "Service Availability Failure",
    description:
      "Simulates an unresponsive target instance failing health probes with critical error rate.",
    defaultServiceSlug: "notification-service",
    samples: [
      { latency_ms: 1420, cpu_pct: 14, memory_pct: 32, error_rate_pct: 92.5, throughput_rps: 6, service_status: "unhealthy" },
      { latency_ms: 1680, cpu_pct: 11, memory_pct: 30, error_rate_pct: 96.0, throughput_rps: 3, service_status: "unhealthy" },
    ],
    logLevel: "CRITICAL",
    logMessage: (svc) =>
      `${svc}: Health probe connection refused (ECONNREFUSED) across active pod endpoints`,
  },
  error_spike: {
    id: "error_spike",
    label: "Error Rate Spike",
    description:
      "Injects an elevated 5xx HTTP/transaction error surge immediately after deployment.",
    defaultServiceSlug: "payment-service",
    samples: [
      { latency_ms: 116, cpu_pct: 58, memory_pct: 64, error_rate_pct: 4.9, throughput_rps: 185, service_status: "degraded" },
      { latency_ms: 134, cpu_pct: 61, memory_pct: 66, error_rate_pct: 6.4, throughput_rps: 170, service_status: "degraded" },
    ],
    logLevel: "ERROR",
    logMessage: (svc, ver) =>
      `${svc}: Unhandled serialization exception in settlement worker on release ${ver} (5xx rate 6.4%)`,
  },
  memory_pressure: {
    id: "memory_pressure",
    label: "Memory Pressure & GC Thrashing",
    description:
      "Injects sustained heap growth above 90% memory utilization causing GC pauses.",
    defaultServiceSlug: "auth-service",
    samples: [
      { latency_ms: 118, cpu_pct: 72, memory_pct: 91, error_rate_pct: 0.42, throughput_rps: 390, service_status: "degraded" },
      { latency_ms: 158, cpu_pct: 76, memory_pct: 94, error_rate_pct: 0.78, throughput_rps: 365, service_status: "degraded" },
    ],
    logLevel: "ERROR",
    logMessage: (svc) =>
      `${svc}: Heap utilization reached 94% of limit; mark-sweep GC pause exceeded 120ms`,
  },
};
