import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import {
  ADAPTION_DEFAULT_MODEL,
  callAdaptionResponsesApi,
  extractAdaptionJsonObject,
  isAdaptionConfigured,
} from "./adaption-evaluator";
import { redactSensitiveText } from "./security";
import type { MonitoredService, ServiceDependency } from "./types";

export type ArchitectureRole =
  | "frontend"
  | "gateway"
  | "auth"
  | "api"
  | "ai"
  | "worker"
  | "payment"
  | "messaging"
  | "cache"
  | "database"
  | "analytics"
  | "custom";

export type ValidDependencyType =
  | "sync_http"
  | "async_queue"
  | "database"
  | "auth"
  | "inference";

export type ValidCriticality = "critical" | "high" | "medium" | "low";

export interface PathMetadataEntry {
  label: string;
  reason: string;
  origin: "ai" | "drawing" | "manual";
}

export interface ClassifiedComponent {
  role: ArchitectureRole;
  friendlyRoleLabel: string;
  layer: number;
  defaultTier: string;
  summary: string;
}

export interface SuggestedEdge {
  sourceServiceId: string;
  targetServiceId: string;
  dependencyType: ValidDependencyType;
  criticality: ValidCriticality;
  label: string;
  reason: string;
  origin: "ai" | "drawing" | "manual";
}

export interface ProposedSketchNode {
  name: string;
  tier: string;
  role: ArchitectureRole;
  description: string;
  xPct?: number;
  yPct?: number;
}

export interface ProposedSketchEdge {
  sourceName: string;
  targetName: string;
  dependencyType: ValidDependencyType;
  criticality: ValidCriticality;
  label: string;
  reason: string;
}

const VALID_DEP_TYPES = new Set<ValidDependencyType>([
  "sync_http",
  "async_queue",
  "database",
  "auth",
  "inference",
]);

const VALID_CRITICALITIES = new Set<ValidCriticality>([
  "critical",
  "high",
  "medium",
  "low",
]);

const AI_TOPOLOGY_TIMEOUT_MS = 18_000;

export function normalizeNodeKey(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "")
    .trim();
}

export function classifyComponentRole(input: {
  name: string;
  tier?: string | null;
  slug?: string | null;
  endpointUrl?: string | null;
  description?: string | null;
  metadata?: Record<string, unknown> | null;
}): ClassifiedComponent {
  const existingRole = input.metadata?.component_role;
  const combined = `${input.name} ${input.slug ?? ""} ${input.tier ?? ""} ${input.endpointUrl ?? ""} ${input.description ?? ""}`.toLowerCase();

  // Check explicit hints first — note "backend" overrides generic web names like "Backend-FixMyCmapus"
  if (
    /\b(db|database|postgres|postgresql|mysql|mongo|mongodb|supabase|dynamo|sqlite|prisma|storage|s3|bucket|warehouse)\b/.test(
      combined,
    ) ||
    input.tier === "database" ||
    input.tier === "data"
  ) {
    return {
      role: "database",
      friendlyRoleLabel: "Database / Storage",
      layer: 4,
      defaultTier: "database",
      summary: "Stores app data, records, and user information.",
    };
  }

  if (/\b(redis|cache|memcached|kv|elastic|opensearch)\b/.test(combined) || input.tier === "cache") {
    return {
      role: "cache",
      friendlyRoleLabel: "Fast Cache",
      layer: 4,
      defaultTier: "cache",
      summary: "Speeds up repeat reads and temporary sessions.",
    };
  }

  if (
    /\b(auth|login|sso|oauth|jwt|clerk|auth0|iam|security|identity)\b/.test(
      combined,
    ) ||
    input.tier === "security"
  ) {
    return {
      role: "auth",
      friendlyRoleLabel: "Login & Security",
      layer: 1,
      defaultTier: "security",
      summary: "Checks user sign-in, permissions, and security tokens.",
    };
  }

  if (
    /\b(ai|llm|gemini|adaption|openai|claude|inference|ml|model|vector|embedding|rag|copilot)\b/.test(
      combined,
    ) ||
    input.tier === "intelligence" ||
    input.tier === "ai"
  ) {
    return {
      role: "ai",
      friendlyRoleLabel: "AI / Smart Engine",
      layer: 3,
      defaultTier: "intelligence",
      summary: "Runs AI predictions, answers, or smart analysis.",
    };
  }

  if (
    /\b(worker|queue|cron|job|kafka|rabbit|bull|celery|batch|scheduler|compute)\b/.test(
      combined,
    ) ||
    input.tier === "worker" ||
    input.tier === "compute"
  ) {
    return {
      role: "worker",
      friendlyRoleLabel: "Background Worker",
      layer: 3,
      defaultTier: "worker",
      summary: "Handles background tasks and queued jobs cleanly.",
    };
  }

  if (
    /\b(pay|payment|stripe|razorpay|billing|checkout|invoice|ledger|subscription)\b/.test(
      combined,
    )
  ) {
    return {
      role: "payment",
      friendlyRoleLabel: "Payments / Billing",
      layer: 3,
      defaultTier: "core",
      summary: "Processes checkout, billing, and payment updates.",
    };
  }

  if (
    /\b(notif|notification|email|smtp|sms|twilio|push|alert|mail|webhook|slack|discord|messaging)\b/.test(
      combined,
    ) ||
    input.tier === "messaging"
  ) {
    return {
      role: "messaging",
      friendlyRoleLabel: "Alerts & Messaging",
      layer: 4,
      defaultTier: "messaging",
      summary: "Delivers emails, SMS, and webhook notifications.",
    };
  }

  if (/\b(analytic|metric|telemetry|monitor|grafana|datadog|audit|logging)\b/.test(combined)) {
    return {
      role: "analytics",
      friendlyRoleLabel: "Analytics & Logs",
      layer: 4,
      defaultTier: "core",
      summary: "Tracks usage stats, health metrics, and activity logs.",
    };
  }

  if (
    /\b(gateway|proxy|nginx|traefik|cloudflare|cdn|load.?balancer|ingress|router)\b/.test(
      combined,
    ) ||
    input.tier === "edge" ||
    input.tier === "gateway"
  ) {
    return {
      role: "gateway",
      friendlyRoleLabel: "Traffic Gateway",
      layer: 1,
      defaultTier: "edge",
      summary: "Receives incoming traffic and routes it safely.",
    };
  }

  if (
    /\b(backend|api|server|graphql|rest|microservice|service|controller|engine)\b/.test(
      combined,
    ) ||
    input.tier === "api" ||
    input.tier === "core"
  ) {
    return {
      role: "api",
      friendlyRoleLabel: "Backend API",
      layer: 2,
      defaultTier: "api",
      summary: "Processes business logic and responds to app requests.",
    };
  }

  if (
    /\b(web|frontend|ui|client|mobile|ios|android|next|react|vue|portal|dashboard|site|app|campus|shop|store)\b/.test(
      combined,
    ) ||
    input.tier === "web" ||
    existingRole === "frontend"
  ) {
    return {
      role: "frontend",
      friendlyRoleLabel: "Web / User App",
      layer: 0,
      defaultTier: "web",
      summary: "What users open and interact with in their browser or phone.",
    };
  }

  return {
    role: "custom",
    friendlyRoleLabel: "App Component",
    layer: 2,
    defaultTier: input.tier || "core",
    summary: input.description?.trim() || "Connected system component in your architecture.",
  };
}

export function computeLayeredTopologyPositions(
  services: MonitoredService[],
  dependencies: ServiceDependency[],
  forceRelayout = false,
): Map<string, { x: number; y: number }> {
  const result = new Map<string, { x: number; y: number }>();
  if (!services.length) return result;

  const byId = new Map(services.map((s) => [s.id, s]));
  const baseLayer = new Map<string, number>();
  for (const svc of services) {
    baseLayer.set(svc.id, classifyComponentRole(svc).layer);
  }

  // Refine horizontal depth using actual directed edges so callers stay left of callees
  const depth = new Map<string, number>(baseLayer);
  for (let pass = 0; pass < services.length; pass++) {
    let changed = false;
    for (const dep of dependencies) {
      if (!byId.has(dep.source_service_id) || !byId.has(dep.target_service_id)) continue;
      if (dep.source_service_id === dep.target_service_id) continue;
      const srcDepth = depth.get(dep.source_service_id) ?? 0;
      const tgtDepth = depth.get(dep.target_service_id) ?? 1;
      if (tgtDepth <= srcDepth && srcDepth < 6) {
        depth.set(dep.target_service_id, srcDepth + 1);
        changed = true;
      }
    }
    if (!changed) break;
  }

  // Group nodes into compact ordered columns
  const columnKeys = Array.from(new Set(depth.values())).sort((a, b) => a - b);
  const colIndex = new Map(columnKeys.map((k, idx) => [k, idx]));
  const columns = new Map<number, MonitoredService[]>();

  for (const svc of [...services].sort((a, b) => a.name.localeCompare(b.name))) {
    const col = colIndex.get(depth.get(svc.id) ?? 0) ?? 0;
    const list = columns.get(col) ?? [];
    list.push(svc);
    columns.set(col, list);
  }

  const maxRows = Math.max(
    1,
    ...Array.from(columns.values()).map((col) => col.length),
  );
  const xStep = 310;
  const yStep = 152;
  const totalHeight = (maxRows - 1) * yStep;

  for (const [col, colServices] of columns.entries()) {
    const colHeight = (colServices.length - 1) * yStep;
    const startY = Math.round((totalHeight - colHeight) / 2) + 40;
    colServices.forEach((svc, rowIdx) => {
      const savedPos = svc.metadata?.topology_pos as
        | { x?: number; y?: number }
        | undefined;
      if (
        !forceRelayout &&
        savedPos &&
        typeof savedPos.x === "number" &&
        typeof savedPos.y === "number" &&
        Number.isFinite(savedPos.x) &&
        Number.isFinite(savedPos.y)
      ) {
        result.set(svc.id, { x: savedPos.x, y: savedPos.y });
      } else {
        result.set(svc.id, {
          x: 40 + col * xStep,
          y: startY + rowIdx * yStep,
        });
      }
    });
  }

  return result;
}

/**
 * Deterministic architectural path builder that understands any collection of
 * services (Web apps, APIs, DBs, Caches, Workers, Auth, AI, Payments, Custom nodes)
 * and infers realistic caller -> callee paths without self-loops or reverse cycles.
 */
export function inferArchitecturePathsDeterministic(
  services: MonitoredService[],
  existingDependencies: ServiceDependency[] = [],
  focusServiceIds?: string[],
): SuggestedEdge[] {
  if (services.length < 2) return [];

  const existingPairs = new Set(
    existingDependencies.map(
      (d) => `${d.source_service_id}->${d.target_service_id}`,
    ),
  );
  const reversePairs = new Set(
    existingDependencies.map(
      (d) => `${d.target_service_id}->${d.source_service_id}`,
    ),
  );

  const roles = new Map(
    services.map((s) => [s.id, classifyComponentRole(s)]),
  );
  const byRole = (targetRole: ArchitectureRole) =>
    services.filter((s) => roles.get(s.id)?.role === targetRole);

  const frontends = byRole("frontend");
  const gateways = byRole("gateway");
  const auths = byRole("auth");
  const apis = [...byRole("api"), ...byRole("custom")];
  const dbs = byRole("database");
  const caches = byRole("cache");
  const workers = byRole("worker");
  const payments = byRole("payment");
  const aiNodes = byRole("ai");
  const messaging = byRole("messaging");
  const analytics = byRole("analytics");

  const focusSet = focusServiceIds?.length ? new Set(focusServiceIds) : null;
  const proposed: SuggestedEdge[] = [];
  const plannedPairs = new Set<string>(existingPairs);

  const tryAdd = (
    src: MonitoredService,
    tgt: MonitoredService,
    dependencyType: ValidDependencyType,
    criticality: ValidCriticality,
    label: string,
    reason: string,
  ) => {
    if (src.id === tgt.id) return;
    if (focusSet && !focusSet.has(src.id) && !focusSet.has(tgt.id)) return;
    const key = `${src.id}->${tgt.id}`;
    const rev = `${tgt.id}->${src.id}`;
    if (plannedPairs.has(key) || reversePairs.has(key) || plannedPairs.has(rev)) {
      return;
    }
    plannedPairs.add(key);
    proposed.push({
      sourceServiceId: src.id,
      targetServiceId: tgt.id,
      dependencyType,
      criticality,
      label,
      reason,
      origin: "ai",
    });
  };

  // 1. Frontends -> Gateways (if present), else APIs / Auth / Payments / AI
  for (const fe of frontends) {
    if (gateways.length > 0) {
      for (const gw of gateways) {
        tryAdd(
          fe,
          gw,
          "sync_http",
          "critical",
          "HTTPS Traffic",
          `${fe.name} sends user requests through ${gw.name}.`,
        );
      }
    } else {
      for (const api of apis) {
        tryAdd(
          fe,
          api,
          "sync_http",
          "critical",
          "API Requests",
          `${fe.name} calls ${api.name} to load and save app data.`,
        );
      }
      for (const auth of auths) {
        tryAdd(
          fe,
          auth,
          "auth",
          "high",
          "User Sign-In",
          `${fe.name} verifies user login via ${auth.name}.`,
        );
      }
      if (apis.length === 0) {
        for (const db of dbs) {
          tryAdd(
            fe,
            db,
            "database",
            "critical",
            "App Data Read/Write",
            `${fe.name} reads and saves records directly in ${db.name}.`,
          );
        }
        for (const ai of aiNodes) {
          tryAdd(
            fe,
            ai,
            "inference",
            "high",
            "AI Requests",
            `${fe.name} asks ${ai.name} for smart answers.`,
          );
        }
      }
    }
  }

  // 2. Gateways -> Auth, Backend APIs, AI, Payments
  for (const gw of gateways) {
    for (const auth of auths) {
      tryAdd(
        gw,
        auth,
        "auth",
        "critical",
        "Auth Check",
        `${gw.name} verifies user tokens with ${auth.name}.`,
      );
    }
    for (const api of apis) {
      tryAdd(
        gw,
        api,
        "sync_http",
        "critical",
        "Routes API Calls",
        `${gw.name} forwards matching API requests to ${api.name}.`,
      );
    }
    for (const pay of payments) {
      tryAdd(
        gw,
        pay,
        "sync_http",
        "critical",
        "Payment Route",
        `${gw.name} forwards checkout requests to ${pay.name}.`,
      );
    }
    if (apis.length === 0) {
      for (const ai of aiNodes) {
        tryAdd(
          gw,
          ai,
          "inference",
          "high",
          "AI Inference",
          `${gw.name} routes AI prompts to ${ai.name}.`,
        );
      }
    }
  }

  // 3. Backend APIs -> Auth, Databases, Caches, Workers, Payments, AI, Messaging, Analytics
  for (const api of apis) {
    for (const auth of auths) {
      tryAdd(
        api,
        auth,
        "auth",
        "high",
        "Permission Check",
        `${api.name} checks user access with ${auth.name}.`,
      );
    }
    for (const db of dbs) {
      tryAdd(
        api,
        db,
        "database",
        "critical",
        "Data Queries",
        `${api.name} reads and stores application data in ${db.name}.`,
      );
    }
    for (const cache of caches) {
      tryAdd(
        api,
        cache,
        "sync_http",
        "high",
        "Fast Cache",
        `${api.name} checks ${cache.name} for faster responses.`,
      );
    }
    for (const worker of workers) {
      tryAdd(
        api,
        worker,
        "async_queue",
        "high",
        "Queues Jobs",
        `${api.name} offloads slow background work to ${worker.name}.`,
      );
    }
    for (const pay of payments) {
      tryAdd(
        api,
        pay,
        "sync_http",
        "critical",
        "Payment Call",
        `${api.name} triggers billing and payments on ${pay.name}.`,
      );
    }
    for (const ai of aiNodes) {
      tryAdd(
        api,
        ai,
        "inference",
        "high",
        "AI Calls",
        `${api.name} sends prompts or analysis jobs to ${ai.name}.`,
      );
    }
    if (workers.length === 0) {
      for (const msg of messaging) {
        tryAdd(
          api,
          msg,
          "async_queue",
          "medium",
          "Sends Alerts",
          `${api.name} triggers user emails/alerts via ${msg.name}.`,
        );
      }
    }
    for (const an of analytics) {
      tryAdd(
        api,
        an,
        "async_queue",
        "low",
        "Sends Telemetry",
        `${api.name} streams health events to ${an.name}.`,
      );
    }
  }

  // 4. Auth -> DB & Cache
  for (const auth of auths) {
    for (const db of dbs) {
      tryAdd(
        auth,
        db,
        "database",
        "critical",
        "User Accounts DB",
        `${auth.name} checks account records in ${db.name}.`,
      );
    }
    for (const cache of caches) {
      tryAdd(
        auth,
        cache,
        "sync_http",
        "medium",
        "Session Tokens",
        `${auth.name} stores active login sessions in ${cache.name}.`,
      );
    }
  }

  // 5. Payments -> DB, Worker, Messaging
  for (const pay of payments) {
    for (const db of dbs) {
      tryAdd(
        pay,
        db,
        "database",
        "critical",
        "Billing Ledger",
        `${pay.name} saves transaction records in ${db.name}.`,
      );
    }
    for (const worker of workers) {
      tryAdd(
        pay,
        worker,
        "async_queue",
        "high",
        "Async Webhooks",
        `${pay.name} sends invoice jobs to ${worker.name}.`,
      );
    }
    for (const msg of messaging) {
      tryAdd(
        pay,
        msg,
        "async_queue",
        "medium",
        "Receipt Notices",
        `${pay.name} sends payment receipts through ${msg.name}.`,
      );
    }
  }

  // 6. Workers -> DB, Cache, AI, Messaging
  for (const worker of workers) {
    for (const db of dbs) {
      tryAdd(
        worker,
        db,
        "database",
        "high",
        "Job Data Store",
        `${worker.name} updates task results in ${db.name}.`,
      );
    }
    for (const ai of aiNodes) {
      tryAdd(
        worker,
        ai,
        "inference",
        "medium",
        "Batch AI Task",
        `${worker.name} processes AI jobs via ${ai.name}.`,
      );
    }
    for (const msg of messaging) {
      tryAdd(
        worker,
        msg,
        "async_queue",
        "medium",
        "Delivers Notices",
        `${worker.name} hands notifications to ${msg.name}.`,
      );
    }
  }

  // 7. Ensure ZERO stranded components: if any service still has 0 degree, wire to closest partner
  const hasAnyEdge = (id: string) => {
    for (const pair of plannedPairs) {
      const [s, t] = pair.split("->");
      if (s === id || t === id) return true;
    }
    return false;
  };

  for (const svc of services) {
    if (focusSet && !focusSet.has(svc.id)) continue;
    if (hasAnyEdge(svc.id)) continue;

    const myLayer = roles.get(svc.id)?.layer ?? 2;
    const peers = services.filter((other) => other.id !== svc.id);
    // Prefer upstream caller if myLayer > peerLayer, else downstream target
    const upstreamPeer =
      peers
        .filter((p) => (roles.get(p.id)?.layer ?? 2) < myLayer)
        .sort((a, b) => (roles.get(b.id)?.layer ?? 2) - (roles.get(a.id)?.layer ?? 2))[0] ??
      null;
    const downstreamPeer =
      peers
        .filter((p) => (roles.get(p.id)?.layer ?? 2) > myLayer)
        .sort((a, b) => (roles.get(a.id)?.layer ?? 2) - (roles.get(b.id)?.layer ?? 2))[0] ??
      null;

    if (upstreamPeer) {
      const myRole = roles.get(svc.id)?.role;
      const depType: ValidDependencyType =
        myRole === "database"
          ? "database"
          : myRole === "auth"
            ? "auth"
            : myRole === "ai"
              ? "inference"
              : myRole === "worker" || myRole === "messaging" || myRole === "analytics"
                ? "async_queue"
                : "sync_http";
      tryAdd(
        upstreamPeer,
        svc,
        depType,
        "high",
        depType === "database"
          ? "Data Storage"
          : depType === "auth"
            ? "Auth Check"
            : depType === "inference"
              ? "AI Call"
              : depType === "async_queue"
                ? "Async Flow"
                : "Service Request",
        `${upstreamPeer.name} connects to ${svc.name} during normal traffic.`,
      );
    } else if (downstreamPeer) {
      tryAdd(
        svc,
        downstreamPeer,
        "sync_http",
        "high",
        "Service Call",
        `${svc.name} sends requests to ${downstreamPeer.name}.`,
      );
    } else if (peers[0]) {
      // Same layer peers (e.g., two websites or two custom components): connect alphabetically or by name hint
      const firstIsCaller =
        svc.name.toLowerCase().includes("front") ||
        svc.name.toLowerCase().includes("web") ||
        svc.name.toLowerCase().includes("app") ||
        !peers[0].name.toLowerCase().includes("backend");
      if (firstIsCaller) {
        tryAdd(
          svc,
          peers[0],
          "sync_http",
          "high",
          "Connected Link",
          `${svc.name} interacts with ${peers[0].name}.`,
        );
      } else {
        tryAdd(
          peers[0],
          svc,
          "sync_http",
          "high",
          "Connected Link",
          `${peers[0].name} interacts with ${svc.name}.`,
        );
      }
    }
  }

  return proposed;
}

/**
 * Deterministic text-sketch parser for strings like:
 *   "Frontend -> API Gateway -> Auth Service\nAPI Gateway -> Postgres DB"
 *   or "Mobile App, Orders API, Redis Cache, Postgres DB"
 */
export function parseTextArchitectureSketch(text: string): {
  nodes: ProposedSketchNode[];
  edges: ProposedSketchEdge[];
} {
  const clean = text.trim();
  if (!clean) return { nodes: [], edges: [] };

  const nodeMap = new Map<string, ProposedSketchNode>();
  const edges: ProposedSketchEdge[] = [];
  const edgeKeys = new Set<string>();

  const registerNode = (rawName: string): ProposedSketchNode | null => {
    const trimmed = rawName
      .replace(/^[\d.)\-•*\s]+/, "")
      .replace(/^["'`]+|["'`]+$/g, "")
      .trim()
      .slice(0, 60);
    if (trimmed.length < 2) return null;
    const key = normalizeNodeKey(trimmed);
    if (!key) return null;
    const existing = nodeMap.get(key);
    if (existing) return existing;
    const classified = classifyComponentRole({ name: trimmed });
    const created: ProposedSketchNode = {
      name: trimmed,
      tier: classified.defaultTier,
      role: classified.role,
      description: classified.summary,
    };
    nodeMap.set(key, created);
    return created;
  };

  const lines = clean
    .split(/\r?\n|;+/)
    .map((l) => l.trim())
    .filter(Boolean);

  for (const line of lines) {
    // Arrow chain syntax: "A -> B -> C" or "A --> B" or "A calls B"
    const arrowParts = line
      .split(/\s*(?:-->|->|=>|→|⇒|\bcalls\b|\bconnects to\b|\buses\b)\s*/i)
      .map((p) => p.trim())
      .filter(Boolean);

    if (arrowParts.length >= 2) {
      for (let i = 0; i < arrowParts.length - 1; i++) {
        const leftItems = arrowParts[i]
          .split(/\s*[,+&]\s*/)
          .map((x) => registerNode(x))
          .filter((x): x is ProposedSketchNode => Boolean(x));
        const rightItems = arrowParts[i + 1]
          .split(/\s*[,+&]\s*/)
          .map((x) => registerNode(x))
          .filter((x): x is ProposedSketchNode => Boolean(x));

        for (const src of leftItems) {
          for (const tgt of rightItems) {
            if (src.name === tgt.name) continue;
            const pairKey = `${normalizeNodeKey(src.name)}->${normalizeNodeKey(tgt.name)}`;
            if (edgeKeys.has(pairKey)) continue;
            edgeKeys.add(pairKey);
            const depType: ValidDependencyType =
              tgt.role === "database"
                ? "database"
                : tgt.role === "auth"
                  ? "auth"
                  : tgt.role === "ai"
                    ? "inference"
                    : tgt.role === "worker" || tgt.role === "messaging"
                      ? "async_queue"
                      : "sync_http";
            edges.push({
              sourceName: src.name,
              targetName: tgt.name,
              dependencyType: depType,
              criticality: depType === "database" || depType === "auth" ? "critical" : "high",
              label:
                depType === "database"
                  ? "Data Query"
                  : depType === "auth"
                    ? "Auth Check"
                    : depType === "inference"
                      ? "AI Request"
                      : depType === "async_queue"
                        ? "Async Job"
                        : "API Call",
              reason: `${src.name} connects directly to ${tgt.name} from your diagram.`,
            });
          }
        }
      }
    } else {
      // Comma/line list of components
      for (const item of line.split(/\s*[,+&]\s*/)) {
        registerNode(item);
      }
    }
  }

  return {
    nodes: Array.from(nodeMap.values()),
    edges,
  };
}

const AiTopologyPlanSchema = z.object({
  understood_components: z
    .array(
      z.object({
        name: z.string().min(2).max(60),
        tier: z.string().min(2).max(24).default("core"),
        role_summary: z.string().min(4).max(160).default("Connected system component."),
        x_pct: z.number().min(0).max(100).optional(),
        y_pct: z.number().min(0).max(100).optional(),
        is_new: z.boolean().optional(),
      }),
    )
    .default([]),
  paths: z
    .array(
      z.object({
        source_name: z.string().min(2).max(60),
        target_name: z.string().min(2).max(60),
        dependency_type: z
          .enum(["sync_http", "async_queue", "database", "auth", "inference"])
          .default("sync_http"),
        criticality: z.enum(["critical", "high", "medium", "low"]).default("high"),
        short_label: z.string().min(2).max(36).default("Service Call"),
        plain_reason: z.string().min(4).max(160).default("Automatically inferred path."),
      }),
    )
    .default([]),
  overall_explanation: z.string().max(240).optional().default(""),
});

export type AiTopologyPlan = z.infer<typeof AiTopologyPlanSchema>;

function stripDataUrlPrefix(base64OrDataUrl: string): {
  mimeType: string;
  data: string;
} | null {
  const trimmed = base64OrDataUrl.trim();
  const match = trimmed.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/i);
  if (match) {
    return { mimeType: match[1].toLowerCase(), data: match[2] };
  }
  if (/^[A-Za-z0-9+/=]{100,}$/.test(trimmed)) {
    return { mimeType: "image/png", data: trimmed };
  }
  return null;
}

async function callGeminiTopologyVision(params: {
  apiKey: string;
  prompt: string;
  imageBase64?: string;
}): Promise<{ text: string; model: string }> {
  const imagePart = params.imageBase64 ? stripDataUrlPrefix(params.imageBase64) : null;
  const models = imagePart
    ? [
        process.env.GEMINI_VISION_MODEL || "gemini-2.5-flash",
        process.env.GEMINI_MODEL || "gemini-3.5-flash-lite",
        "gemini-2.0-flash",
      ]
    : [
        process.env.GEMINI_MODEL || "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gemini-2.5-flash",
      ];

  let lastError: Error | null = null;
  for (const model of Array.from(new Set(models))) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), AI_TOPOLOGY_TIMEOUT_MS);
    try {
      const parts: Array<Record<string, unknown>> = [{ text: params.prompt }];
      if (imagePart) {
        parts.push({
          inlineData: {
            mimeType: imagePart.mimeType,
            data: imagePart.data,
          },
        });
      }

      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          signal: controller.signal,
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": params.apiKey,
          },
          body: JSON.stringify({
            contents: [{ role: "user", parts }],
            generationConfig: {
              responseMimeType: "application/json",
              temperature: 0.15,
              maxOutputTokens: 1600,
            },
          }),
        },
      );

      if (!res.ok) {
        const errBody = await res.text().catch(() => "");
        lastError = new Error(
          `Gemini topology HTTP ${res.status} on ${model}: ${redactSensitiveText(errBody.slice(0, 180))}`,
        );
        continue;
      }

      const payload = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const text = payload.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!text) {
        lastError = new Error(`Empty response from ${model}`);
        continue;
      }
      return { text, model };
    } finally {
      clearTimeout(timeout);
    }
  }

  throw lastError ?? new Error("Gemini topology call failed.");
}

/**
 * Uses Gemini (including multimodal image recognition for hand-drawn sketches!)
 * or Adaption AI + deterministic architectural rules to understand newly added
 * services or drawings and generate complete directional topology paths.
 */
export async function analyzeTopologyWithAI(params: {
  existingServices: MonitoredService[];
  existingDependencies: ServiceDependency[];
  newItemContext?: { name: string; tier?: string; description?: string; endpointUrl?: string | null };
  sketchText?: string;
  sketchImageBase64?: string;
  allowCreateNewNodes: boolean;
}): Promise<{
  plan: AiTopologyPlan;
  providerModel: string;
  mode: "gemini_vision" | "gemini_text" | "adaption_text" | "deterministic";
}> {
  const serviceSummary = params.existingServices.map((s) => ({
    name: s.name,
    slug: s.slug,
    tier: s.tier,
    endpoint_url: s.endpoint_url,
    role_summary:
      typeof s.metadata?.architecture_summary === "string"
        ? s.metadata.architecture_summary
        : classifyComponentRole(s).summary,
  }));

  const prompt = `You are Project Sentinel's Smart Architecture & Topology Modeler.
Understand EVERY component in the system (or drawn in the user's sketch / described in text) and wire realistic directional dependency paths (Caller -> Callee) between them so a non-technical user sees clearly how their website/app works.

Rules:
- Direction is Caller -> Dependency (e.g. Frontend Website -> Backend API -> Database, or Backend API -> Auth / Cache / Worker / AI).
- Use ONLY dependency_type from: ["sync_http", "async_queue", "database", "auth", "inference"].
- Use ONLY criticality from: ["critical", "high", "medium", "low"].
- Keep short_label 2 to 4 simple everyday words (e.g. "API Requests", "Stores Data", "User Login", "Background Job", "AI Answers").
- Keep plain_reason and role_summary short, simple plain English (under 18 words each, zero jargon).
- ${
    params.allowCreateNewNodes
      ? "If a hand drawing or sketch text contains new boxes/labels not yet in existing_services, include them in understood_components with is_new=true and approximate canvas x_pct/y_pct (5..92) matching where they were drawn."
      : "Set is_new=false and reference ONLY the names from existing_services cleanly."
  }
- Do NOT create self-loops or reverse cycles (if A -> B, do not add B -> A).

Input:
${JSON.stringify(
  {
    existing_services: serviceSummary,
    existing_paths: params.existingDependencies.map((d) => ({
      source: params.existingServices.find((s) => s.id === d.source_service_id)?.name ?? d.source_service_id,
      target: params.existingServices.find((s) => s.id === d.target_service_id)?.name ?? d.target_service_id,
      type: d.dependency_type,
    })),
    newly_added_item: params.newItemContext ?? null,
    user_sketch_or_notes: params.sketchText ?? null,
    has_drawn_image: Boolean(params.sketchImageBase64),
  },
  null,
  2,
)}

Return strictly JSON:
{
  "understood_components": [
    { "name": "string", "tier": "web|api|database|cache|worker|security|intelligence|messaging|edge|core", "role_summary": "short plain English summary", "x_pct": 0..100, "y_pct": 0..100, "is_new": boolean }
  ],
  "paths": [
    { "source_name": "string", "target_name": "string", "dependency_type": "sync_http|async_queue|database|auth|inference", "criticality": "critical|high|medium|low", "short_label": "2-4 words", "plain_reason": "short plain English sentence" }
  ],
  "overall_explanation": "1 short plain-English sentence summarizing how traffic flows."
}`;

  // 1. Try Gemini Vision / Text first if key exists
  const geminiKey = process.env.GEMINI_API_KEY?.trim();
  if (geminiKey) {
    try {
      const { text, model } = await callGeminiTopologyVision({
        apiKey: geminiKey,
        prompt,
        imageBase64: params.sketchImageBase64,
      });
      const jsonText = extractAdaptionJsonObject(text);
      const parsed = AiTopologyPlanSchema.safeParse(JSON.parse(jsonText));
      if (parsed.success && (parsed.data.paths.length > 0 || parsed.data.understood_components.length > 0)) {
        return {
          plan: parsed.data,
          providerModel: model,
          mode: params.sketchImageBase64 ? "gemini_vision" : "gemini_text",
        };
      }
    } catch {
      // Fall through cleanly to Adaption AI or deterministic inference
    }
  }

  // 2. Try Adaption AI (for text/component inference if image wasn't essential or Gemini unavailable)
  const adaptionKey = process.env.ADAPTION_API_KEY?.trim();
  if (isAdaptionConfigured() && adaptionKey && !params.sketchImageBase64) {
    try {
      const res = await callAdaptionResponsesApi({
        apiKey: adaptionKey,
        model: ADAPTION_DEFAULT_MODEL,
        instructions: prompt,
        input: "Generate the JSON topology understanding and paths now.",
      });
      const jsonText = extractAdaptionJsonObject(res.text);
      const parsed = AiTopologyPlanSchema.safeParse(JSON.parse(jsonText));
      if (parsed.success && (parsed.data.paths.length > 0 || parsed.data.understood_components.length > 0)) {
        return {
          plan: parsed.data,
          providerModel: res.model,
          mode: "adaption_text",
        };
      }
    } catch {
      // Fall through cleanly to deterministic engine
    }
  }

  // 3. Deterministic fallback — always works cleanly offline & in Vitest
  const parsedSketch = params.sketchText
    ? parseTextArchitectureSketch(params.sketchText)
    : { nodes: [], edges: [] };

  const components: AiTopologyPlan["understood_components"] = [
    ...params.existingServices.map((s) => {
      const cls = classifyComponentRole(s);
      return {
        name: s.name,
        tier: cls.defaultTier,
        role_summary: cls.summary,
        is_new: false,
      };
    }),
  ];

  const existingKeys = new Set(components.map((c) => normalizeNodeKey(c.name)));
  if (params.allowCreateNewNodes) {
    parsedSketch.nodes.forEach((n, idx) => {
      const key = normalizeNodeKey(n.name);
      if (!existingKeys.has(key)) {
        existingKeys.add(key);
        components.push({
          name: n.name,
          tier: n.tier,
          role_summary: n.description,
          x_pct: 15 + ((idx % 4) * 24),
          y_pct: 25 + Math.floor(idx / 4) * 35,
          is_new: true,
        });
      }
    });
  }

  // Build synthetic MonitoredService descriptors so deterministic path engine can connect everything
  const syntheticServices: MonitoredService[] = components.map((c, idx) => {
    const existing = params.existingServices.find(
      (s) => normalizeNodeKey(s.name) === normalizeNodeKey(c.name),
    );
    if (existing) return existing;
    return {
      id: `virtual-${idx}`,
      workspace_id: params.existingServices[0]?.workspace_id ?? "ws",
      slug: normalizeNodeKey(c.name) || `node-${idx}`,
      name: c.name,
      tier: c.tier,
      endpoint_url: null,
      status: "healthy",
      availability: 100,
      latency_ms: 15,
      cpu_pct: 12,
      memory_pct: 24,
      error_rate_pct: 0,
      throughput_rps: 50,
      replica_count: 1,
      active_version: "v1.0.0",
      previous_stable_version: "v1.0.0",
      last_checked_at: new Date().toISOString(),
      metadata: { architecture_summary: c.role_summary },
    };
  });

  const detEdges = inferArchitecturePathsDeterministic(
    syntheticServices,
    params.existingDependencies,
  );
  const bySynthId = new Map(syntheticServices.map((s) => [s.id, s]));

  const paths: AiTopologyPlan["paths"] = [
    ...parsedSketch.edges.map((e) => ({
      source_name: e.sourceName,
      target_name: e.targetName,
      dependency_type: e.dependencyType,
      criticality: e.criticality,
      short_label: e.label.slice(0, 36),
      plain_reason: e.reason.slice(0, 160),
    })),
    ...detEdges.map((e) => ({
      source_name: bySynthId.get(e.sourceServiceId)?.name ?? e.sourceServiceId,
      target_name: bySynthId.get(e.targetServiceId)?.name ?? e.targetServiceId,
      dependency_type: e.dependencyType,
      criticality: e.criticality,
      short_label: e.label.slice(0, 36),
      plain_reason: e.reason.slice(0, 160),
    })),
  ];

  return {
    plan: {
      understood_components: components,
      paths,
      overall_explanation:
        paths.length > 0
          ? `Connected ${paths.length} path(s) across ${components.length} system components.`
          : "Analyzed workspace components.",
    },
    providerModel: "sentinel-arch-engine-v1",
    mode: "deterministic",
  };
}

function makeSlug(name: string, idx = 0): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36);
  const suffix = `${Date.now().toString(36).slice(-4)}${idx > 0 ? idx : ""}`;
  return `${base || "component"}-${suffix}`;
}

function matchExistingService(
  services: MonitoredService[],
  candidateName: string,
): MonitoredService | undefined {
  const targetKey = normalizeNodeKey(candidateName);
  if (!targetKey) return undefined;
  return (
    services.find((s) => normalizeNodeKey(s.name) === targetKey) ??
    services.find((s) => normalizeNodeKey(s.slug) === targetKey) ??
    services.find((s) => {
      const k = normalizeNodeKey(s.name);
      return (k.length >= 4 && targetKey.includes(k)) || (targetKey.length >= 4 && k.includes(targetKey));
    })
  );
}

/**
 * Applies an AI or deterministic topology plan to Supabase:
 * - Optionally creates new custom/drawn services
 * - Persists inferred `service_dependencies` rows (no self-loops / duplicates / reverse cycles)
 * - Stores readable `path_meta` labels & `component_role` inside `monitored_services.metadata`
 */
export async function applyTopologyPlanToWorkspace(params: {
  supabase: SupabaseClient;
  workspaceId: string;
  actorId: string;
  actorName: string;
  origin: "ai" | "drawing" | "manual";
  allowCreateNewNodes: boolean;
  focusServiceIds?: string[];
  plan: AiTopologyPlan;
  providerModel: string;
  newItemContext?: { name: string; tier?: string; description?: string; endpointUrl?: string | null };
}): Promise<{
  createdServices: MonitoredService[];
  addedDependenciesCount: number;
  servicesTotal: number;
}> {
  const { supabase, workspaceId } = params;

  const [{ data: existingSvcs }, { data: existingDeps }] = await Promise.all([
    supabase
      .from("monitored_services")
      .select("*")
      .eq("workspace_id", workspaceId)
      .order("name", { ascending: true }),
    supabase
      .from("service_dependencies")
      .select("*")
      .eq("workspace_id", workspaceId),
  ]);

  const services = [...((existingSvcs ?? []) as MonitoredService[])];
  const dependencies = [...((existingDeps ?? []) as ServiceDependency[])];
  const createdServices: MonitoredService[] = [];

  // 1. Create any new nodes understood from drawing/prompt when allowed
  if (params.allowCreateNewNodes) {
    let idx = 0;
    for (const comp of params.plan.understood_components) {
      if (matchExistingService(services, comp.name)) continue;
      idx += 1;
      const cls = classifyComponentRole({
        name: comp.name,
        tier: comp.tier,
        description: comp.role_summary,
      });
      const topologyPos =
        typeof comp.x_pct === "number" && typeof comp.y_pct === "number"
          ? {
              x: Math.round(40 + (comp.x_pct / 100) * 860),
              y: Math.round(35 + (comp.y_pct / 100) * 340),
            }
          : undefined;

      const { data: inserted, error: insErr } = await supabase
        .from("monitored_services")
        .insert({
          workspace_id: workspaceId,
          slug: makeSlug(comp.name, idx),
          name: comp.name.trim().slice(0, 60),
          tier: comp.tier || cls.defaultTier,
          endpoint_url: null,
          telemetry_mode: "external_push",
          status: "healthy",
          availability: 100,
          latency_ms: 14,
          cpu_pct: 12,
          memory_pct: 22,
          error_rate_pct: 0,
          throughput_rps: 45,
          replica_count: 1,
          active_version: "v1.0.0",
          previous_stable_version: "v1.0.0",
          metadata: {
            virtual_topology_node: true,
            component_role: cls.role,
            friendly_role_label: cls.friendlyRoleLabel,
            architecture_summary: comp.role_summary || cls.summary,
            connected_by: params.actorName,
            ...(topologyPos ? { topology_pos: topologyPos } : {}),
          },
        })
        .select("*")
        .single();

      if (!insErr && inserted) {
        const svc = inserted as MonitoredService;
        services.push(svc);
        createdServices.push(svc);
      }
    }
  }

  // 2. Gather edges from AI plan + safety net from deterministic engine so nothing stays orphaned
  const existingPairSet = new Set(
    dependencies.map((d) => `${d.source_service_id}->${d.target_service_id}`),
  );
  const reversePairSet = new Set(
    dependencies.map((d) => `${d.target_service_id}->${d.source_service_id}`),
  );

  const candidateEdges: SuggestedEdge[] = [];
  for (const p of params.plan.paths) {
    const src = matchExistingService(services, p.source_name);
    const tgt = matchExistingService(services, p.target_name);
    if (!src || !tgt || src.id === tgt.id) continue;
    candidateEdges.push({
      sourceServiceId: src.id,
      targetServiceId: tgt.id,
      dependencyType: VALID_DEP_TYPES.has(p.dependency_type)
        ? p.dependency_type
        : "sync_http",
      criticality: VALID_CRITICALITIES.has(p.criticality)
        ? p.criticality
        : "high",
      label: p.short_label,
      reason: p.plain_reason,
      origin: params.origin,
    });
  }

  // Add deterministic fallback paths for any newly added or disconnected services
  const createdIds = createdServices.map((s) => s.id);
  const effectiveFocus = params.focusServiceIds?.length
    ? Array.from(new Set([...params.focusServiceIds, ...createdIds]))
    : createdIds.length
      ? createdIds
      : undefined;

  const syntheticDepsFromPlan: ServiceDependency[] = [
    ...dependencies,
    ...candidateEdges.map((e, i) => ({
      id: `plan-${i}`,
      source_service_id: e.sourceServiceId,
      target_service_id: e.targetServiceId,
      dependency_type: e.dependencyType,
      criticality: e.criticality,
    })),
  ];

  const safetyEdges = inferArchitecturePathsDeterministic(
    services,
    syntheticDepsFromPlan,
    effectiveFocus,
  );
  const combinedEdges = [...candidateEdges, ...safetyEdges];

  const toInsertRows: Array<{
    workspace_id: string;
    source_service_id: string;
    target_service_id: string;
    dependency_type: ValidDependencyType;
    criticality: ValidCriticality;
  }> = [];
  const pathMetaUpdates = new Map<string, Record<string, PathMetadataEntry>>();

  for (const edge of combinedEdges) {
    const key = `${edge.sourceServiceId}->${edge.targetServiceId}`;
    const rev = `${edge.targetServiceId}->${edge.sourceServiceId}`;
    if (existingPairSet.has(key) || reversePairSet.has(key) || existingPairSet.has(rev)) {
      continue;
    }
    existingPairSet.add(key);
    toInsertRows.push({
      workspace_id: workspaceId,
      source_service_id: edge.sourceServiceId,
      target_service_id: edge.targetServiceId,
      dependency_type: edge.dependencyType,
      criticality: edge.criticality,
    });
    const curMap = pathMetaUpdates.get(edge.sourceServiceId) ?? {};
    curMap[edge.targetServiceId] = {
      label: edge.label,
      reason: edge.reason,
      origin: edge.origin,
    };
    pathMetaUpdates.set(edge.sourceServiceId, curMap);
  }

  let addedDependenciesCount = 0;
  if (toInsertRows.length > 0) {
    const { data: insertedDeps, error: depErr } = await supabase
      .from("service_dependencies")
      .upsert(toInsertRows, {
        onConflict: "workspace_id,source_service_id,target_service_id",
        ignoreDuplicates: true,
      })
      .select("id");
    if (!depErr) {
      addedDependenciesCount = insertedDeps?.length ?? toInsertRows.length;
    }
  }

  // 3. Persist enriched role summaries & path_meta onto services' metadata JSONB
  for (const svc of services) {
    const aiComp = params.plan.understood_components.find(
      (c) => normalizeNodeKey(c.name) === normalizeNodeKey(svc.name),
    );
    const cls = classifyComponentRole(svc);
    const addedMeta = pathMetaUpdates.get(svc.id);
    const existingMeta = (svc.metadata ?? {}) as Record<string, unknown>;
    const existingPathMeta =
      (existingMeta.path_meta as Record<string, PathMetadataEntry> | undefined) ?? {};

    const nextMeta: Record<string, unknown> = {
      ...existingMeta,
      component_role: existingMeta.component_role ?? cls.role,
      friendly_role_label: existingMeta.friendly_role_label ?? cls.friendlyRoleLabel,
      architecture_summary:
        aiComp?.role_summary || existingMeta.architecture_summary || cls.summary,
      ...(addedMeta
        ? {
            path_meta: {
              ...existingPathMeta,
              ...addedMeta,
            },
          }
        : {}),
    };

    await supabase
      .from("monitored_services")
      .update({ metadata: nextMeta })
      .eq("id", svc.id)
      .eq("workspace_id", workspaceId);
  }

  if (createdServices.length > 0 || addedDependenciesCount > 0) {
    await supabase.from("audit_logs").insert({
      workspace_id: workspaceId,
      actor_id: params.actorId,
      actor_name: params.actorName,
      event_type:
        params.origin === "drawing" ? "TOPOLOGY_SKETCH_APPLIED" : "TOPOLOGY_PATHS_INFERRED",
      summary: `Topology AI (${params.providerModel}) understood ${services.length} component(s), added ${createdServices.length} node(s), and connected ${addedDependenciesCount} path(s).`,
      details: {
        created_services: createdServices.map((s) => s.name),
        added_paths: addedDependenciesCount,
        model: params.providerModel,
      },
    });
  }

  return {
    createdServices,
    addedDependenciesCount,
    servicesTotal: services.length,
  };
}
