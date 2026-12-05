import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getWorkspaceSession } from "@/lib/supabase/server";
import { validateSafeExternalHttpsUrl } from "@/lib/sentinel/ssrf-guard";
import { probeAndIngestService } from "@/lib/sentinel/live-probe";
import { sanitizeServiceForClient } from "@/lib/sentinel/cloud-control";
import { isValidUuid, safeErrorResponse } from "@/lib/sentinel/security";
import {
  analyzeTopologyWithAI,
  applyTopologyPlanToWorkspace,
  classifyComponentRole,
  type PathMetadataEntry,
} from "@/lib/sentinel/topology-intelligence";
import type { MonitoredService, ServiceDependency } from "@/lib/sentinel/types";

const DependencyTypeSchema = z.enum([
  "sync_http",
  "async_queue",
  "database",
  "auth",
  "inference",
]);

const CriticalitySchema = z.enum(["critical", "high", "medium", "low"]);

const TopologyActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("infer_paths"),
  }),
  z.object({
    action: z.literal("add_component"),
    name: z.string().trim().min(2).max(60),
    tier: z.string().trim().min(2).max(24).optional(),
    description: z.string().trim().max(240).optional().or(z.literal("")),
    endpointUrl: z.string().trim().max(500).optional().or(z.literal("")),
    position: z
      .object({ x: z.number().min(-5000).max(5000), y: z.number().min(-5000).max(5000) })
      .optional(),
  }),
  z.object({
    action: z.literal("connect_path"),
    sourceServiceId: z.string().uuid(),
    targetServiceId: z.string().uuid(),
    dependencyType: DependencyTypeSchema.default("sync_http"),
    criticality: CriticalitySchema.default("high"),
    label: z.string().trim().min(2).max(36).optional(),
    reason: z.string().trim().max(200).optional(),
  }),
  z.object({
    action: z.literal("update_path"),
    dependencyId: z.string().uuid(),
    dependencyType: DependencyTypeSchema.optional(),
    criticality: CriticalitySchema.optional(),
    label: z.string().trim().min(2).max(36).optional(),
    reason: z.string().trim().max(200).optional(),
  }),
  z.object({
    action: z.literal("save_layout"),
    positions: z
      .array(
        z.object({
          serviceId: z.string().uuid(),
          x: z.number().min(-5000).max(5000),
          y: z.number().min(-5000).max(5000),
        }),
      )
      .max(60)
      .optional(),
    clearPositions: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("understand_drawing"),
    sketchText: z.string().trim().max(2000).optional().or(z.literal("")),
    imageBase64: z.string().max(2_600_000).optional().or(z.literal("")),
    apply: z.boolean().default(true),
  }),
]);

function makeUniqueSlug(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 38);
  return `${base || "node"}-${Date.now().toString(36).slice(-4)}`;
}

export async function POST(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return safeErrorResponse(400, "Invalid JSON payload.", "INVALID_JSON");
  }

  const parsed = TopologyActionSchema.safeParse(body);
  if (!parsed.success) {
    return safeErrorResponse(
      400,
      parsed.error.issues.map((i) => i.message).join("; "),
      "VALIDATION_ERROR",
    );
  }

  const { supabase, workspace, member, user } = session;
  const payload = parsed.data;

  // 1. Auto-analyze existing services & connect all logical paths
  if (payload.action === "infer_paths") {
    const [{ data: svcRows }, { data: depRows }] = await Promise.all([
      supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .order("name", { ascending: true }),
      supabase
        .from("service_dependencies")
        .select("*")
        .eq("workspace_id", workspace.id),
    ]);

    const services = (svcRows ?? []) as MonitoredService[];
    const dependencies = (depRows ?? []) as ServiceDependency[];

    if (services.length < 2) {
      return NextResponse.json({
        ok: true,
        addedPaths: 0,
        explanation: "Add at least 2 components to connect paths automatically.",
      });
    }

    const analysis = await analyzeTopologyWithAI({
      existingServices: services,
      existingDependencies: dependencies,
      allowCreateNewNodes: false,
    });

    const applied = await applyTopologyPlanToWorkspace({
      supabase,
      workspaceId: workspace.id,
      actorId: user.id,
      actorName: member.display_name,
      origin: "ai",
      allowCreateNewNodes: false,
      plan: analysis.plan,
      providerModel: analysis.providerModel,
    });

    return NextResponse.json({
      ok: true,
      mode: analysis.mode,
      model: analysis.providerModel,
      addedPaths: applied.addedDependenciesCount,
      explanation: analysis.plan.overall_explanation,
    });
  }

  // 2. Add any component (web app, backend API, DB, cache, queue, payment, AI, custom) and auto-wire paths
  if (payload.action === "add_component") {
    let validEndpoint: string | null = null;
    if (payload.endpointUrl) {
      const check = await validateSafeExternalHttpsUrl(payload.endpointUrl);
      if (!check.valid) {
        return safeErrorResponse(400, check.reason, "INVALID_ENDPOINT_URL");
      }
      validEndpoint = check.url.toString();
    }

    const cls = classifyComponentRole({
      name: payload.name,
      tier: payload.tier,
      endpointUrl: validEndpoint,
      description: payload.description || undefined,
    });

    const slug = makeUniqueSlug(payload.name);
    const { data: created, error: createErr } = await supabase
      .from("monitored_services")
      .insert({
        workspace_id: workspace.id,
        slug,
        name: payload.name,
        tier: payload.tier || cls.defaultTier,
        endpoint_url: validEndpoint,
        telemetry_mode: validEndpoint ? "external_probe" : "external_push",
        status: "healthy",
        availability: 100,
        latency_ms: validEndpoint ? 0 : 12,
        cpu_pct: validEndpoint ? 0 : 10,
        memory_pct: validEndpoint ? 0 : 20,
        error_rate_pct: 0,
        throughput_rps: validEndpoint ? 0 : 40,
        replica_count: 1,
        active_version: "v1.0.0",
        previous_stable_version: "v1.0.0",
        metadata: {
          virtual_topology_node: !validEndpoint,
          component_role: cls.role,
          friendly_role_label: cls.friendlyRoleLabel,
          architecture_summary: payload.description?.trim() || cls.summary,
          connected_by: member.display_name,
          ...(payload.position ? { topology_pos: payload.position } : {}),
        },
      })
      .select("*")
      .single();

    if (createErr || !created) {
      return safeErrorResponse(
        500,
        `Failed to add component: ${createErr?.message ?? "unknown"}`,
        "CREATE_FAILED",
      );
    }

    const createdService = created as MonitoredService;

    if (validEndpoint) {
      await probeAndIngestService({
        supabase,
        workspace,
        service: createdService,
        appOrigin: req.nextUrl.origin,
        actorName: member.display_name,
      });
    }

    const [{ data: svcRows }, { data: depRows }] = await Promise.all([
      supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .order("name", { ascending: true }),
      supabase
        .from("service_dependencies")
        .select("*")
        .eq("workspace_id", workspace.id),
    ]);

    const analysis = await analyzeTopologyWithAI({
      existingServices: (svcRows ?? []) as MonitoredService[],
      existingDependencies: (depRows ?? []) as ServiceDependency[],
      newItemContext: {
        name: payload.name,
        tier: cls.defaultTier,
        description: payload.description?.trim() || cls.summary,
        endpointUrl: validEndpoint,
      },
      allowCreateNewNodes: false,
    });

    const applied = await applyTopologyPlanToWorkspace({
      supabase,
      workspaceId: workspace.id,
      actorId: user.id,
      actorName: member.display_name,
      origin: "ai",
      allowCreateNewNodes: false,
      focusServiceIds: [createdService.id],
      plan: analysis.plan,
      providerModel: analysis.providerModel,
    });

    const { data: refreshed } = await supabase
      .from("monitored_services")
      .select("*")
      .eq("id", createdService.id)
      .single();

    return NextResponse.json({
      ok: true,
      service: sanitizeServiceForClient((refreshed ?? createdService) as MonitoredService),
      roleLabel: cls.friendlyRoleLabel,
      addedPaths: applied.addedDependenciesCount,
      explanation: analysis.plan.overall_explanation,
    });
  }

  // 3. Connect two nodes manually (dragging handle to handle on canvas)
  if (payload.action === "connect_path") {
    if (payload.sourceServiceId === payload.targetServiceId) {
      return safeErrorResponse(400, "Cannot connect a node to itself.", "VALIDATION_ERROR");
    }

    const [{ data: src }, { data: tgt }] = await Promise.all([
      supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .eq("id", payload.sourceServiceId)
        .maybeSingle(),
      supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .eq("id", payload.targetServiceId)
        .maybeSingle(),
    ]);

    if (!src || !tgt) {
      return safeErrorResponse(404, "Selected node not found in workspace.", "NOT_FOUND");
    }

    const tgtRole = classifyComponentRole(tgt as MonitoredService).role;
    const inferredType =
      payload.dependencyType ||
      (tgtRole === "database"
        ? "database"
        : tgtRole === "auth"
          ? "auth"
          : tgtRole === "ai"
            ? "inference"
            : tgtRole === "worker" || tgtRole === "messaging"
              ? "async_queue"
              : "sync_http");

    const { data: dep, error: depErr } = await supabase
      .from("service_dependencies")
      .upsert(
        {
          workspace_id: workspace.id,
          source_service_id: payload.sourceServiceId,
          target_service_id: payload.targetServiceId,
          dependency_type: inferredType,
          criticality: payload.criticality,
        },
        { onConflict: "workspace_id,source_service_id,target_service_id" },
      )
      .select("*")
      .single();

    if (depErr || !dep) {
      return safeErrorResponse(500, "Failed to save path.", "CREATE_FAILED");
    }

    const srcMeta = ((src as MonitoredService).metadata ?? {}) as Record<string, unknown>;
    const existingPathMeta =
      (srcMeta.path_meta as Record<string, PathMetadataEntry> | undefined) ?? {};
    const label =
      payload.label ||
      (inferredType === "database"
        ? "Stores Data"
        : inferredType === "auth"
          ? "Login Check"
          : inferredType === "inference"
            ? "AI Request"
            : inferredType === "async_queue"
              ? "Async Task"
              : "Connected Path");
    const reason =
      payload.reason ||
      `${(src as MonitoredService).name} sends traffic directly to ${(tgt as MonitoredService).name}.`;

    await supabase
      .from("monitored_services")
      .update({
        metadata: {
          ...srcMeta,
          path_meta: {
            ...existingPathMeta,
            [payload.targetServiceId]: { label, reason, origin: "manual" },
          },
        },
      })
      .eq("id", payload.sourceServiceId)
      .eq("workspace_id", workspace.id);

    await supabase.from("audit_logs").insert({
      workspace_id: workspace.id,
      actor_id: user.id,
      actor_name: member.display_name,
      event_type: "TOPOLOGY_PATH_CONNECTED",
      summary: `Connected ${(src as MonitoredService).name} -> ${(tgt as MonitoredService).name} (${label}).`,
      details: { dependency_id: dep.id, type: inferredType, criticality: payload.criticality },
    });

    return NextResponse.json({ ok: true, dependency: dep });
  }

  // 4. Update existing edge attributes
  if (payload.action === "update_path") {
    const { data: existingDep } = await supabase
      .from("service_dependencies")
      .select("*")
      .eq("workspace_id", workspace.id)
      .eq("id", payload.dependencyId)
      .maybeSingle();

    if (!existingDep) {
      return safeErrorResponse(404, "Path not found.", "NOT_FOUND");
    }

    if (payload.dependencyType || payload.criticality) {
      await supabase
        .from("service_dependencies")
        .update({
          ...(payload.dependencyType ? { dependency_type: payload.dependencyType } : {}),
          ...(payload.criticality ? { criticality: payload.criticality } : {}),
        })
        .eq("id", payload.dependencyId)
        .eq("workspace_id", workspace.id);
    }

    if (payload.label || payload.reason) {
      const { data: src } = await supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .eq("id", existingDep.source_service_id)
        .maybeSingle();
      if (src) {
        const srcMeta = ((src as MonitoredService).metadata ?? {}) as Record<string, unknown>;
        const existingPathMeta =
          (srcMeta.path_meta as Record<string, PathMetadataEntry> | undefined) ?? {};
        const prev = existingPathMeta[String(existingDep.target_service_id)];
        await supabase
          .from("monitored_services")
          .update({
            metadata: {
              ...srcMeta,
              path_meta: {
                ...existingPathMeta,
                [String(existingDep.target_service_id)]: {
                  label: payload.label ?? prev?.label ?? "Connected Path",
                  reason: payload.reason ?? prev?.reason ?? "Connected system path.",
                  origin: prev?.origin ?? "manual",
                },
              },
            },
          })
          .eq("id", existingDep.source_service_id)
          .eq("workspace_id", workspace.id);
      }
    }

    return NextResponse.json({ ok: true });
  }

  // 5. Save or reset dragged positions
  if (payload.action === "save_layout") {
    const { data: svcRows } = await supabase
      .from("monitored_services")
      .select("*")
      .eq("workspace_id", workspace.id);
    const byId = new Map(((svcRows ?? []) as MonitoredService[]).map((s) => [s.id, s]));

    if (payload.clearPositions) {
      for (const svc of byId.values()) {
        if (!svc.metadata?.topology_pos) continue;
        const nextMeta = { ...(svc.metadata ?? {}) };
        delete nextMeta.topology_pos;
        await supabase
          .from("monitored_services")
          .update({ metadata: nextMeta })
          .eq("id", svc.id)
          .eq("workspace_id", workspace.id);
      }
      return NextResponse.json({ ok: true, reset: true });
    }

    for (const pos of payload.positions ?? []) {
      const svc = byId.get(pos.serviceId);
      if (!svc) continue;
      await supabase
        .from("monitored_services")
        .update({
          metadata: {
            ...(svc.metadata ?? {}),
            topology_pos: { x: Math.round(pos.x), y: Math.round(pos.y) },
          },
        })
        .eq("id", pos.serviceId)
        .eq("workspace_id", workspace.id);
    }

    return NextResponse.json({ ok: true });
  }

  // 6. Understand hand-drawn sketch image + diagram notes and add components + paths
  if (payload.action === "understand_drawing") {
    if (!payload.sketchText?.trim() && !payload.imageBase64?.trim()) {
      return safeErrorResponse(
        400,
        "Draw something on the sketch canvas or describe your diagram first.",
        "VALIDATION_ERROR",
      );
    }

    const [{ data: svcRows }, { data: depRows }] = await Promise.all([
      supabase
        .from("monitored_services")
        .select("*")
        .eq("workspace_id", workspace.id)
        .order("name", { ascending: true }),
      supabase
        .from("service_dependencies")
        .select("*")
        .eq("workspace_id", workspace.id),
    ]);

    const services = (svcRows ?? []) as MonitoredService[];
    const dependencies = (depRows ?? []) as ServiceDependency[];

    const analysis = await analyzeTopologyWithAI({
      existingServices: services,
      existingDependencies: dependencies,
      sketchText: payload.sketchText || undefined,
      sketchImageBase64: payload.imageBase64 || undefined,
      allowCreateNewNodes: true,
    });

    if (!payload.apply) {
      return NextResponse.json({
        ok: true,
        preview: analysis.plan,
        mode: analysis.mode,
        model: analysis.providerModel,
      });
    }

    const applied = await applyTopologyPlanToWorkspace({
      supabase,
      workspaceId: workspace.id,
      actorId: user.id,
      actorName: member.display_name,
      origin: "drawing",
      allowCreateNewNodes: true,
      plan: analysis.plan,
      providerModel: analysis.providerModel,
    });

    return NextResponse.json({
      ok: true,
      mode: analysis.mode,
      model: analysis.providerModel,
      createdCount: applied.createdServices.length,
      createdNames: applied.createdServices.map((s) => s.name),
      addedPaths: applied.addedDependenciesCount,
      explanation: analysis.plan.overall_explanation,
    });
  }

  return safeErrorResponse(400, "Unsupported action.", "VALIDATION_ERROR");
}

export async function DELETE(req: NextRequest) {
  const session = await getWorkspaceSession(req.headers.get("x-workspace-id"));
  if (!session) {
    return safeErrorResponse(401, "Authentication required.", "UNAUTHORIZED");
  }
  if (!session.canOperate) {
    return safeErrorResponse(403, "Operator privileges required.", "FORBIDDEN");
  }

  const depId = req.nextUrl.searchParams.get("dependencyId");
  if (!depId || !isValidUuid(depId)) {
    return safeErrorResponse(400, "Valid dependencyId query parameter required.", "VALIDATION_ERROR");
  }

  const { supabase, workspace, member, user } = session;
  const { data: existing } = await supabase
    .from("service_dependencies")
    .select("*")
    .eq("workspace_id", workspace.id)
    .eq("id", depId)
    .maybeSingle();

  if (!existing) {
    return safeErrorResponse(404, "Topology path not found.", "NOT_FOUND");
  }

  const { error } = await supabase
    .from("service_dependencies")
    .delete()
    .eq("workspace_id", workspace.id)
    .eq("id", depId);

  if (error) {
    return safeErrorResponse(500, "Failed to remove path.", "DELETE_FAILED");
  }

  await supabase.from("audit_logs").insert({
    workspace_id: workspace.id,
    actor_id: user.id,
    actor_name: member.display_name,
    event_type: "TOPOLOGY_PATH_REMOVED",
    summary: `Removed topology path (${depId.slice(0, 8)}).`,
    details: { dependency_id: depId },
  });

  return NextResponse.json({ ok: true });
}
