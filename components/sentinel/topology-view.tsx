"use client";

import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  getSmoothStepPath,
  type Connection,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
  type OnNodesChange,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Activity,
  ArrowRight,
  Box,
  Cpu,
  CreditCard,
  Database,
  Eraser,
  Globe,
  Layers,
  LayoutGrid,
  Link2,
  Mail,
  PenTool,
  Plus,
  RotateCcw,
  Server,
  Shield,
  Sparkles,
  Trash2,
  Wand2,
  Workflow,
  Zap,
} from "lucide-react";
import { Modal, StatusPill } from "./ui-helpers";
import type { DashboardPayload } from "./overview-view";
import {
  classifyComponentRole,
  computeLayeredTopologyPositions,
  type ArchitectureRole,
  type PathMetadataEntry,
} from "@/lib/sentinel/topology-intelligence";
import type { MonitoredService } from "@/lib/sentinel/types";

interface TopologyNodeData extends Record<string, unknown> {
  service: MonitoredService;
  role: ArchitectureRole;
  roleLabel: string;
  summary: string;
  hostLabel: string;
  upstreamCount: number;
  downstreamCount: number;
  isSelected: boolean;
  isImpacted: boolean;
}

interface TopologyEdgeData extends Record<string, unknown> {
  dependencyId: string;
  label: string;
  reason: string;
  dependencyType: string;
  criticality: string;
  degraded: boolean;
  unhealthy: boolean;
  selected: boolean;
  onSelectEdge: (dependencyId: string) => void;
}

type FlowNode = Node<TopologyNodeData, "serviceNode">;
type FlowEdge = Edge<TopologyEdgeData, "pathEdge">;

function renderRoleIcon(role: ArchitectureRole, size = 14) {
  switch (role) {
    case "frontend":
      return <Globe size={size} />;
    case "gateway":
      return <Layers size={size} />;
    case "auth":
      return <Shield size={size} />;
    case "api":
      return <Server size={size} />;
    case "ai":
      return <Sparkles size={size} />;
    case "worker":
      return <Workflow size={size} />;
    case "payment":
      return <CreditCard size={size} />;
    case "messaging":
      return <Mail size={size} />;
    case "cache":
      return <Zap size={size} />;
    case "database":
      return <Database size={size} />;
    case "analytics":
      return <Activity size={size} />;
    default:
      return <Box size={size} />;
  }
}

const DEP_TYPE_LABELS: Record<string, string> = {
  sync_http: "API / Web Call",
  database: "Database Query",
  auth: "Login / Auth",
  async_queue: "Background Job",
  inference: "AI Request",
};

const TopologyServiceNode = memo(function TopologyServiceNode({
  data,
}: NodeProps<FlowNode>) {
  const { service, role, roleLabel, hostLabel, upstreamCount, downstreamCount, isSelected, isImpacted } =
    data;
  const status = service.status;
  const statusDotColor =
    status === "unhealthy"
      ? "var(--red)"
      : status === "degraded"
        ? "var(--amber)"
        : status === "recovering"
          ? "var(--teal)"
          : "var(--green)";

  const borderColor = isSelected
    ? "var(--purple)"
    : status === "unhealthy"
      ? "var(--red)"
      : status === "degraded"
        ? "var(--amber)"
        : status === "recovering"
          ? "var(--teal)"
          : "color-mix(in srgb, var(--green) 55%, var(--border))";

  const isVirtual = Boolean(service.metadata?.virtual_topology_node) && !service.endpoint_url;

  return (
    <div
      className={`topo-node-card ${isSelected ? "is-selected" : ""} ${
        isImpacted ? "is-impacted" : ""
      }`}
      style={{ borderColor }}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="topo-handle"
        title="Drop incoming connection here"
      />

      <div className="topo-node-head">
        <span className={`topo-role-badge role-${role}`}>
          {renderRoleIcon(role, 12)}
          <span>{roleLabel}</span>
        </span>
        <span className="topo-status-chip">
          <span
            className="topo-status-dot"
            style={{ backgroundColor: statusDotColor }}
          />
          {status === "healthy"
            ? "Healthy"
            : status === "degraded"
              ? "Slow"
              : status === "recovering"
                ? "Fixing"
                : "Down"}
        </span>
      </div>

      <div className="topo-node-title">{service.name}</div>
      <div className="topo-node-sub">{hostLabel}</div>

      <div className="topo-node-metrics">
        <span>
          <small>Speed</small>
          <b>{Math.round(service.latency_ms)} ms</b>
        </span>
        <span>
          <small>CPU</small>
          <b>
            {isVirtual
              ? "Virtual"
              : service.cpu_pct === null
                ? "N/A"
                : `${Math.round(service.cpu_pct)}%`}
          </b>
        </span>
        <span>
          <small>Paths</small>
          <b>
            {upstreamCount} in · {downstreamCount} out
          </b>
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="topo-handle"
        title="Drag to connect to another component"
      />
    </div>
  );
});

const TopologyPathEdge = memo(function TopologyPathEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps<FlowEdge>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 12,
  });

  const strokeColor = data?.selected
    ? "#c4b5fd"
    : data?.unhealthy
      ? "var(--red)"
      : data?.degraded
        ? "var(--amber)"
        : "var(--purple)";

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        interactionWidth={22}
        style={{
          stroke: strokeColor,
          strokeWidth: data?.selected ? 3 : 2,
          strokeDasharray: data?.degraded || data?.unhealthy ? "6 4" : undefined,
        }}
      />
      <EdgeLabelRenderer>
        <button
          type="button"
          className={`topo-edge-pill ${data?.selected ? "selected" : ""} ${
            data?.unhealthy ? "unhealthy" : data?.degraded ? "degraded" : ""
          }`}
          style={{
            transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
          }}
          onClick={(e) => {
            e.stopPropagation();
            data?.onSelectEdge(id);
          }}
        >
          {data?.label || "Connected Path"}
        </button>
      </EdgeLabelRenderer>
    </>
  );
});

const NODE_TYPES = { serviceNode: TopologyServiceNode };
const EDGE_TYPES = { pathEdge: TopologyPathEdge };

function getHostDisplay(svc: MonitoredService, fallbackSummary: string): string {
  if (svc.endpoint_url?.startsWith("https://")) {
    try {
      return new URL(svc.endpoint_url).host;
    } catch {
      return svc.endpoint_url;
    }
  }
  return fallbackSummary.slice(0, 48);
}

export function TopologyView({
  data,
  onSelectService,
  onRefreshDashboard,
  onNotify,
}: {
  data: DashboardPayload;
  onSelectService: (s: MonitoredService) => void;
  onRefreshDashboard?: () => Promise<void>;
  onNotify?: (kind: "success" | "error" | "info", message: string) => void;
}) {
  const notify = useCallback(
    (kind: "success" | "error" | "info", message: string) => {
      onNotify?.(kind, message);
    },
    [onNotify],
  );

  const [selectedNodeId, setSelectedNodeId] = useState(
    data.services[0]?.id || "",
  );
  const [selectedEdgeId, setSelectedEdgeId] = useState<string>("");

  const [inferring, setInferring] = useState(false);
  const [arranging, setArranging] = useState(false);

  // Add Anything Modal State
  const [addOpen, setAddOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newTier, setNewTier] = useState("api");
  const [newDescription, setNewDescription] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [addingNode, setAddingNode] = useState(false);

  // Manual Quick Connect inside Node Inspector
  const [quickTargetId, setQuickTargetId] = useState("");
  const [quickConnectBusy, setQuickConnectBusy] = useState(false);

  // Edge Editor state
  const [edgeLabelDraft, setEdgeLabelDraft] = useState("");
  const [edgeTypeDraft, setEdgeTypeDraft] = useState("sync_http");
  const [edgeCritDraft, setEdgeCritDraft] = useState("high");
  const [savingEdge, setSavingEdge] = useState(false);

  // Draw / Sketch Architecture Modal State
  const [drawOpen, setDrawOpen] = useState(false);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [brushColor, setBrushColor] = useState<"#a78bfa" | "#38bdf8" | "#34d399" | "eraser">(
    "#a78bfa",
  );
  const [sketchNotes, setSketchNotes] = useState("");
  const [hasStrokes, setHasStrokes] = useState(false);
  const isDrawingRef = useRef(false);
  const strokeHistoryRef = useRef<ImageData[]>([]);
  const [understandingDraw, setUnderstandingDraw] = useState(false);
  const [sketchPreview, setSketchPreview] = useState<{
    mode: string;
    model: string;
    explanation: string;
    components: Array<{ name: string; tier: string; role_summary: string; is_new?: boolean }>;
    paths: Array<{ source_name: string; target_name: string; short_label: string; plain_reason: string }>;
  } | null>(null);

  const autoWiredSessionRef = useRef<string>("");

  // Compute smart layered positions (or keep saved positions)
  const positionMap = useMemo(
    () => computeLayeredTopologyPositions(data.services, data.dependencies, false),
    [data.services, data.dependencies],
  );

  const serviceById = useMemo(
    () => new Map(data.services.map((s) => [s.id, s])),
    [data.services],
  );

  const activeNodeId = serviceById.has(selectedNodeId)
    ? selectedNodeId
    : data.services[0]?.id || "";

  const selectedService = serviceById.get(activeNodeId) ?? null;
  const selectedDependency = useMemo(
    () => data.dependencies.find((d) => d.id === selectedEdgeId) ?? null,
    [data.dependencies, selectedEdgeId],
  );

  // Build ReactFlow nodes and edges
  const computedNodes = useMemo<FlowNode[]>(() => {
    const incomingCounts = new Map<string, number>();
    const outgoingCounts = new Map<string, number>();
    const degradedUpstreamSet = new Set<string>();

    for (const d of data.dependencies) {
      outgoingCounts.set(
        d.source_service_id,
        (outgoingCounts.get(d.source_service_id) ?? 0) + 1,
      );
      incomingCounts.set(
        d.target_service_id,
        (incomingCounts.get(d.target_service_id) ?? 0) + 1,
      );
      const tgt = serviceById.get(d.target_service_id);
      if (tgt && (tgt.status === "degraded" || tgt.status === "unhealthy")) {
        degradedUpstreamSet.add(d.source_service_id);
      }
    }

    return data.services.map((s) => {
      const cls = classifyComponentRole(s);
      const roleLabel =
        typeof s.metadata?.friendly_role_label === "string"
          ? s.metadata.friendly_role_label
          : cls.friendlyRoleLabel;
      const summary =
        typeof s.metadata?.architecture_summary === "string"
          ? s.metadata.architecture_summary
          : cls.summary;
      const pos = positionMap.get(s.id) ?? { x: 60, y: 80 };

      return {
        id: s.id,
        type: "serviceNode",
        position: pos,
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          service: s,
          role: (typeof s.metadata?.component_role === "string"
            ? (s.metadata.component_role as ArchitectureRole)
            : cls.role),
          roleLabel,
          summary,
          hostLabel: getHostDisplay(s, summary),
          upstreamCount: incomingCounts.get(s.id) ?? 0,
          downstreamCount: outgoingCounts.get(s.id) ?? 0,
          isSelected: !selectedEdgeId && s.id === activeNodeId,
          isImpacted: degradedUpstreamSet.has(s.id),
        },
      };
    });
  }, [data.services, data.dependencies, positionMap, serviceById, activeNodeId, selectedEdgeId]);

  const handleSelectEdge = useCallback((depId: string) => {
    setSelectedEdgeId(depId);
    const dep = data.dependencies.find((d) => d.id === depId);
    if (dep) {
      const src = serviceById.get(dep.source_service_id);
      const pathMeta = (src?.metadata?.path_meta as Record<string, PathMetadataEntry> | undefined)?.[
        dep.target_service_id
      ];
      setEdgeLabelDraft(
        pathMeta?.label || DEP_TYPE_LABELS[dep.dependency_type] || "Connected Path",
      );
      setEdgeTypeDraft(dep.dependency_type);
      setEdgeCritDraft(dep.criticality);
    }
  }, [data.dependencies, serviceById]);

  const computedEdges = useMemo<FlowEdge[]>(() => {
    return data.dependencies.map((d) => {
      const src = serviceById.get(d.source_service_id);
      const tgt = serviceById.get(d.target_service_id);
      const unhealthy = src?.status === "unhealthy" || tgt?.status === "unhealthy";
      const degraded =
        !unhealthy &&
        (src?.status === "degraded" || tgt?.status === "degraded");

      const pathMeta = (
        src?.metadata?.path_meta as Record<string, PathMetadataEntry> | undefined
      )?.[d.target_service_id];

      const defaultLabel =
        pathMeta?.label || DEP_TYPE_LABELS[d.dependency_type] || "Connected Path";
      const pillText =
        tgt && tgt.latency_ms > 0
          ? `${defaultLabel} · ${Math.round(tgt.latency_ms)} ms`
          : defaultLabel;

      return {
        id: d.id,
        type: "pathEdge",
        source: d.source_service_id,
        target: d.target_service_id,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: d.id === selectedEdgeId
            ? "#c4b5fd"
            : unhealthy
              ? "#ef4444"
              : degraded
                ? "#f59e0b"
                : "#8b5cf6",
        },
        animated: degraded || unhealthy,
        data: {
          dependencyId: d.id,
          label: pillText,
          reason:
            pathMeta?.reason ||
            `${src?.name ?? "Source"} connects to ${tgt?.name ?? "Target"}.`,
          dependencyType: d.dependency_type,
          criticality: d.criticality,
          degraded,
          unhealthy,
          selected: d.id === selectedEdgeId,
          onSelectEdge: handleSelectEdge,
        },
      };
    });
  }, [data.dependencies, serviceById, selectedEdgeId, handleSelectEdge]);

  const [dragPositions, setDragPositions] = useState<
    Record<string, { x: number; y: number }>
  >({});
  const [nodeMeasured, setNodeMeasured] = useState<
    Record<string, { width: number; height: number }>
  >({});

  const nodes = useMemo<FlowNode[]>(
    () =>
      computedNodes.map((n) => {
        const overridePos = dragPositions[n.id];
        const measured = nodeMeasured[n.id];
        return {
          ...n,
          ...(overridePos ? { position: overridePos } : {}),
          ...(measured ? { measured } : {}),
        };
      }),
    [computedNodes, dragPositions, nodeMeasured],
  );

  const onNodesChange: OnNodesChange<FlowNode> = useCallback((changes) => {
    const posUpdates: Record<string, { x: number; y: number }> = {};
    const dimUpdates: Record<string, { width: number; height: number }> = {};
    let hasPos = false;
    let hasDim = false;

    for (const ch of changes.getByType("position")) {
      if (
        ch.position &&
        Number.isFinite(ch.position.x) &&
        Number.isFinite(ch.position.y)
      ) {
        posUpdates[ch.id] = { x: ch.position.x, y: ch.position.y };
        hasPos = true;
      }
    }
    for (const ch of changes.getByType("dimensions")) {
      if (
        ch.dimensions &&
        Number.isFinite(ch.dimensions.width) &&
        Number.isFinite(ch.dimensions.height) &&
        ch.dimensions.width > 0 &&
        ch.dimensions.height > 0
      ) {
        dimUpdates[ch.id] = {
          width: ch.dimensions.width,
          height: ch.dimensions.height,
        };
        hasDim = true;
      }
    }

    if (hasPos) {
      setDragPositions((prev) => ({ ...prev, ...posUpdates }));
    }
    if (hasDim) {
      setNodeMeasured((prev) => ({ ...prev, ...dimUpdates }));
    }
  }, []);

  // Initialize dark dotted sketch canvas when Draw modal opens
  useEffect(() => {
    if (!drawOpen) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.fillStyle = "#0e0d15";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    // Faint guide grid dots
    ctx.fillStyle = "rgba(167, 139, 250, 0.16)";
    for (let x = 20; x < canvas.width; x += 24) {
      for (let y = 20; y < canvas.height; y += 24) {
        ctx.fillRect(x, y, 1.5, 1.5);
      }
    }
    strokeHistoryRef.current = [];
  }, [drawOpen]);

  // Automatically infer missing paths once when user lands on Topology with 2+ services & 0 edges
  const runAutoInferPaths = useCallback(
    async (silent = false) => {
      setInferring(true);
      try {
        const res = await fetch("/api/topology", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "infer_paths" }),
        });
        const json = (await res.json()) as {
          ok?: boolean;
          addedPaths?: number;
          explanation?: string;
          error?: string;
        };
        if (!res.ok) {
          if (!silent) notify("error", json.error || "Could not infer topology paths.");
          return;
        }
        if (json.addedPaths && json.addedPaths > 0) {
          notify(
            "success",
            `AI understood your components and added ${json.addedPaths} path(s).`,
          );
          await onRefreshDashboard?.();
        } else if (!silent) {
          notify(
            "info",
            json.explanation || "All logical paths are already connected.",
          );
        }
      } finally {
        setInferring(false);
      }
    },
    [notify, onRefreshDashboard],
  );

  useEffect(() => {
    if (data.operator.role === "viewer" || data.services.length < 2 || data.dependencies.length > 0) return;
    const signature = `${data.workspace.id}:${data.services.map((s) => s.id).sort().join(",")}`;
    const storageKey = `sentinel-autowired:${signature}`;
    if (autoWiredSessionRef.current === signature) return;
    if (typeof window !== "undefined" && window.sessionStorage.getItem(storageKey)) {
      return;
    }
    autoWiredSessionRef.current = signature;
    if (typeof window !== "undefined") {
      window.sessionStorage.setItem(storageKey, "1");
    }

    let cancelled = false;
    void (async () => {
      try {
        const res = await fetch("/api/topology", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "infer_paths" }),
        });
        if (cancelled || !res.ok) return;
        const json = (await res.json()) as { addedPaths?: number };
        if (!cancelled && json.addedPaths && json.addedPaths > 0) {
          notify(
            "success",
            `AI connected ${json.addedPaths} path(s) between your components.`,
          );
          await onRefreshDashboard?.();
        }
      } catch {
        // Ignore silent auto-wire background errors
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [data.workspace.id, data.services, data.dependencies.length, data.operator.role, notify, onRefreshDashboard]);

  // Persist dragged node position
  const handleNodeDragStop = useCallback(
    async (_: unknown, node: FlowNode) => {
      await fetch("/api/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "save_layout",
          positions: [{ serviceId: node.id, x: node.position.x, y: node.position.y }],
        }),
      });
    },
    [],
  );

  // Drag handle -> handle directly on canvas to draw a new path!
  const handleConnect = useCallback(
    async (connection: Connection) => {
      if (!connection.source || !connection.target || connection.source === connection.target) {
        return;
      }
      const src = serviceById.get(connection.source);
      const tgt = serviceById.get(connection.target);
      const tgtRole = tgt ? classifyComponentRole(tgt).role : "api";
      const inferredType =
        tgtRole === "database"
          ? "database"
          : tgtRole === "auth"
            ? "auth"
            : tgtRole === "ai"
              ? "inference"
              : tgtRole === "worker" || tgtRole === "messaging"
                ? "async_queue"
                : "sync_http";

      const res = await fetch("/api/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "connect_path",
          sourceServiceId: connection.source,
          targetServiceId: connection.target,
          dependencyType: inferredType,
          criticality: "high",
        }),
      });
      if (!res.ok) {
        notify("error", "Could not save drawn path.");
        return;
      }
      notify(
        "success",
        `Added path: ${src?.name ?? "Source"} -> ${tgt?.name ?? "Target"}`,
      );
      await onRefreshDashboard?.();
    },
    [serviceById, notify, onRefreshDashboard],
  );

  async function handleAutoArrange() {
    setArranging(true);
    try {
      setDragPositions({});
      await fetch("/api/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "save_layout", clearPositions: true }),
      });
      notify("info", "Topology arranged cleanly by architecture tier.");
      await onRefreshDashboard?.();
    } finally {
      setArranging(false);
    }
  }

  async function handleAddComponent(e: React.FormEvent) {
    e.preventDefault();
    setAddingNode(true);
    try {
      const res = await fetch("/api/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "add_component",
          name: newName,
          tier: newTier,
          description: newDescription.trim() || undefined,
          endpointUrl: newUrl.trim() || undefined,
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        roleLabel?: string;
        addedPaths?: number;
        service?: MonitoredService;
      };
      if (!res.ok || !json.ok) {
        notify("error", json.error || "Failed to add component.");
        return;
      }
      notify(
        "success",
        `Added "${json.service?.name ?? newName}" (${json.roleLabel ?? "Component"}) & connected ${json.addedPaths ?? 0} path(s).`,
      );
      if (json.service?.id) setSelectedNodeId(json.service.id);
      setNewName("");
      setNewDescription("");
      setNewUrl("");
      setAddOpen(false);
      await onRefreshDashboard?.();
    } finally {
      setAddingNode(false);
    }
  }

  async function handleQuickConnect() {
    if (!selectedService || !quickTargetId) return;
    setQuickConnectBusy(true);
    try {
      await handleConnect({
        source: selectedService.id,
        target: quickTargetId,
        sourceHandle: null,
        targetHandle: null,
      });
      setQuickTargetId("");
    } finally {
      setQuickConnectBusy(false);
    }
  }

  async function handleSaveEdge() {
    if (!selectedDependency) return;
    setSavingEdge(true);
    try {
      const res = await fetch("/api/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "update_path",
          dependencyId: selectedDependency.id,
          dependencyType: edgeTypeDraft,
          criticality: edgeCritDraft,
          label: edgeLabelDraft.trim() || undefined,
        }),
      });
      if (res.ok) {
        notify("success", "Updated path details.");
        await onRefreshDashboard?.();
      }
    } finally {
      setSavingEdge(false);
    }
  }

  async function handleDeleteEdge(depId: string) {
    const res = await fetch(`/api/topology?dependencyId=${encodeURIComponent(depId)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      setSelectedEdgeId("");
      notify("info", "Removed path from topology.");
      await onRefreshDashboard?.();
    } else {
      notify("error", "Could not remove path.");
    }
  }

  // Sketch Pad Pointer Handlers
  function getCanvasCoords(e: React.PointerEvent<HTMLCanvasElement>) {
    const canvas = canvasRef.current!;
    const rect = canvas.getBoundingClientRect();
    return {
      x: ((e.clientX - rect.left) * canvas.width) / rect.width,
      y: ((e.clientY - rect.top) * canvas.height) / rect.height,
    };
  }

  function startDraw(e: React.PointerEvent<HTMLCanvasElement>) {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    strokeHistoryRef.current.push(ctx.getImageData(0, 0, canvas.width, canvas.height));
    if (strokeHistoryRef.current.length > 20) strokeHistoryRef.current.shift();

    const { x, y } = getCanvasCoords(e);
    isDrawingRef.current = true;
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.lineWidth = brushColor === "eraser" ? 16 : 3;
    ctx.strokeStyle = brushColor === "eraser" ? "#0e0d15" : brushColor;
    setHasStrokes(true);
  }

  function moveDraw(e: React.PointerEvent<HTMLCanvasElement>) {
    if (!isDrawingRef.current) return;
    const ctx = canvasRef.current?.getContext("2d");
    if (!ctx) return;
    const { x, y } = getCanvasCoords(e);
    ctx.lineTo(x, y);
    ctx.stroke();
  }

  function endDraw() {
    isDrawingRef.current = false;
  }

  function undoDraw() {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const prev = strokeHistoryRef.current.pop();
    if (prev) {
      ctx.putImageData(prev, 0, 0);
    }
  }

  function clearDraw() {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    ctx.fillStyle = "#0e0d15";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "rgba(167, 139, 250, 0.16)";
    for (let x = 20; x < canvas.width; x += 24) {
      for (let y = 20; y < canvas.height; y += 24) {
        ctx.fillRect(x, y, 1.5, 1.5);
      }
    }
    strokeHistoryRef.current = [];
    setHasStrokes(false);
    setSketchPreview(null);
  }

  async function submitDrawing(applyNow: boolean) {
    const imageBase64 =
      hasStrokes && canvasRef.current
        ? canvasRef.current.toDataURL("image/png")
        : undefined;
    if (!imageBase64 && !sketchNotes.trim()) {
      notify("info", "Sketch your boxes/arrows above or type your diagram below.");
      return;
    }
    setUnderstandingDraw(true);
    try {
      const res = await fetch("/api/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "understand_drawing",
          imageBase64,
          sketchText: sketchNotes.trim() || undefined,
          apply: applyNow,
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        error?: string;
        mode?: string;
        model?: string;
        explanation?: string;
        createdCount?: number;
        addedPaths?: number;
        preview?: {
          overall_explanation?: string;
          understood_components?: Array<{
            name: string;
            tier: string;
            role_summary: string;
            is_new?: boolean;
          }>;
          paths?: Array<{
            source_name: string;
            target_name: string;
            short_label: string;
            plain_reason: string;
          }>;
        };
      };
      if (!res.ok || !json.ok) {
        notify("error", json.error || "Could not interpret drawing.");
        return;
      }

      if (!applyNow && json.preview) {
        setSketchPreview({
          mode: json.mode || "ai",
          model: json.model || "sentinel",
          explanation: json.preview.overall_explanation || "",
          components: json.preview.understood_components || [],
          paths: json.preview.paths || [],
        });
        return;
      }

      notify(
        "success",
        `Understood drawing! Added ${json.createdCount ?? 0} component(s) and ${json.addedPaths ?? 0} path(s).`,
      );
      setDrawOpen(false);
      setSketchNotes("");
      await onRefreshDashboard?.();
    } finally {
      setUnderstandingDraw(false);
    }
  }

  const atRiskCount = data.services.filter((s) => s.status !== "healthy").length;
  const connectedIds = useMemo(() => {
    const set = new Set<string>();
    for (const d of data.dependencies) {
      set.add(d.source_service_id);
      set.add(d.target_service_id);
    }
    return set;
  }, [data.dependencies]);
  const isolatedCount =
    data.services.length >= 2
      ? data.services.filter((s) => !connectedIds.has(s.id)).length
      : 0;

  const selectedRoleInfo = selectedService
    ? classifyComponentRole(selectedService)
    : null;
  const outgoingEdges = selectedService
    ? data.dependencies.filter((d) => d.source_service_id === selectedService.id)
    : [];
  const incomingEdges = selectedService
    ? data.dependencies.filter((d) => d.target_service_id === selectedService.id)
    : [];

  return (
    <div className="stack">
      {/* Rich Interactive Toolbar */}
      <div className="panel content-card">
        <div className="panel-head full-width wrap">
          <div className="inline" style={{ flexWrap: "wrap" }}>
            <button
              type="button"
              className="primary"
              onClick={() => setAddOpen(true)}
            >
              <Plus size={14} /> Add Anything
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setHasStrokes(false);
                setSketchPreview(null);
                setDrawOpen(true);
              }}
            >
              <PenTool size={14} /> Draw / Sketch Map
            </button>
            <button
              type="button"
              className="secondary"
              disabled={inferring || data.services.length < 2}
              onClick={() => void runAutoInferPaths(false)}
            >
              <Wand2 size={14} />
              {inferring ? "Connecting Paths…" : "AI Auto-Connect Paths"}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={arranging || data.services.length === 0}
              onClick={() => void handleAutoArrange()}
            >
              <LayoutGrid size={14} /> Auto-Arrange
            </button>
          </div>

          <div className="inline">
            <span className="pill">{data.services.length} Components</span>
            <span className="pill">{data.dependencies.length} Paths</span>
            {atRiskCount > 0 && (
              <span className="pill pill-amber">{atRiskCount} Need Attention</span>
            )}
          </div>
        </div>

        {isolatedCount > 0 && (
          <div className="notice full-width">
            <Sparkles size={14} className="purple" />
            <span>
              {isolatedCount} component(s) have no paths yet. Click{" "}
              <strong>AI Auto-Connect Paths</strong>, drag from one node&apos;s
              right dot to another&apos;s left dot, or use{" "}
              <strong>Draw / Sketch Map</strong>.
            </span>
          </div>
        )}
      </div>

      {/* Main Interactive Topology Canvas */}
      <div className="panel flow flow-rich">
        <ReactFlow
          className="dark"
          style={{ width: "100%", height: "100%" }}
          fitView
          fitViewOptions={{ padding: 0.28, maxZoom: 1.15 }}
          minZoom={0.25}
          maxZoom={2}
          panOnDrag
          zoomOnScroll
          nodeTypes={NODE_TYPES}
          edgeTypes={EDGE_TYPES}
          nodes={nodes}
          edges={computedEdges}
          nodesDraggable
          nodesConnectable
          onNodesChange={onNodesChange}
          onNodeDragStop={handleNodeDragStop}
          onConnect={handleConnect}
          onNodeClick={(_, n) => {
            setSelectedEdgeId("");
            setSelectedNodeId(n.id);
          }}
          onEdgeClick={(_, edge) => handleSelectEdge(edge.id)}
          onPaneClick={() => setSelectedEdgeId("")}
        >
          <Background gap={22} size={1.2} color="#2c293a" />
          <Controls />
          <MiniMap
            pannable
            zoomable
            nodeColor={(n) => {
              const svc = (n.data as TopologyNodeData | undefined)?.service;
              if (!svc) return "#6b697c";
              if (svc.status === "unhealthy") return "#ef4444";
              if (svc.status === "degraded") return "#f59e0b";
              return "#8b5cf6";
            }}
            maskColor="rgba(12, 11, 18, 0.7)"
            style={{ background: "#14131d", border: "1px solid var(--border)" }}
          />
        </ReactFlow>

        <div className="topo-legend">
          <span>
            <i className="dot" style={{ background: "var(--purple)" }} /> Normal Path
          </span>
          <span>
            <i className="dot" style={{ background: "var(--amber)" }} /> Slow / Affected
          </span>
          <span>
            <i className="dot" style={{ background: "var(--red)" }} /> Broken Path
          </span>
          <span className="muted">Tip: Drag node dot → node dot to add a path</span>
        </div>
      </div>

      {/* Contextual Path Inspector (when clicking any edge pill or arrow) */}
      {selectedDependency && (
        <section className="panel content-card">
          <div className="panel-head full-width wrap">
            <div>
              <div className="eyebrow">SELECTED CONNECTION PATH</div>
              <h2>
                {serviceById.get(selectedDependency.source_service_id)?.name ?? "Source"}{" "}
                <ArrowRight size={16} style={{ display: "inline", verticalAlign: "middle" }} />{" "}
                {serviceById.get(selectedDependency.target_service_id)?.name ?? "Target"}
              </h2>
            </div>
            <button
              type="button"
              className="secondary danger"
              onClick={() => void handleDeleteEdge(selectedDependency.id)}
            >
              <Trash2 size={14} /> Remove Path
            </button>
          </div>

          <p className="muted" style={{ margin: 0 }}>
            {(
              serviceById.get(selectedDependency.source_service_id)?.metadata?.path_meta as
                | Record<string, PathMetadataEntry>
                | undefined
            )?.[selectedDependency.target_service_id]?.reason ||
              `${
                serviceById.get(selectedDependency.source_service_id)?.name ?? "Caller"
              } depends on ${
                serviceById.get(selectedDependency.target_service_id)?.name ?? "Target"
              } to serve user requests.`}
          </p>

          <div className="inline full-width wrap" style={{ gap: 10 }}>
            <label className="field" style={{ flex: 1, minWidth: 180 }}>
              Path Label
              <input
                value={edgeLabelDraft}
                maxLength={36}
                onChange={(e) => setEdgeLabelDraft(e.target.value)}
              />
            </label>
            <label className="field" style={{ minWidth: 160 }}>
              Connection Type
              <select
                value={edgeTypeDraft}
                onChange={(e) => setEdgeTypeDraft(e.target.value)}
              >
                <option value="sync_http">API / Web Call</option>
                <option value="database">Database Read/Write</option>
                <option value="auth">Login / Auth Check</option>
                <option value="async_queue">Background Job / Queue</option>
                <option value="inference">AI Request</option>
              </select>
            </label>
            <label className="field" style={{ minWidth: 130 }}>
              Importance
              <select
                value={edgeCritDraft}
                onChange={(e) => setEdgeCritDraft(e.target.value)}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <button
              type="button"
              className="primary"
              disabled={savingEdge}
              onClick={() => void handleSaveEdge()}
              style={{ alignSelf: "flex-end" }}
            >
              {savingEdge ? "Saving…" : "Save Path"}
            </button>
          </div>
        </section>
      )}

      {/* Contextual Component Inspector */}
      {selectedService && !selectedDependency && (
        <section className="panel content-card">
          <div className="panel-head full-width wrap">
            <div>
              <div className="eyebrow">
                {String(
                  selectedService.metadata?.friendly_role_label ??
                    selectedRoleInfo?.friendlyRoleLabel ??
                    "COMPONENT",
                ).toUpperCase()}
              </div>
              <h2>{selectedService.name}</h2>
              <small className="muted">
                {String(
                  selectedService.metadata?.architecture_summary ??
                    selectedRoleInfo?.summary ??
                    "",
                )}
              </small>
            </div>
            <div className="inline">
              <StatusPill text={selectedService.status} />
              <button
                type="button"
                className="secondary"
                onClick={() => onSelectService(selectedService)}
              >
                Open Service Inspector
              </button>
            </div>
          </div>

          <div className="info-grid">
            <div>
              <small>Availability</small>
              <b>{selectedService.availability}%</b>
            </div>
            <div>
              <small>Response Speed</small>
              <b>{Math.round(selectedService.latency_ms)} ms</b>
            </div>
            <div>
              <small>CPU / Memory</small>
              <b>
                {selectedService.cpu_pct === null || selectedService.memory_pct === null
                  ? "Agent N/A"
                  : `${Math.round(selectedService.cpu_pct)}% / ${Math.round(selectedService.memory_pct)}%`}
              </b>
            </div>
            <div>
              <small>Active Version</small>
              <b className="mono">
                {selectedService.active_version} ({selectedService.replica_count} pods)
              </b>
            </div>
          </div>

          {/* Connected Paths + Blast Radius + Quick Add Link */}
          <div className="two-col full-width" style={{ alignItems: "start" }}>
            <div className="code stack">
              <small className="muted">
                Sends Requests To ({outgoingEdges.length})
              </small>
              {outgoingEdges.length ? (
                <div className="inline wrap" style={{ gap: 6 }}>
                  {outgoingEdges.map((d) => {
                    const tgt = serviceById.get(d.target_service_id);
                    const pm = (
                      selectedService.metadata?.path_meta as
                        | Record<string, PathMetadataEntry>
                        | undefined
                    )?.[d.target_service_id];
                    return (
                      <button
                        type="button"
                        key={d.id}
                        className="secondary"
                        onClick={() => handleSelectEdge(d.id)}
                      >
                        → {tgt?.name ?? "Target"} ({pm?.label || DEP_TYPE_LABELS[d.dependency_type]})
                      </button>
                    );
                  })}
                </div>
              ) : (
                <small className="muted">No outgoing connections yet.</small>
              )}
            </div>

            <div className="code stack">
              <small className="muted">
                Receives Traffic From / Impacted Apps ({incomingEdges.length})
              </small>
              {incomingEdges.length ? (
                <div className="inline wrap" style={{ gap: 6 }}>
                  {incomingEdges.map((d) => {
                    const src = serviceById.get(d.source_service_id);
                    return (
                      <button
                        type="button"
                        key={d.id}
                        className="secondary"
                        onClick={() => src && setSelectedNodeId(src.id)}
                      >
                        ← {src?.name ?? "Caller"}
                      </button>
                    );
                  })}
                </div>
              ) : (
                <small className="muted">Entry point / receives user traffic directly.</small>
              )}
            </div>
          </div>

          {data.services.length > 1 && (
            <div className="inline full-width wrap" style={{ gap: 8 }}>
              <small className="muted">
                <Link2 size={13} style={{ display: "inline", verticalAlign: "middle" }} />{" "}
                Quick-connect <strong>{selectedService.name}</strong> →
              </small>
              <select
                aria-label="Connect target service"
                value={quickTargetId}
                onChange={(e) => setQuickTargetId(e.target.value)}
                style={{ minWidth: 200 }}
              >
                <option value="">Choose another component…</option>
                {data.services
                  .filter(
                    (s) =>
                      s.id !== selectedService.id &&
                      !outgoingEdges.some((e) => e.target_service_id === s.id),
                  )
                  .map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
              </select>
              <button
                type="button"
                className="secondary"
                disabled={!quickTargetId || quickConnectBusy}
                onClick={() => void handleQuickConnect()}
              >
                {quickConnectBusy ? "Adding…" : "Add Path"}
              </button>
            </div>
          )}
        </section>
      )}

      {/* Modal: Add Anything */}
      {addOpen && (
        <Modal
          title="Add Any Component to Topology"
          close={() => setAddOpen(false)}
          wide
        >
          <form className="stack" onSubmit={handleAddComponent}>
            <p className="muted">
              Add anything in your system — a website, backend API, database,
              Redis cache, payment gateway, AI model, or custom box. Sentinel
              understands what it is and automatically draws the right paths.
            </p>

            <div className="two-col full-width">
              <label className="field">
                Name
                <input
                  required
                  minLength={2}
                  maxLength={60}
                  placeholder="e.g. Supabase Database, Stripe Payments, Redis Cache"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
              </label>
              <label className="field">
                What Type Is It?
                <select value={newTier} onChange={(e) => setNewTier(e.target.value)}>
                  <option value="web">Website / App Frontend</option>
                  <option value="edge">Gateway / Load Balancer</option>
                  <option value="security">Login / Auth Service</option>
                  <option value="api">Backend API / Server</option>
                  <option value="intelligence">AI Engine / Model</option>
                  <option value="worker">Background Worker / Queue</option>
                  <option value="database">Database / File Storage</option>
                  <option value="cache">Fast Cache (Redis)</option>
                  <option value="messaging">Emails / Notifications</option>
                  <option value="core">Custom Component</option>
                </select>
              </label>
            </div>

            <label className="field">
              What does it do? (helps AI connect the exact right paths)
              <input
                maxLength={220}
                placeholder="e.g. Stores user profiles and campus issue photos"
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
              />
            </label>

            <label className="field">
              Live HTTPS URL (optional — leave blank for internal DB/Cache/Worker)
              <input
                type="url"
                placeholder="https://your-service.vercel.app/api/health"
                value={newUrl}
                onChange={(e) => setNewUrl(e.target.value)}
              />
            </label>

            <div className="inline">
              <button type="submit" className="primary" disabled={addingNode}>
                <Cpu size={14} />
                {addingNode ? "Understanding & Connecting…" : "Add & Auto-Connect Paths"}
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() => setAddOpen(false)}
              >
                Cancel
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* Modal: Draw / Sketch Architecture & Auto-Build Paths */}
      {drawOpen && (
        <Modal
          title="Draw or Describe Your Architecture"
          close={() => setDrawOpen(false)}
          wide
        >
          <div className="stack">
            <p className="muted" style={{ margin: 0 }}>
              Sketch boxes and arrows below (or type quick notes like{" "}
              <span className="mono">Web App → API → Postgres DB</span>). AI
              reads what you draw, identifies every piece, and adds the paths
              automatically.
            </p>

            <div className="inline full-width wrap" style={{ justifyContent: "space-between" }}>
              <div className="inline">
                <button
                  type="button"
                  className={brushColor === "#a78bfa" ? "primary" : "secondary"}
                  onClick={() => setBrushColor("#a78bfa")}
                >
                  <PenTool size={13} /> Component Pen
                </button>
                <button
                  type="button"
                  className={brushColor === "#38bdf8" ? "primary" : "secondary"}
                  onClick={() => setBrushColor("#38bdf8")}
                >
                  <ArrowRight size={13} /> Path Arrow
                </button>
                <button
                  type="button"
                  className={brushColor === "eraser" ? "primary" : "secondary"}
                  onClick={() => setBrushColor("eraser")}
                >
                  <Eraser size={13} /> Eraser
                </button>
              </div>
              <div className="inline">
                <button type="button" className="secondary" onClick={undoDraw}>
                  <RotateCcw size={13} /> Undo
                </button>
                <button type="button" className="secondary" onClick={clearDraw}>
                  Clear
                </button>
              </div>
            </div>

            <canvas
              ref={canvasRef}
              width={640}
              height={260}
              className="topo-sketch-canvas"
              onPointerDown={startDraw}
              onPointerMove={moveDraw}
              onPointerUp={endDraw}
              onPointerLeave={endDraw}
            />

            <label className="field full-width">
              Labels / Architecture Notes (helps AI read handwriting or build directly from text)
              <textarea
                rows={2}
                placeholder="e.g. FixMyCampus -> Backend-FixMyCmapus -> Postgres DB, Redis Cache, Email Alerts"
                value={sketchNotes}
                onChange={(e) => setSketchNotes(e.target.value)}
              />
            </label>

            <div className="inline wrap">
              <small className="muted">Quick templates:</small>
              <button
                type="button"
                className="secondary"
                onClick={() =>
                  setSketchNotes(
                    "FixMyCampus -> Backend-FixMyCmapus -> Supabase Postgres\nBackend-FixMyCmapus -> Auth Service, AI Assistant, Email Alerts",
                  )
                }
              >
                Full CampusFix Stack
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() =>
                  setSketchNotes(
                    "Mobile App -> API Gateway -> Payment Service -> Postgres DB\nPayment Service -> Notification Worker",
                  )
                }
              >
                Payments + Queue Flow
              </button>
            </div>

            {sketchPreview && (
              <div className="code stack full-width">
                <strong>AI Preview ({sketchPreview.model})</strong>
                <small className="muted">{sketchPreview.explanation}</small>
                <small>
                  Components ({sketchPreview.components.length}):{" "}
                  {sketchPreview.components.map((c) => c.name).join(", ")}
                </small>
                <small>
                  Paths ({sketchPreview.paths.length}):{" "}
                  {sketchPreview.paths
                    .map((p) => `${p.source_name} → ${p.target_name} (${p.short_label})`)
                    .join(" · ")}
                </small>
              </div>
            )}

            <div className="inline full-width wrap">
              <button
                type="button"
                className="secondary"
                disabled={understandingDraw}
                onClick={() => void submitDrawing(false)}
              >
                Preview Understanding
              </button>
              <button
                type="button"
                className="primary"
                disabled={understandingDraw}
                onClick={() => void submitDrawing(true)}
              >
                <Wand2 size={14} />
                {understandingDraw
                  ? "Understanding Drawing…"
                  : "Understand Drawing & Add Paths"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
