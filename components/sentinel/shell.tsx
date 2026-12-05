"use client";

import {
  LayoutDashboard,
  Server,
  ShieldAlert,
  ScanLine,
  RotateCcw,
  SquareTerminal,
  Network,
  BookOpen,
  Gauge,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  ChevronsUpDown,
  Boxes,
  Bell,
  Search,
  Menu,
  ChevronRight,
  Box,
  LogOut,
  Zap,
  Flame,
  MessageSquare,
} from "lucide-react";
import { SENTINEL_PAGES, type SentinelPage } from "./ui-helpers";

export const NAV_ICONS = [
  LayoutDashboard,
  Server,
  ShieldAlert,
  ScanLine,
  RotateCcw,
  SquareTerminal,
  Network,
  BookOpen,
  Gauge,
  Settings,
];

function BrandMark() {
  return (
    <svg width="34" height="37" viewBox="0 0 36 40" fill="none" aria-hidden="true">
      <path d="M18 2 34 11 25 16 18 12 9 17 2 13Z" fill="#c1a5ff" />
      <path d="M2 16 18 25 33 16 33 24 18 33 2 24Z" fill="#a37afa" />
      <path d="M3 27 18 35 33 27 18 39Z" fill="#7854cc" />
    </svg>
  );
}

export function Sidebar({
  page,
  go,
  collapsed,
  collapse,
  mobile,
  hide,
  activeCount,
  operatorName,
  operatorRole,
  workspaceName,
  environment,
  healthLevel,
  onSignOut,
}: {
  page: SentinelPage;
  go: (p: SentinelPage) => void;
  collapsed: boolean;
  collapse: () => void;
  mobile: boolean;
  hide: () => void;
  activeCount: number;
  operatorName: string;
  operatorRole: string;
  workspaceName: string;
  environment: string;
  healthLevel: "healthy" | "degraded" | "critical";
  onSignOut: () => void;
}) {
  const initials = operatorName
    .split(" ")
    .filter(Boolean)
    .map((n) => n[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  const dotClass =
    healthLevel === "critical"
      ? "red"
      : healthLevel === "degraded"
        ? "amber"
        : "green";

  return (
    <>
      {mobile && (
        <button
          type="button"
          className="scrim"
          onClick={hide}
          aria-label="Close navigation"
        />
      )}
      <aside
        className={`sidebar ${collapsed ? "compact " : ""}${mobile ? "visible" : ""}`}
      >
        <div className="brand">
          <BrandMark />
          <span>
            Sentinel <em>OPS</em>
          </span>
        </div>

        <button
          type="button"
          className="workspace-box"
          onClick={() => go("Settings")}
          title="Workspace configuration"
        >
          <span className="workspace-icon">
            <Box size={17} />
          </span>
          <span>
            <small>{environment.toUpperCase()}</small>
            {workspaceName}
          </span>
          <ChevronsUpDown size={14} />
        </button>

        <nav>
          {(
            [
              ["OPERATIONS", 0, 5],
              ["OBSERVABILITY", 5, 7],
              ["INTELLIGENCE & GOV", 7, 10],
            ] as const
          ).map(([group, from, to]) => (
            <div className="nav-group" key={group}>
              <small>{group}</small>
              {SENTINEL_PAGES.slice(from, to).map((p) => {
                const idx = SENTINEL_PAGES.indexOf(p);
                const Icon = NAV_ICONS[idx];
                return (
                  <button
                    type="button"
                    title={p}
                    aria-current={page === p ? "page" : undefined}
                    key={p}
                    className={`nav-item ${page === p ? "active" : ""}`}
                    onClick={() => go(p)}
                  >
                    <Icon size={17} />
                    <span>{p}</span>
                    {p === "Incidents" && activeCount > 0 && <b>{activeCount}</b>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="engine">
            <div className="engine-head">
              <div className="inline">
                <i className={`status-dot ${dotClass}`} />
                <span>Sentinel Engine</span>
              </div>
              <span className={`signal ${dotClass}`} aria-hidden="true">
                ▂▃▅▂▆▄
              </span>
            </div>
            <small>
              {healthLevel === "healthy"
                ? "PostgreSQL + Gemini live"
                : healthLevel === "critical"
                  ? "Unresolved critical incident"
                  : "Open incident / SLO alert"}
            </small>
          </div>

          <div className="profile-row">
            <button
              type="button"
              className="profile"
              onClick={() => go("Settings")}
            >
              <span className="avatar">{initials || "OP"}</span>
              <span>
                {operatorName}
                <small>{operatorRole.toUpperCase()} · Verified</small>
              </span>
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={onSignOut}
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut size={14} />
            </button>
          </div>

          <button type="button" className="collapse" onClick={collapse}>
            {collapsed ? (
              <PanelLeftOpen size={16} />
            ) : (
              <PanelLeftClose size={16} />
            )}
            <span>Collapse sidebar</span>
          </button>
        </div>
      </aside>
    </>
  );
}

export function Topbar({
  page,
  openModal,
  menu,
  operatorName,
  environment,
  healthLevel,
  hasNotifications,
}: {
  page: SentinelPage;
  openModal: (s: string) => void;
  menu: () => void;
  operatorName: string;
  environment: string;
  healthLevel: "healthy" | "degraded" | "critical";
  hasNotifications: boolean;
}) {
  const initials = operatorName
    .split(" ")
    .filter(Boolean)
    .map((n) => n[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  const dotClass =
    healthLevel === "critical"
      ? "red"
      : healthLevel === "degraded"
        ? "amber"
        : "green";

  const healthLabel =
    healthLevel === "critical"
      ? "Critical incident"
      : healthLevel === "degraded"
        ? "Degraded SLO"
        : "All systems nominal";

  return (
    <header className="topbar">
      <button
        type="button"
        className="mobile-nav icon-btn"
        onClick={menu}
        aria-label="Open navigation"
      >
        <Menu size={20} />
      </button>

      <div className="crumb">
        <Boxes size={16} />
        <span>Sentinel</span>
        <ChevronRight size={13} />
        <b>{page}</b>
      </div>

      <div className="top-actions">
        <button
          type="button"
          className="search"
          onClick={() => openModal("search")}
        >
          <Search size={15} />
          <span>Search services, incidents, KB…</span>
          <kbd>⌘ K</kbd>
        </button>

        <button
          type="button"
          className="secondary top-fault-btn"
          onClick={() => openModal("chat")}
          title="Ask Adaption AI any question about your servers & websites"
        >
          <MessageSquare size={13} />
          <span>Server Chat</span>
        </button>

        <button
          type="button"
          className="secondary top-fault-btn"
          onClick={() => openModal("stress")}
          title="Run real concurrent HTTP load test (Grafana k6 + Live Runner)"
        >
          <Flame size={13} />
          <span>Stress Test</span>
        </button>

        <button
          type="button"
          className="secondary top-fault-btn"
          onClick={() => openModal("inject")}
        >
          <Zap size={13} />
          <span>Fault Inject</span>
        </button>

        <span className="env-badge">{environment.toUpperCase()}</span>

        <span className="top-health" title="Aggregated service fleet health">
          <i className={`status-dot ${dotClass}`} />
          {healthLabel}
        </span>

        <button
          type="button"
          className="bell icon-btn"
          onClick={() => openModal("notifications")}
          aria-label="Notifications"
        >
          <Bell size={17} />
          {hasNotifications && <i />}
        </button>

        <button
          type="button"
          className="avatar top-avatar"
          aria-label="Operator profile"
          onClick={() => openModal("profile")}
        >
          {initials || "OP"}
        </button>
      </div>
    </header>
  );
}
