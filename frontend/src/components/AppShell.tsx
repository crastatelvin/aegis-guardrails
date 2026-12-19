import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  BookOpen,
  FileText,
  Gauge,
  KeyRound,
  Layers,
  LogOut,
  Network,
  Menu,
  Plug,
  Settings,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { liveSocket, useLiveStatus } from "../lib/ws";
import { Badge, cn } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
}

const NAV_GROUPS: { label: string; items: NavItem[] }[] = [
  {
    label: "Monitor",
    items: [
      { to: "/", label: "Overview", icon: <Gauge size={16} /> },
      { to: "/audit", label: "Live Audit", icon: <Activity size={16} /> },
    ],
  },
  {
    label: "Protect",
    items: [
      { to: "/playground", label: "Playground", icon: <Terminal size={16} /> },
      { to: "/policies", label: "Policies", icon: <FileText size={16} /> },
      { to: "/detectors", label: "Detectors", icon: <Layers size={16} /> },
    ],
  },
  {
    label: "Configure",
    items: [
      { to: "/providers", label: "Providers & Models", icon: <Plug size={16} /> },
      { to: "/mcp", label: "MCP Servers", icon: <Network size={16} /> },
      { to: "/keys", label: "API Keys", icon: <KeyRound size={16} /> },
      { to: "/settings", label: "Settings", icon: <Settings size={16} /> },
    ],
  },
];

const TITLES: Record<string, string> = {
  "/": "Overview",
  "/audit": "Live Audit",
  "/playground": "Playground",
  "/policies": "Policies",
  "/detectors": "Detectors",
  "/providers": "Providers & Models",
  "/mcp": "MCP Servers",
  "/keys": "API Keys",
  "/settings": "Settings",
};

export function AppShell({ children }: { children: ReactNode }) {
  const { profile, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const connected = useLiveStatus();
  const [open, setOpen] = useState(false);

  useEffect(() => {
    liveSocket.connect();
    return () => {
      // Keep socket alive across route changes; disconnect only on logout.
    };
  }, [profile?.key_id]);

  useEffect(() => {
    setOpen(false);
    window.scrollTo({ top: 0 });
  }, [location.pathname]);

  const title = TITLES[location.pathname] || "AEGIS Console";
  const handleLogout = () => {
    liveSocket.disconnect();
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="app-shell">
      {open && <div className="sidebar-backdrop" onClick={() => setOpen(false)} />}
      <aside className={cn("sidebar", open && "open")}>
        <div className="sidebar-brand">
          <div className="brand-mark"><ShieldCheck size={19} /></div>
          <div>
            <div className="brand-name">AEGIS</div>
            <div className="brand-sub">Guardrails Console</div>
          </div>
          <button type="button" className="icon-btn" style={{ marginLeft: "auto", display: open ? "inline-grid" : "none" }} onClick={() => setOpen(false)} aria-label="Close navigation">
            <X size={16} />
          </button>
        </div>
        <nav className="sidebar-nav" aria-label="Main navigation">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="nav-group-label">{group.label}</div>
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/"}
                  className={({ isActive }) => cn("nav-item", isActive && "active")}
                >
                  {item.icon}
                  {item.label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="sidebar-footer-row">
            <span>{profile?.tenant?.name || "tenant"}</span>
            <Badge tone="neutral">{profile?.runtime_env || "env"}</Badge>
          </div>
          <div className="sidebar-footer-row">
            <span>v{profile?.version || "2.0.0"}</span>
            <span className="flex items-center gap-1">
              <span style={{ width: 6, height: 6, borderRadius: "50%", background: connected ? "var(--success)" : "var(--text-faint)", display: "inline-block" }} />
              {connected ? "stream live" : "polling"}
            </span>
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button type="button" className="icon-btn menu-btn" onClick={() => setOpen(true)} aria-label="Open navigation">
              <Menu size={18} />
            </button>
            <span className="topbar-title">{title}</span>
            <span className="topbar-crumb hidden-sm">/ {profile?.app?.name || "default"}</span>
          </div>
          <div className="topbar-right">
            <Badge tone={connected ? "success" : "neutral"} dot>
              {connected ? "Live stream" : "Stream offline"}
            </Badge>
            <Badge tone="accent">{profile?.app?.env || "prod"}</Badge>
            <div className="flex items-center gap-2">
              <button type="button" className="icon-btn" onClick={() => navigate("/settings")} title="Settings">
                <Settings size={16} />
              </button>
              <button type="button" className="icon-btn" onClick={handleLogout} title="Sign out" aria-label="Sign out">
                <LogOut size={16} />
              </button>
            </div>
          </div>
        </header>
        <main className="page-content">{children}</main>
      </div>
      <span className="sr-only" aria-live="polite">{profile?.name}</span>
      <span style={{ display: "none" }}><BookOpen size={12} /></span>
    </div>
  );
}
