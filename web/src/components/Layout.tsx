import React, { useEffect, useState } from "react";
import {
  Activity,
  Bell,
  BookOpen,
  ChevronRight,
  Cpu,
  FileText,
  GitCompare,
  HelpCircle,
  KeyRound,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  ScanSearch,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sun,
  Wrench,
  X,
} from "lucide-react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";

function BrandMark() {
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
      <rect width="28" height="28" rx="7" fill="url(#mcpscan-grad)" />
      <path
        d="M14 5.5L21 8.5V14.2C21 18.4 18 21.8 14 23C10 21.8 7 18.4 7 14.2V8.5L14 5.5Z"
        stroke="white"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <circle cx="14" cy="14" r="2.5" fill="white" />
      <defs>
        <linearGradient id="mcpscan-grad" x1="0" y1="0" x2="28" y2="28" gradientUnits="userSpaceOnUse">
          <stop stopColor="#2563EB" />
          <stop offset="1" stopColor="#0D9488" />
        </linearGradient>
      </defs>
    </svg>
  );
}

const ROUTE_TITLES: Record<string, string> = {
  "/dashboard": "Security Overview",
  "/inventory/discovery": "Threat Activity",
  "/alerts": "Alerts & Incidents",
  "/inventory/servers": "Server Inventory",
  "/inventory/servers/new": "Register MCP Server",
  "/inventory/agents": "Connected Agents",
  "/inventory/agents/enroll": "Enroll Agent",
  "/inventory/tools": "Tool Inventory",
  "/attack-paths": "Attack Path Analysis",
  "/gateway": "Security Gateway",
  "/scans/new": "New Security Scan",
  "/history": "Reports & History",
  "/rules": "Policies & Rules",
  "/compare": "Scan Diff",
  "/settings/org": "Team & Organization",
  "/settings/keys": "API Keys",
  "/help": "Documentation & Help",
};

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [openAlertsCount, setOpenAlertsCount] = useState<number | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    const saved = localStorage.getItem("mcpscan-theme");
    return saved === "light" ? "light" : "dark";
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("mcpscan-theme", theme);
  }, [theme]);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!user) {
      setOpenAlertsCount(null);
      return;
    }
    let active = true;
    apiRequest<{ total: number }>("/api/v1/alerts?status=open&limit=1")
      .then((res) => {
        if (active) setOpenAlertsCount(res.total);
      })
      .catch(() => {
        if (active) setOpenAlertsCount(null);
      });
    return () => {
      active = false;
    };
  }, [user, location.pathname]);

  const handleLogout = async () => {
    await logout();
    navigate("/signin");
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;
    navigate(`/inventory/tools?q=${encodeURIComponent(q)}`);
  };

  // Public layout for unauthenticated marketing/auth pages
  if (!user) {
    return (
      <div className="public-shell">
        <a className="skip-link" href="#main-content">
          Skip to main content
        </a>
        <header className="public-header">
          <NavLink to="/" className="brand-link" aria-label="MCPScan Home">
            <BrandMark />
            <div>
              <div style={{ fontSize: 15, lineHeight: 1.1 }}>MCPScan</div>
              <div className="brand-sub">AI Supply-Chain Security</div>
            </div>
          </NavLink>
          <nav className="row" aria-label="Primary navigation">
            <NavLink to="/help" className="btn btn-sm">
              Docs
            </NavLink>
            <NavLink to="/legal" className="btn btn-sm">
              Security &amp; Privacy
            </NavLink>
            <button
              type="button"
              className="btn btn-sm btn-icon"
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              aria-label="Toggle color theme"
            >
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>
            <NavLink to="/signin" className="btn btn-sm">
              Sign in
            </NavLink>
            <NavLink to="/signup" className="btn btn-sm btn-primary">
              Get Started
            </NavLink>
          </nav>
        </header>
        <main id="main-content" className="public-main">
          <div className="public-container">
            <Outlet />
          </div>
        </main>
        <footer className="footer-bar">
          <span>MCPScan · AI Agent &amp; MCP Supply-Chain Security Platform</span>
          <div className="row">
            <NavLink to="/help">Documentation</NavLink>
            <NavLink to="/legal">Privacy &amp; GDPR</NavLink>
            <NavLink to="/signin">Sign In</NavLink>
          </div>
        </footer>
      </div>
    );
  }

  const pageLabel = ROUTE_TITLES[location.pathname] || "Workspace";

  const navGroups = [
    {
      label: "Overview",
      items: [
        { to: "/dashboard", label: "Security Overview", icon: <LayoutDashboard size={17} /> },
        { to: "/inventory/discovery", label: "Threat Activity", icon: <Activity size={17} /> },
        { to: "/alerts", label: "Alerts & Incidents", icon: <ShieldAlert size={17} /> },
      ],
    },
    {
      label: "MCP Security",
      items: [
        { to: "/inventory/servers", label: "Server Inventory", icon: <Server size={17} /> },
        { to: "/inventory/agents", label: "Connected Agents", icon: <Cpu size={17} /> },
        { to: "/inventory/tools", label: "Tool Inventory", icon: <Wrench size={17} /> },
        { to: "/attack-paths", label: "Attack Path Analysis", icon: <Network size={17} /> },
        { to: "/gateway", label: "Security Gateway", icon: <ShieldAlert size={17} /> },
      ],
    },
    {
      label: "Security Operations",
      items: [
        { to: "/scans/new", label: "New Security Scan", icon: <ScanSearch size={17} /> },
        { to: "/history", label: "Reports & History", icon: <FileText size={17} /> },
        { to: "/rules", label: "Policies & Rules", icon: <BookOpen size={17} /> },
        { to: "/compare", label: "Scan Diff", icon: <GitCompare size={17} /> },
      ],
    },
    {
      label: "Administration",
      items: [
        { to: "/settings/org", label: "Team & Organization", icon: <Settings size={17} /> },
        { to: "/settings/keys", label: "API Keys", icon: <KeyRound size={17} /> },
        { to: "/help", label: "Documentation", icon: <HelpCircle size={17} /> },
      ],
    },
  ];

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>

      <div
        className={`sidebar-backdrop ${mobileOpen ? "open" : ""}`}
        onClick={() => setMobileOpen(false)}
      />

      <aside
        className={`sidebar ${collapsed ? "collapsed" : ""} ${mobileOpen ? "mobile-open" : ""}`}
        aria-label="Sidebar navigation"
      >
        <div className="sidebar-brand">
          <NavLink to="/dashboard" className="brand-link">
            <BrandMark />
            <div className="brand-text">
              <div style={{ fontSize: 15, lineHeight: 1.1 }}>MCPScan</div>
              <div className="brand-sub">MCP Supply-Chain Sec</div>
            </div>
          </NavLink>
          <button
            type="button"
            className="btn btn-sm btn-icon"
            onClick={() => (mobileOpen ? setMobileOpen(false) : setCollapsed(!collapsed))}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {mobileOpen ? (
              <X size={15} />
            ) : collapsed ? (
              <PanelLeftOpen size={15} />
            ) : (
              <PanelLeftClose size={15} />
            )}
          </button>
        </div>

        <nav className="sidebar-scroll">
          {navGroups.map((group) => (
            <div key={group.label}>
              <div className="nav-section-label">{group.label}</div>
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  title={collapsed ? item.label : undefined}
                  className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
                >
                  {item.icon}
                  <span className="nav-item-label">{item.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
      </aside>

      <div className="app-main-col">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn btn-sm btn-icon mobile-menu-btn"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={16} />
            </button>
            <div className="breadcrumbs" aria-label="Breadcrumb">
              <span>MCPScan</span>
              <ChevronRight size={14} />
              <strong>{pageLabel}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <form className="global-search-form" onSubmit={handleSearch}>
              <Search size={14} className="global-search-icon" />
              <input
                className="global-search-input"
                type="search"
                aria-label="Search tools"
                placeholder="Search tools..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </form>

            <NavLink
              to="/settings/org"
              className="badge badge-neutral"
              title={`Organization ${user.org_id} (${user.role})`}
            >
              Org: {user.org_id.slice(0, 8)} · {user.role}
            </NavLink>

            {openAlertsCount !== null && (
              <NavLink
                to="/alerts"
                className="btn btn-sm"
                aria-label={`${openAlertsCount} open security alerts`}
                title="Open Security Alerts"
              >
                <Bell size={14} />
                <span>{openAlertsCount}</span>
              </NavLink>
            )}

            <button
              type="button"
              className="btn btn-sm btn-icon"
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              aria-label="Toggle color theme"
              title="Toggle dark/light theme"
            >
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>

            <button type="button" className="btn btn-sm" onClick={handleLogout}>
              Sign out
            </button>
          </div>
        </header>

        <main id="main-content" className="app-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
