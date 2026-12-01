import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { AgentEnrollmentPage } from "./pages/AgentEnrollmentPage";
import { AlertsPage } from "./pages/AlertsPage";
import { ApiKeysPage } from "./pages/ApiKeysPage";
import { AttackPathsPage } from "./pages/AttackPathsPage";
import { ComparePage } from "./pages/ComparePage";
import { ConnectedAgentsPage } from "./pages/ConnectedAgentsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DiscoveryActivityPage } from "./pages/DiscoveryActivityPage";
import { GatewayPage } from "./pages/GatewayPage";
import { HelpPage } from "./pages/HelpPage";
import { HistoryPage } from "./pages/HistoryPage";
import { JobProgressPage } from "./pages/JobProgressPage";
import { LandingPage } from "./pages/LandingPage";
import { LegalPage } from "./pages/LegalPage";
import { MCPServerInventoryPage } from "./pages/MCPServerInventoryPage";
import { NewScanPage } from "./pages/NewScanPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { OrgSettingsPage } from "./pages/OrgSettingsPage";
import { RegisterMCPServerPage } from "./pages/RegisterMCPServerPage";
import { RulesPage } from "./pages/RulesPage";
import { ScanDetailsPage } from "./pages/ScanDetailsPage";
import { ServerDetailsPage } from "./pages/ServerDetailsPage";
import { SignInPage } from "./pages/SignInPage";
import { SignUpPage } from "./pages/SignUpPage";
import { ToolInventoryPage } from "./pages/ToolInventoryPage";
import { ToolVersionHistoryPage } from "./pages/ToolVersionHistoryPage";
import { ErrorBoundary } from "./components/ui/ErrorBoundary";
import { ToastProvider } from "./components/ui/ToastContext";

function Protected({ children }: { children: React.ReactElement }) {
  const { user, loading } = useAuth();
  if (loading) return <p className="muted">Checking session...</p>;
  if (!user) return <Navigate to="/signin" replace />;
  return children;
}

export function App() {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              <Route element={<Layout />}>
                <Route path="/" element={<LandingPage />} />
                <Route path="/signin" element={<SignInPage />} />
                <Route path="/signup" element={<SignUpPage />} />
                <Route path="/help" element={<HelpPage />} />
                <Route path="/legal" element={<LegalPage />} />

                <Route path="/onboarding" element={<Protected><OnboardingPage /></Protected>} />
                <Route path="/dashboard" element={<Protected><DashboardPage /></Protected>} />
                <Route path="/alerts" element={<Protected><AlertsPage /></Protected>} />
                <Route path="/attack-paths" element={<Protected><AttackPathsPage /></Protected>} />
                <Route path="/gateway" element={<Protected><GatewayPage /></Protected>} />
                <Route path="/rules" element={<Protected><RulesPage /></Protected>} />
                <Route path="/inventory/servers" element={<Protected><MCPServerInventoryPage /></Protected>} />
                <Route path="/inventory/servers/new" element={<Protected><RegisterMCPServerPage /></Protected>} />
                <Route path="/inventory/servers/:serverId" element={<Protected><ServerDetailsPage /></Protected>} />
                <Route path="/inventory/agents" element={<Protected><ConnectedAgentsPage /></Protected>} />
                <Route path="/inventory/agents/enroll" element={<Protected><AgentEnrollmentPage /></Protected>} />
                <Route path="/inventory/tools" element={<Protected><ToolInventoryPage /></Protected>} />
                <Route path="/inventory/tools/:toolId/versions" element={<Protected><ToolVersionHistoryPage /></Protected>} />
                <Route path="/inventory/discovery" element={<Protected><DiscoveryActivityPage /></Protected>} />
                <Route path="/scans/new" element={<Protected><NewScanPage /></Protected>} />
                <Route path="/jobs/:jobId" element={<Protected><JobProgressPage /></Protected>} />
                <Route path="/scans/:scanId" element={<Protected><ScanDetailsPage /></Protected>} />
                <Route path="/history" element={<Protected><HistoryPage /></Protected>} />
                <Route path="/compare" element={<Protected><ComparePage /></Protected>} />
                <Route path="/settings/keys" element={<Protected><ApiKeysPage /></Protected>} />
                <Route path="/settings/org" element={<Protected><OrgSettingsPage /></Protected>} />
              </Route>
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ErrorBoundary>
  );
}
