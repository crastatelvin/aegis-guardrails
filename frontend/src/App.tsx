import { Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, RequireAuth, useAuth } from "./context/AuthContext";
import { ToastProvider } from "./components/ui";
import { AppShell } from "./components/AppShell";
import LoginPage from "./pages/LoginPage";
import OverviewPage from "./pages/OverviewPage";
import PlaygroundPage from "./pages/PlaygroundPage";
import AuditPage from "./pages/AuditPage";
import PoliciesPage from "./pages/PoliciesPage";
import DetectorsPage from "./pages/DetectorsPage";
import ProvidersPage from "./pages/ProvidersPage";
import McpPage from "./pages/McpPage";
import KeysPage from "./pages/KeysPage";
import SettingsPage from "./pages/SettingsPage";

function LoginGate() {
  const { profile, loading } = useAuth();
  if (loading) return <div className="login-shell"><div className="card"><div className="spinner" /></div></div>;
  if (profile) return <Navigate to="/" replace />;
  return <LoginPage />;
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginGate />} />
          <Route
            path="/*"
            element={
              <RequireAuth>
                <AppShell>
                  <Routes>
                    <Route path="/" element={<OverviewPage />} />
                    <Route path="/playground" element={<PlaygroundPage />} />
                    <Route path="/audit" element={<AuditPage />} />
                    <Route path="/policies" element={<PoliciesPage />} />
                    <Route path="/detectors" element={<DetectorsPage />} />
                    <Route path="/providers" element={<ProvidersPage />} />
                    <Route path="/mcp" element={<McpPage />} />
                    <Route path="/keys" element={<KeysPage />} />
                    <Route path="/settings" element={<SettingsPage />} />
                    <Route path="*" element={<Navigate to="/" replace />} />
                  </Routes>
                </AppShell>
              </RequireAuth>
            }
          />
        </Routes>
      </AuthProvider>
    </ToastProvider>
  );
}
