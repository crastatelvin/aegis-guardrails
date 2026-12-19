import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { api, getStoredKey, setStoredKey } from "../lib/api";
import type { Profile } from "../lib/types";

interface AuthContextValue {
  profile: Profile | null;
  loading: boolean;
  login: (key: string) => Promise<void>;
  logout: () => void;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    const key = getStoredKey();
    if (!key) {
      setProfile(null);
      setLoading(false);
      return;
    }
    try {
      const next = await api.verify();
      setProfile(next);
    } catch {
      setProfile(null);
      setStoredKey(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    try {
      const match = window.location.hash.match(/sso_token=([^&]+)/);
      if (match) {
        setStoredKey(decodeURIComponent(match[1]));
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }
    } catch {
      /* ignore malformed hash */
    }
    void refresh();
  }, [refresh]);

  const login = useCallback(async (key: string) => {
    const trimmed = key.trim();
    if (!trimmed) throw new Error("API key is required");
    setStoredKey(trimmed);
    try {
      const next = await api.verify();
      setProfile(next);
    } catch (err) {
      setStoredKey(null);
      throw err;
    }
  }, []);

  const logout = useCallback(() => {
    void api.logout().catch(() => undefined);
    setStoredKey(null);
    setProfile(null);
  }, []);

  const value = useMemo(() => ({ profile, loading, login, logout, refresh }), [profile, loading, login, logout, refresh]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { profile, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return (
      <div className="login-shell">
        <div className="card" style={{ width: 320, textAlign: "center" }}>
          <div className="spinner" style={{ margin: "0 auto 12px" }} />
          <div className="text-muted text-sm">Verifying session…</div>
        </div>
      </div>
    );
  }
  if (!profile) return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  return <>{children}</>;
}
