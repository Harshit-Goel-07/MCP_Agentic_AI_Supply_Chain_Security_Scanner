import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { apiRequest, setCsrfToken } from "../api/client";

export interface AuthUser {
  user_id: string | null;
  email: string | null;
  org_id: string;
  role: string;
  email_verified?: boolean;
  mfa_enabled?: boolean;
  csrf_token?: string | null;
}

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  refreshMe: () => Promise<void>;
  login: (email: string, password: string, mfaCode?: string) => Promise<void>;
  logout: () => Promise<void>;
  switchOrg: (orgId: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshMe = useCallback(async () => {
    try {
      const me = await apiRequest<AuthUser>("/api/v1/auth/me");
      if (me.csrf_token) {
        setCsrfToken(me.csrf_token);
      }
      setUser(me);
    } catch {
      setUser(null);
      setCsrfToken(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  const login = async (email: string, password: string, mfaCode?: string) => {
    const res = await apiRequest<AuthUser & { csrf_token: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password, mfa_code: mfaCode || null }),
    });
    setCsrfToken(res.csrf_token);
    setUser(res);
  };

  const logout = async () => {
    await apiRequest("/api/v1/auth/logout", { method: "POST" });
    setCsrfToken(null);
    setUser(null);
  };

  const switchOrg = async (orgId: string) => {
    await apiRequest("/api/v1/auth/switch-org", {
      method: "POST",
      body: JSON.stringify({ org_id: orgId }),
    });
    await refreshMe();
  };

  return (
    <AuthContext.Provider value={{ user, loading, refreshMe, login, logout, switchOrg }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
