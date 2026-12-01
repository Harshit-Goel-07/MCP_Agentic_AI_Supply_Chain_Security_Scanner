import React, { createContext, useCallback, useContext, useState } from "react";
import { X } from "lucide-react";

interface Toast {
  id: number;
  message: string;
  tone: "info" | "success" | "error";
}

interface ToastContextValue {
  pushToast: (message: string, tone?: "info" | "success" | "error") => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const pushToast = useCallback((message: string, tone: "info" | "success" | "error" = "info") => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev, { id, message, tone }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }, []);

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div className="toast-stack" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div
            key={t.id}
            className="toast-item"
            style={{
              borderColor:
                t.tone === "error"
                  ? "var(--critical)"
                  : t.tone === "success"
                    ? "var(--success)"
                    : "var(--border-strong)",
            }}
          >
            <span>{t.message}</span>
            <button
              type="button"
              className="btn btn-sm btn-icon"
              aria-label="Dismiss notification"
              onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
            >
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used within ToastProvider");
  return ctx;
}
