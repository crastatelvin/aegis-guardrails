import { useEffect, useState, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { ArrowRight, Eye, EyeOff, ShieldCheck } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { ApiError, api } from "../lib/api";
import { Button, Field, Input } from "../components/ui";

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [key, setKey] = useState("");
  const [show, setShow] = useState(false);
  const [error, setError] = useState(() => {
    const ssoError = new URLSearchParams(window.location.search).get("sso_error");
    if (!ssoError) return "";
    return ssoError === "not_authorized" ? "SSO sign-in was not authorized for this account." : `SSO sign-in failed: ${ssoError}`;
  });
  const [loading, setLoading] = useState(false);
  const [oidcEnabled, setOidcEnabled] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .oidcConfig()
      .then((config) => {
        if (!cancelled) setOidcEnabled(Boolean(config.enabled));
      })
      .catch(() => {
        /* OIDC config is optional */
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!key.trim()) {
      setError("Enter your API key to continue.");
      return;
    }
    setLoading(true);
    setError("");
    try {
      await login(key);
      const from = (location.state as { from?: string } | null)?.from;
      navigate(from && from !== "/login" ? from : "/", { replace: true });
    } catch (err) {
      if (err instanceof ApiError) setError(err.message);
      else if (err instanceof Error) setError(err.message);
      else setError("Sign in failed. Check the API key and try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-mark" style={{ width: 42, height: 42, borderRadius: 11 }}>
            <ShieldCheck size={22} />
          </div>
          <div>
            <div className="login-title">AEGIS Console</div>
            <div className="login-sub">AI guardrail control plane</div>
          </div>
        </div>
        <form onSubmit={submit} className="flex flex-col gap-4">
          <Field label="API key" hint="Use your bootstrap or tenant API key. Keys are stored in this browser only." error={error || undefined}>
            <div style={{ position: "relative" }}>
              <Input
                type={show ? "text" : "password"}
                value={key}
                onChange={(e) => setKey(e.target.value)}
                placeholder="aegis_xxxxxxxx_••••••••••••"
                autoFocus
                autoComplete="off"
                spellCheck={false}
                style={{ paddingRight: 38, fontFamily: "var(--font-mono)", fontSize: 12.5 }}
              />
              <button
                type="button"
                className="icon-btn"
                style={{ position: "absolute", right: 2, top: 1, width: 30, height: 30 }}
                onClick={() => setShow((prev) => !prev)}
                aria-label={show ? "Hide API key" : "Show API key"}
              >
                {show ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </Field>
          <Button type="submit" variant="primary" loading={loading} icon={loading ? undefined : <ArrowRight size={14} />} style={{ height: 38 }}>
            Sign in to console
          </Button>
        </form>
        {oidcEnabled && (
          <div className="mt-4">
            <a className="btn btn-secondary w-full" style={{ height: 36 }} href="/v1/auth/oidc/login">
              Sign in with SSO
            </a>
          </div>
        )}
        <div className="mt-5 alert info" style={{ fontSize: 12 }}>
          <ShieldCheck size={14} style={{ marginTop: 2, flexShrink: 0 }} />
          <div>
            On first boot the gateway writes a bootstrap key to <span className="mono">data/bootstrap_key.txt</span> or uses{" "}
            <span className="mono">AEGIS_BOOTSTRAP_API_KEY</span>.
          </div>
        </div>
        <p className="text-xs text-faint mt-5" style={{ textAlign: "center" }}>
          AEGIS Guardrails v2.0 · every decision is audited and hash-chained
        </p>
      </div>
    </div>
  );
}
