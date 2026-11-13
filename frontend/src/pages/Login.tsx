import { useState, type FormEvent } from "react";
import { Shield, Mail, Lock, LogIn, Loader, AlertCircle, CheckCircle, Eye, EyeOff, UserCheck, ShieldAlert } from "lucide-react";
import { useAuth, MSG_LOGOUT } from "../auth/AuthContext";
import { AuthError } from "../auth/authService";
import { ApiError } from "../api/client";

const inputStyle: React.CSSProperties = {
  width: "100%",
  background: "var(--bg2)",
  border: "1px solid var(--border)",
  borderRadius: "8px",
  padding: "10px 36px 10px 36px",
  fontSize: "13px",
  color: "var(--txt)",
  outline: "none",
};

const labelStyle: React.CSSProperties = {
  display: "block",
  fontSize: "10px",
  fontWeight: 700,
  letterSpacing: "0.8px",
  textTransform: "uppercase",
  color: "var(--txt3)",
  marginBottom: "6px",
};

export function Login() {
  const { login, aviso } = useAuth();
  const [usuario, setUsuario] = useState("");
  const [password, setPassword] = useState("");
  const [mostrarPassword, setMostrarPassword] = useState(false);
  const [recordar, setRecordar] = useState(true);
  const [cargando, setCargando] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const puedeEnviar = usuario.trim() !== "" && password !== "" && !cargando;

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!puedeEnviar) return;
    setCargando(true);
    setError(null);
    try {
      await login(usuario, password, recordar);
    } catch (err) {
      if (err instanceof AuthError || err instanceof ApiError) setError(err.message);
      else setError("No se pudo iniciar sesión. Intente de nuevo.");
      setPassword("");
      setCargando(false);
    }
  };

  const autocompletarPerfil = (correo: string) => {
    if (cargando) return;
    setUsuario(correo);
    setPassword("Demo1234!");
    setError(null);
  };

  const avisoVisible = !error && aviso;
  const avisoExito = aviso === MSG_LOGOUT;

  return (
    <div
      className="flex items-center justify-center w-full px-4"
      style={{ minHeight: "100vh", background: "var(--bg)" }}
    >
      <div
        className="w-full"
        style={{
          maxWidth: "400px",
          background: "var(--bg3)",
          border: "1px solid var(--border)",
          borderRadius: "12px",
          padding: "28px 24px",
          boxShadow: "0 20px 50px rgba(0,0,0,0.5)",
        }}
      >
        {/* Marca */}
        <div className="flex items-center justify-between" style={{ marginBottom: "22px" }}>
          <div className="flex items-center gap-3">
            <div
              className="flex items-center justify-center"
              style={{
                width: "38px", height: "38px", borderRadius: "9px",
                background: "rgba(124,58,237,0.15)", border: "1px solid rgba(124,58,237,0.3)",
              }}
            >
              <Shield size={19} style={{ color: "#c4b5fd" }} />
            </div>
            <div>
              <p style={{ fontSize: "15px", fontWeight: 800, color: "var(--txt)" }}>XDR Platform</p>
              <p style={{ fontSize: "10px", color: "var(--txt3)", letterSpacing: "0.8px", textTransform: "uppercase" }}>
                SOC & Admin Console · TT 2026-B139
              </p>
            </div>
          </div>
          <span
            style={{
              fontSize: "9px",
              fontWeight: 700,
              padding: "3px 8px",
              borderRadius: "999px",
              background: "rgba(16,185,129,0.12)",
              color: "#10b981",
              border: "1px solid rgba(16,185,129,0.3)",
            }}
          >
            RBAC Activo
          </span>
        </div>

        <p style={{ fontSize: "13px", fontWeight: 700, color: "var(--txt)", marginBottom: "16px" }}>
          Autenticación de Operador
        </p>

        {avisoVisible && (
          <div
            role="status"
            className="flex items-center gap-2"
            style={{
              marginBottom: "14px", padding: "8px 10px", borderRadius: "8px", fontSize: "12px",
              background: avisoExito ? "rgba(16,185,129,0.12)" : "rgba(245,158,11,0.12)",
              border: `1px solid ${avisoExito ? "rgba(16,185,129,0.3)" : "rgba(245,158,11,0.3)"}`,
              color: avisoExito ? "#10b981" : "#f59e0b",
            }}
          >
            {avisoExito ? <CheckCircle size={14} /> : <AlertCircle size={14} />}
            {aviso}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-center gap-2"
            style={{
              marginBottom: "14px", padding: "8px 10px", borderRadius: "8px", fontSize: "12px",
              background: "rgba(239,68,68,0.12)", border: "1px solid rgba(239,68,68,0.3)", color: "#ef4444",
            }}
          >
            <AlertCircle size={14} />
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate>
          <div style={{ marginBottom: "14px" }}>
            <label htmlFor="login-usuario" style={labelStyle}>Correo o usuario</label>
            <div className="relative">
              <Mail size={14} className="absolute" style={{ left: "12px", top: "50%", transform: "translateY(-50%)", color: "var(--txt3)" }} />
              <input
                id="login-usuario"
                type="text"
                placeholder="operador@xdr.local"
                autoComplete="username"
                value={usuario}
                onChange={e => setUsuario(e.target.value)}
                disabled={cargando}
                style={inputStyle}
              />
            </div>
          </div>

          <div style={{ marginBottom: "14px" }}>
            <label htmlFor="login-password" style={labelStyle}>Contraseña</label>
            <div className="relative">
              <Lock size={14} className="absolute" style={{ left: "12px", top: "50%", transform: "translateY(-50%)", color: "var(--txt3)" }} />
              <input
                id="login-password"
                type={mostrarPassword ? "text" : "password"}
                placeholder="••••••••"
                autoComplete="current-password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                disabled={cargando}
                style={inputStyle}
              />
              <button
                type="button"
                onClick={() => setMostrarPassword(v => !v)}
                tabIndex={-1}
                aria-label={mostrarPassword ? "Ocultar contraseña" : "Mostrar contraseña"}
                style={{
                  position: "absolute",
                  right: "10px",
                  top: "50%",
                  transform: "translateY(-50%)",
                  background: "transparent",
                  border: "none",
                  color: "var(--txt3)",
                  cursor: "pointer",
                  padding: "2px",
                }}
              >
                {mostrarPassword ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          <div className="flex items-center justify-between" style={{ marginBottom: "18px" }}>
            <label className="flex items-center gap-2 cursor-pointer select-none" style={{ fontSize: "12px", color: "var(--txt2)" }}>
              <input
                type="checkbox"
                checked={recordar}
                onChange={e => setRecordar(e.target.checked)}
                disabled={cargando}
                className="rounded border-slate-700 bg-slate-900 text-indigo-600 focus:ring-0"
              />
              <span>Mantener sesión activa (8 h)</span>
            </label>
          </div>

          <button
            type="submit"
            disabled={!puedeEnviar}
            className="flex items-center justify-center gap-2 w-full"
            style={{
              padding: "10px",
              borderRadius: "8px",
              fontSize: "13px",
              fontWeight: 700,
              fontFamily: "Syne, sans-serif",
              border: "none",
              color: "#fff",
              background: "#7c3aed",
              cursor: puedeEnviar ? "pointer" : "default",
              opacity: puedeEnviar ? 1 : 0.5,
              transition: "opacity 0.15s",
            }}
          >
            {cargando
              ? <Loader size={15} style={{ animation: "spin 1s linear infinite" }} />
              : <LogIn size={15} />}
            {cargando ? "Verificando credenciales..." : "Ingresar a la plataforma"}
          </button>
        </form>

        {/* Accesos rápidos interactivos */}
        <div style={{ marginTop: "20px", paddingTop: "14px", borderTop: "1px solid var(--border)" }}>
          <p style={{ fontSize: "10px", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.7px", color: "var(--txt3)", marginBottom: "8px" }}>
            Selección rápida de perfil (1-clic):
          </p>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => autocompletarPerfil("analista_01@xdr.local")}
              disabled={cargando}
              className="flex flex-col items-start p-2 rounded-lg border transition-colors text-left hover:border-indigo-500/50"
              style={{
                background: usuario === "analista_01@xdr.local" ? "rgba(99,102,241,0.12)" : "var(--bg2)",
                borderColor: usuario === "analista_01@xdr.local" ? "rgba(99,102,241,0.45)" : "var(--border)",
              }}
            >
              <span className="flex items-center gap-1.5 text-xs font-bold text-indigo-300">
                <UserCheck size={13} />
                Analista SOC
              </span>
              <span className="text-[10px] font-mono text-slate-400 truncate w-full mt-0.5">
                analista_01@xdr.local
              </span>
            </button>

            <button
              type="button"
              onClick={() => autocompletarPerfil("admin_sistema@xdr.local")}
              disabled={cargando}
              className="flex flex-col items-start p-2 rounded-lg border transition-colors text-left hover:border-purple-500/50"
              style={{
                background: usuario === "admin_sistema@xdr.local" ? "rgba(168,85,247,0.12)" : "var(--bg2)",
                borderColor: usuario === "admin_sistema@xdr.local" ? "rgba(168,85,247,0.45)" : "var(--border)",
              }}
            >
              <span className="flex items-center gap-1.5 text-xs font-bold text-purple-300">
                <ShieldAlert size={13} />
                Admin Sistema
              </span>
              <span className="text-[10px] font-mono text-slate-400 truncate w-full mt-0.5">
                admin_sistema@xdr.local
              </span>
            </button>
          </div>
          <p style={{ fontSize: "10px", color: "var(--txt3)", marginTop: "8px", textAlign: "center" }}>
            Contraseña predeterminada: <code style={{ color: "#a5b4fc" }}>Demo1234!</code>
          </p>
        </div>
      </div>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
