import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Activity, Clock, Server, CheckCircle } from "lucide-react";
import { StatusPanel } from "../../components/StatusPanel";
import { adminApi, verificarServicios } from "../../api/admin";
import type { EstadoServicio } from "../../types";

// CU-16 / RF37: estado y telemetría en vivo de servicios de la plataforma XDR
export function Services() {
  const [servicios, setServicios] = useState<EstadoServicio[]>([]);
  const [cargando, setCargando] = useState(true);
  const [intervaloSeg, setIntervaloSeg] = useState<number>(15);
  const [avisoDiagnostico, setAvisoDiagnostico] = useState<string | null>(null);

  const actualizar = useCallback(async () => {
    setCargando(true);
    const resultado = await verificarServicios();
    setServicios(resultado);
    setCargando(false);
  }, []);

  useEffect(() => {
    actualizar();
  }, [actualizar]);

  useEffect(() => {
    if (intervaloSeg <= 0) return;
    const t = setInterval(actualizar, intervaloSeg * 1000);
    return () => clearInterval(t);
  }, [intervaloSeg, actualizar]);

  useEffect(() => {
    if (!avisoDiagnostico) return;
    const t = setTimeout(() => setAvisoDiagnostico(null), 4000);
    return () => clearTimeout(t);
  }, [avisoDiagnostico]);

  const online = servicios.filter(s => !s.desconocido && s.activo).length;
  const offline = servicios.filter(s => !s.desconocido && !s.activo).length;
  const desconocidos = servicios.filter(s => s.desconocido).length;
  const total = servicios.length;
  const disponibilidad = total > 0 ? Math.round((online / total) * 100) : 0;

  const conLatencia = servicios.filter(s => typeof s.latencia_ms === "number");
  const latenciaPromedio = conLatencia.length > 0
    ? Math.round(conLatencia.reduce((acc, s) => acc + (s.latencia_ms ?? 0), 0) / conLatencia.length)
    : 0;

  const ultima = servicios[0]?.ultima_verificacion;

  const handleRegistrarDiagnostico = async () => {
    await adminApi.crearLog(
      "API",
      offline > 0 || desconocidos > 0 ? "WARNING" : "INFO",
      `Diagnóstico de servicios ejecutado: ${online}/${total} ONLINE (${disponibilidad}% disponibilidad, latencia media ${latenciaPromedio} ms)`,
    );
    setAvisoDiagnostico("Reporte de diagnóstico guardado en los Logs del Sistema.");
  };

  const resumen = [
    { label: "Online",            valor: online,                  color: "var(--green)" },
    { label: "Offline",           valor: offline,                 color: "var(--red)" },
    { label: "Desconocido",       valor: desconocidos,            color: "#f59e0b" },
    { label: "Disponibilidad",    valor: `${disponibilidad}%`,    color: disponibilidad >= 85 ? "#10b981" : "#f59e0b" },
    { label: "Latencia promedio", valor: `${latenciaPromedio} ms`, color: "#93c5fd" },
  ];

  return (
    <div className="p-4 sm:p-6 flex flex-col gap-4">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-end gap-3">
        <div>
          <h1 style={{ fontSize: "20px", fontWeight: 800, color: "#fff", letterSpacing: "-0.3px" }}>
            Estado de servicios
          </h1>
          <p style={{ fontSize: "12px", color: "var(--txt2)", marginTop: "2px" }}>
            Monitoreo activo, latencia y disponibilidad de los microservicios de la plataforma XDR
            {ultima && !cargando && (
              <>
                {" · "}Última verificación:{" "}
                <span className="font-mono">{new Date(ultima).toLocaleTimeString("es-MX")}</span>
              </>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg" style={{ background: "var(--bg3)", border: "1px solid var(--border)" }}>
            <Clock size={13} style={{ color: "var(--txt3)" }} />
            <span style={{ fontSize: "11px", color: "var(--txt3)", fontWeight: 600 }}>Auto-refresco:</span>
            <select
              value={intervaloSeg}
              onChange={e => setIntervaloSeg(Number(e.target.value))}
              style={{
                background: "transparent",
                border: "none",
                color: "var(--txt)",
                fontSize: "11px",
                fontWeight: 700,
                outline: "none",
                cursor: "pointer",
              }}
            >
              <option value={0} style={{ background: "#0f172a" }}>Manual</option>
              <option value={5} style={{ background: "#0f172a" }}>Cada 5 s</option>
              <option value={15} style={{ background: "#0f172a" }}>Cada 15 s</option>
              <option value={30} style={{ background: "#0f172a" }}>Cada 30 s</option>
            </select>
          </div>

          <button
            type="button"
            onClick={handleRegistrarDiagnostico}
            disabled={cargando || servicios.length === 0}
            className="flex items-center gap-1.5"
            style={{
              padding: "8px 12px",
              borderRadius: "8px",
              fontSize: "12px",
              fontWeight: 600,
              background: "rgba(255,255,255,0.04)",
              border: "1px solid var(--border)",
              color: "var(--txt2)",
              cursor: cargando ? "default" : "pointer",
            }}
          >
            <Activity size={13} />
            Auditar en Logs
          </button>

          <button
            onClick={actualizar}
            disabled={cargando}
            className="flex items-center gap-2"
            style={{
              padding: "8px 14px", borderRadius: "8px", fontSize: "12px", fontWeight: 700,
              fontFamily: "Syne, sans-serif", border: "none", color: "#fff", background: "#7c3aed",
              cursor: cargando ? "default" : "pointer", opacity: cargando ? 0.7 : 1,
            }}
          >
            <RefreshCw size={14} style={{ animation: cargando ? "spin 1s linear infinite" : "none" }} />
            {cargando ? "Verificando..." : "Actualizar"}
          </button>
        </div>
      </div>

      {avisoDiagnostico && (
        <div role="status" className="flex items-center gap-2" style={{
          padding: "8px 10px", borderRadius: "8px", fontSize: "12px",
          background: "rgba(16,185,129,0.12)", border: "1px solid rgba(16,185,129,0.3)", color: "#10b981",
        }}>
          <CheckCircle size={14} />
          {avisoDiagnostico}
        </div>
      )}

      {/* KPIs de Servicios */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        {resumen.map(r => (
          <div
            key={r.label}
            style={{
              background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: "10px",
              padding: "10px 14px",
            }}
          >
            <span style={{ fontSize: "9px", fontWeight: 700, letterSpacing: "0.8px", textTransform: "uppercase", color: "var(--txt3)" }}>
              {r.label}
            </span>
            <p style={{ fontSize: "20px", fontWeight: 800, color: r.color, marginTop: "2px" }}>
              {cargando ? "–" : r.valor}
            </p>
          </div>
        ))}
      </div>

      {/* Tarjetas de estado visual */}
      {servicios.length > 0 && <StatusPanel servicios={servicios} />}

      {/* Tabla de Inspección Técnica y Telemetría de Microservicios */}
      {servicios.length > 0 && (
        <div style={{ background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: "10px", overflowX: "auto" }}>
          <div className="flex items-center justify-between px-4 py-3" style={{ borderBottom: "1px solid var(--border)" }}>
            <div className="flex items-center gap-2">
              <Server size={14} style={{ color: "#a5b4fc" }} />
              <span style={{ fontSize: "12px", fontWeight: 700, color: "#fff" }}>
                Inspección Técnica de Nodos y Capas XDR
              </span>
            </div>
            <span style={{ fontSize: "11px", color: "var(--txt3)" }}>
              Timeout de sondeo: 2,500 ms
            </span>
          </div>

          <table style={{ width: "100%", minWidth: "740px", textAlign: "left", borderCollapse: "collapse", fontSize: "12px" }}>
            <thead style={{ background: "var(--bg2)", color: "var(--txt2)" }}>
              <tr>
                <th style={{ padding: "10px 16px", fontWeight: 600 }}>Componente</th>
                <th style={{ padding: "10px 16px", fontWeight: 600 }}>Puerto</th>
                <th style={{ padding: "10px 16px", fontWeight: 600 }}>Endpoint / URI</th>
                <th style={{ padding: "10px 16px", fontWeight: 600 }}>Latencia</th>
                <th style={{ padding: "10px 16px", fontWeight: 600 }}>Diagnóstico Técnico</th>
                <th style={{ padding: "10px 16px", fontWeight: 600, width: "120px" }}>Estado</th>
              </tr>
            </thead>
            <tbody>
              {servicios.map(s => {
                const esOnline = !s.desconocido && s.activo;
                const esDesconocido = Boolean(s.desconocido);
                return (
                  <tr key={s.nombre} style={{ borderTop: "1px solid var(--border)", color: "var(--txt)" }}>
                    <td style={{ padding: "10px 16px", fontWeight: 700, color: "#fff" }}>{s.nombre}</td>
                    <td className="font-mono" style={{ padding: "10px 16px", color: "var(--txt3)" }}>
                      {s.puerto ? `:${s.puerto}` : "–"}
                    </td>
                    <td className="font-mono" style={{ padding: "10px 16px", fontSize: "11px", color: "#93c5fd" }}>
                      {s.endpoint ?? "–"}
                    </td>
                    <td className="font-mono" style={{ padding: "10px 16px" }}>
                      {typeof s.latencia_ms === "number" ? (
                        <span style={{ color: s.latencia_ms < 150 ? "#10b981" : s.latencia_ms < 500 ? "#f59e0b" : "#ef4444", fontWeight: 700 }}>
                          {s.latencia_ms} ms
                        </span>
                      ) : (
                        <span style={{ color: "var(--txt3)" }}>–</span>
                      )}
                    </td>
                    <td style={{ padding: "10px 16px", color: "var(--txt2)" }}>
                      {s.detalle ?? "Operación nominal"}
                    </td>
                    <td style={{ padding: "10px 16px" }}>
                      <span style={{
                        fontSize: "9px", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.6px",
                        padding: "3px 8px", borderRadius: "5px",
                        background: esOnline ? "rgba(16,185,129,0.12)" : esDesconocido ? "rgba(245,158,11,0.12)" : "rgba(239,68,68,0.12)",
                        color:      esOnline ? "#10b981"               : esDesconocido ? "#f59e0b"               : "#ef4444",
                        border:     `1px solid ${esOnline ? "rgba(16,185,129,0.3)" : esDesconocido ? "rgba(245,158,11,0.3)" : "rgba(239,68,68,0.3)"}`,
                      }}>
                        {esOnline ? "ONLINE" : esDesconocido ? "DESCONOCIDO" : "OFFLINE"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <p style={{ fontSize: "11px", color: "var(--txt3)" }}>
        «Desconocido» indica que el servicio no respondió dentro del umbral de 2.5 segundos o que su estado depende de otro nodo sin respuesta.
      </p>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
