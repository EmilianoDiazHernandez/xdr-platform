import { useCallback, useEffect, useMemo, useState } from "react";
import { Search, Download, FileText, Trash2, PlusCircle, RefreshCw, CheckCircle, AlertCircle } from "lucide-react";
import { adminApi, MODO_MOCK } from "../../api/admin";
import { ApiError } from "../../api/client";
import { DemoBanner } from "../../components/DemoBanner";
import { generarCsv } from "../../lib/csv";
import { descargarBlob } from "../../lib/download";
import { fechaDe, formatFechaHora, sufijoArchivo } from "../../lib/format";
import type { ComponenteLog, EntradaLog, NivelLog } from "../../types";

// CU-17 / RF38: consulta, filtrado forense y exportación de logs del sistema (PostgreSQL system_logs)

const COMPONENTES: readonly ComponenteLog[] = ["BD", "API", "Servidor web", "Autenticación"];
const NIVELES: readonly NivelLog[] = ["INFO", "WARNING", "ERROR"];

const CSV_ENCABEZADOS = ["ID", "Timestamp", "Componente", "Nivel", "Mensaje"] as const;

const NIVEL_UI: Record<NivelLog, { color: string; bg: string; border: string }> = {
  INFO:    { color: "#93c5fd", bg: "rgba(59,130,246,0.12)", border: "rgba(59,130,246,0.3)" },
  WARNING: { color: "#f59e0b", bg: "rgba(245,158,11,0.12)", border: "rgba(245,158,11,0.3)" },
  ERROR:   { color: "#ef4444", bg: "rgba(239,68,68,0.12)",  border: "rgba(239,68,68,0.3)" },
};

const labelStyle: React.CSSProperties = {
  display: "block", fontSize: "9px", fontWeight: 700, letterSpacing: "0.8px",
  textTransform: "uppercase", color: "var(--txt3)", marginBottom: "4px",
};

const selectStyle: React.CSSProperties = {
  background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: "8px",
  padding: "6px 10px", fontSize: "12px", color: "var(--txt)", outline: "none",
};

const botonSecundario: React.CSSProperties = {
  padding: "7px 12px", borderRadius: "8px", fontSize: "12px", fontWeight: 600,
  background: "rgba(255,255,255,0.04)", border: "1px solid var(--border)", color: "var(--txt2)", cursor: "pointer",
};

function esNivel(v: string): v is NivelLog {
  return NIVELES.some(n => n === v);
}

function esComponente(v: string): v is ComponenteLog {
  return COMPONENTES.some(c => c === v);
}

export function Logs() {
  const [logs, setLogs] = useState<EntradaLog[]>([]);
  const [cargando, setCargando] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [aviso, setAviso] = useState<string | null>(null);

  // Filtros
  const [busqueda, setBusqueda] = useState("");
  const [nivel, setNivel] = useState<NivelLog | "todos">("todos");
  const [componente, setComponente] = useState<ComponenteLog | "todos">("todos");
  const [desde, setDesde] = useState("");
  const [hasta, setHasta] = useState("");

  const cargarLogs = useCallback(async () => {
    setCargando(true);
    setError(null);
    try {
      const data = await adminApi.listarLogs();
      setLogs(data);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "No se pudieron cargar los logs del sistema.");
    } finally {
      setCargando(false);
    }
  }, []);

  useEffect(() => {
    cargarLogs();
  }, [cargarLogs]);

  useEffect(() => {
    if (!aviso) return;
    const t = setTimeout(() => setAviso(null), 3500);
    return () => clearTimeout(t);
  }, [aviso]);

  const rangoInvalido = desde !== "" && hasta !== "" && desde > hasta;

  const conteos = useMemo(() => {
    return {
      todos:   logs.length,
      INFO:    logs.filter(l => l.nivel === "INFO").length,
      WARNING: logs.filter(l => l.nivel === "WARNING").length,
      ERROR:   logs.filter(l => l.nivel === "ERROR").length,
    };
  }, [logs]);

  const visibles = useMemo(() => {
    const q = busqueda.trim().toLowerCase();
    return logs
      .filter(l => {
        if (nivel !== "todos" && l.nivel !== nivel) return false;
        if (componente !== "todos" && l.componente !== componente) return false;
        if (q && !l.mensaje.toLowerCase().includes(q) && !l.componente.toLowerCase().includes(q)) return false;
        if (!rangoInvalido) {
          const dia = fechaDe(l.timestamp);
          if (desde && dia < desde) return false;
          if (hasta && dia > hasta) return false;
        }
        return true;
      })
      .sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  }, [logs, nivel, componente, busqueda, desde, hasta, rangoInvalido]);

  const hayFiltros = busqueda !== "" || nivel !== "todos" || componente !== "todos" || desde !== "" || hasta !== "";

  const restablecerFiltros = () => {
    setBusqueda("");
    setNivel("todos");
    setComponente("todos");
    setDesde("");
    setHasta("");
  };

  const handleExportarCsv = () => {
    if (visibles.length === 0) return;
    const filas = visibles.map(l => [l.id, l.timestamp, l.componente, l.nivel, l.mensaje]);
    descargarBlob(generarCsv(CSV_ENCABEZADOS, filas), `LOGS-${sufijoArchivo(new Date())}.csv`);
    setAviso(`Exportados ${visibles.length} registros a CSV.`);
  };

  const handleExportarTxt = () => {
    if (visibles.length === 0) return;
    const lineas = visibles.map(
      l => `[${l.timestamp}] [${l.nivel.padEnd(7)}] [${l.componente.padEnd(13)}] ${l.mensaje}`,
    );
    const blob = new Blob([lineas.join("\n") + "\n"], { type: "text/plain;charset=utf-8;" });
    descargarBlob(blob, `LOGS-${sufijoArchivo(new Date())}.txt`);
    setAviso(`Exportados ${visibles.length} registros a TXT.`);
  };

  const handleInyectarEvento = async () => {
    try {
      const creado = await adminApi.crearLog(
        "API",
        "INFO",
        `Evento de verificación manual registrado por el Administrador (${new Date().toLocaleTimeString("es-MX")})`,
      );
      setLogs(prev => [creado, ...prev]);
      setAviso("Evento de prueba registrado en PostgreSQL.");
    } catch {
      setError("No se pudo registrar el evento en la base de datos.");
    }
  };

  const handleLimpiarLogs = async () => {
    if (!window.confirm("¿Desea depurar el historial de logs del sistema? Quedará constancia de esta acción.")) return;
    setCargando(true);
    try {
      const nuevos = await adminApi.limpiarLogs();
      setLogs(nuevos);
      setAviso("Historial de logs depurado correctamente.");
    } catch {
      setError("No se pudo depurar el historial de logs.");
    } finally {
      setCargando(false);
    }
  };

  return (
    <div className="p-4 sm:p-6 flex flex-col gap-4">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-end gap-3">
        <div>
          <h1 style={{ fontSize: "20px", fontWeight: 800, color: "#fff", letterSpacing: "-0.3px" }}>
            Logs del sistema
          </h1>
          <p style={{ fontSize: "12px", color: "var(--txt2)", marginTop: "2px" }}>
            Registro centralizado de eventos de Base de Datos, API, Servidor Web y Autenticación RBAC
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleInyectarEvento}
            className="flex items-center gap-1.5"
            style={botonSecundario}
            title="Registrar un evento de auditoría de prueba en la base de datos"
          >
            <PlusCircle size={13} />
            Evento prueba
          </button>
          <button
            type="button"
            onClick={handleExportarCsv}
            disabled={visibles.length === 0}
            className="flex items-center gap-1.5"
            style={botonSecundario}
          >
            <Download size={13} />
            CSV
          </button>
          <button
            type="button"
            onClick={handleExportarTxt}
            disabled={visibles.length === 0}
            className="flex items-center gap-1.5"
            style={botonSecundario}
          >
            <FileText size={13} />
            TXT
          </button>
          <button
            type="button"
            onClick={handleLimpiarLogs}
            disabled={cargando || logs.length <= 1}
            className="flex items-center gap-1.5"
            style={{ ...botonSecundario, color: "#fca5a5" }}
          >
            <Trash2 size={13} />
            Depurar
          </button>
          <button
            type="button"
            onClick={cargarLogs}
            disabled={cargando}
            className="flex items-center gap-1.5"
            style={{
              padding: "7px 14px", borderRadius: "8px", fontSize: "12px", fontWeight: 700,
              fontFamily: "Syne, sans-serif", border: "none", color: "#fff", background: "#7c3aed",
              cursor: cargando ? "default" : "pointer",
            }}
          >
            <RefreshCw size={13} />
            Refrescar
          </button>
        </div>
      </div>

      {MODO_MOCK && <DemoBanner />}

      {/* Badges interactivos de severidad */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <button
          type="button"
          onClick={() => setNivel("todos")}
          className="text-left transition-all"
          style={{
            background: nivel === "todos" ? "rgba(124,58,237,0.14)" : "var(--bg3)",
            border: `1px solid ${nivel === "todos" ? "rgba(124,58,237,0.5)" : "var(--border)"}`,
            borderRadius: "10px",
            padding: "10px 14px",
            cursor: "pointer",
          }}
        >
          <span style={{ fontSize: "9px", fontWeight: 700, letterSpacing: "0.8px", textTransform: "uppercase", color: "var(--txt3)" }}>
            Total registros
          </span>
          <p style={{ fontSize: "20px", fontWeight: 800, color: "#fff", marginTop: "2px" }}>
            {cargando ? "–" : conteos.todos}
          </p>
        </button>

        {NIVELES.map(n => {
          const ui = NIVEL_UI[n];
          const activo = nivel === n;
          return (
            <button
              key={n}
              type="button"
              onClick={() => setNivel(activo ? "todos" : n)}
              className="text-left transition-all"
              style={{
                background: activo ? ui.bg : "var(--bg3)",
                border: `1px solid ${activo ? ui.border : "var(--border)"}`,
                borderRadius: "10px",
                padding: "10px 14px",
                cursor: "pointer",
              }}
            >
              <span style={{ fontSize: "9px", fontWeight: 700, letterSpacing: "0.8px", textTransform: "uppercase", color: "var(--txt3)" }}>
                Nivel {n}
              </span>
              <p style={{ fontSize: "20px", fontWeight: 800, color: ui.color, marginTop: "2px" }}>
                {cargando ? "–" : conteos[n]}
              </p>
            </button>
          );
        })}
      </div>

      {/* Barra de filtros combinados */}
      <div
        className="flex flex-wrap items-end gap-3"
        style={{ background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: "10px", padding: "12px 14px" }}
      >
        <div className="flex-1 min-w-[200px]">
          <label htmlFor="logs-busqueda" style={labelStyle}>Buscar en mensaje</label>
          <div className="relative">
            <Search size={14} className="absolute" style={{ left: "10px", top: "50%", transform: "translateY(-50%)", color: "var(--txt3)" }} />
            <input
              id="logs-busqueda"
              type="text"
              placeholder="Filtrar por texto, endpoint, correo..."
              value={busqueda}
              onChange={e => setBusqueda(e.target.value)}
              style={{ ...selectStyle, width: "100%", paddingLeft: "32px" }}
            />
          </div>
        </div>

        <div>
          <label htmlFor="logs-componente" style={labelStyle}>Componente</label>
          <select
            id="logs-componente"
            value={componente}
            onChange={e => setComponente(esComponente(e.target.value) ? e.target.value : "todos")}
            style={selectStyle}
          >
            <option value="todos">Todos</option>
            {COMPONENTES.map(c => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>

        <div>
          <label htmlFor="logs-nivel" style={labelStyle}>Nivel</label>
          <select
            id="logs-nivel"
            value={nivel}
            onChange={e => setNivel(esNivel(e.target.value) ? e.target.value : "todos")}
            style={selectStyle}
          >
            <option value="todos">Todos</option>
            {NIVELES.map(n => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>

        <div>
          <label htmlFor="logs-desde" style={labelStyle}>Desde</label>
          <input
            id="logs-desde"
            type="date"
            value={desde}
            onChange={e => setDesde(e.target.value)}
            style={{ ...selectStyle, colorScheme: "dark" }}
          />
        </div>

        <div>
          <label htmlFor="logs-hasta" style={labelStyle}>Hasta</label>
          <input
            id="logs-hasta"
            type="date"
            value={hasta}
            onChange={e => setHasta(e.target.value)}
            style={{ ...selectStyle, colorScheme: "dark" }}
          />
        </div>

        {hayFiltros && (
          <button
            type="button"
            onClick={restablecerFiltros}
            style={{ ...botonSecundario, fontSize: "11px" }}
          >
            Limpiar filtros
          </button>
        )}

        <span style={{ fontSize: "11px", color: "var(--txt3)", marginLeft: "auto" }}>
          {cargando ? "Cargando..." : `${visibles.length} registro${visibles.length === 1 ? "" : "s"}`}
        </span>
      </div>

      {rangoInvalido && (
        <div role="alert" style={{ fontSize: "12px", color: "#f59e0b" }}>
          La fecha de inicio no puede ser posterior a la fecha de fin.
        </div>
      )}

      {aviso && (
        <div role="status" className="flex items-center gap-2" style={{
          padding: "8px 10px", borderRadius: "8px", fontSize: "12px",
          background: "rgba(16,185,129,0.12)", border: "1px solid rgba(16,185,129,0.3)", color: "#10b981",
        }}>
          <CheckCircle size={14} />
          {aviso}
        </div>
      )}

      {error && (
        <div role="alert" className="flex items-center gap-2" style={{
          padding: "8px 10px", borderRadius: "8px", fontSize: "12px",
          background: "rgba(239,68,68,0.12)", border: "1px solid rgba(239,68,68,0.3)", color: "#ef4444",
        }}>
          <AlertCircle size={14} />
          {error}
        </div>
      )}

      {!cargando && !error && visibles.length === 0 && (
        <div style={{
          background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: "10px",
          padding: "24px", textAlign: "center", color: "var(--txt3)", fontSize: "13px",
        }}>
          No se encontraron registros para el filtro seleccionado.
        </div>
      )}

      {!cargando && !error && visibles.length > 0 && (
        <div style={{ background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: "8px", overflowX: "auto" }}>
          <table style={{ width: "100%", minWidth: "680px", textAlign: "left", borderCollapse: "collapse", fontSize: "12px" }}>
            <thead style={{ background: "var(--bg2)", color: "var(--txt2)" }}>
              <tr>
                <th style={{ padding: "10px 16px", fontWeight: 600, width: "190px" }}>Fecha y hora</th>
                <th style={{ padding: "10px 16px", fontWeight: 600, width: "145px" }}>Componente</th>
                <th style={{ padding: "10px 16px", fontWeight: 600, width: "110px" }}>Nivel</th>
                <th style={{ padding: "10px 16px", fontWeight: 600 }}>Mensaje</th>
              </tr>
            </thead>
            <tbody>
              {visibles.map(l => {
                const ui = NIVEL_UI[l.nivel];
                return (
                  <tr key={l.id} style={{ borderTop: "1px solid var(--border)", color: "var(--txt)" }}>
                    <td className="font-mono" style={{ padding: "10px 16px", color: "var(--txt3)", whiteSpace: "nowrap" }}>
                      {formatFechaHora(l.timestamp)}
                    </td>
                    <td style={{ padding: "10px 16px", fontWeight: 600, color: "#fff" }}>{l.componente}</td>
                    <td style={{ padding: "10px 16px" }}>
                      <span style={{
                        fontSize: "9px", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.6px",
                        padding: "3px 8px", borderRadius: "5px", background: ui.bg, color: ui.color, border: `1px solid ${ui.border}`,
                      }}>
                        {l.nivel}
                      </span>
                    </td>
                    <td className="font-mono" style={{ padding: "10px 16px" }}>{l.mensaje}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
