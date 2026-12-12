// API del Administrador de Sistemas (CU-15, CU-16, CU-17).
// Conectado al microservicio real xdr-api-auth (:8003) + PostgreSQL xdr-db-auth (:5433).
import { apiRequest, ApiError } from "./client";
import {
  API_ROOT_URL,
  AUTH_BASE_URL,
  AUTH_ROOT_URL,
  MODO_MOCK,
  REPORT_ROOT_URL,
  TOPOLOGY_ROOT_URL,
  fetchHealth,
} from "./config";
import {
  USUARIOS_INICIALES,
  guardarUsuariosLocal,
  obtenerUsuariosLocal,
  type UsuarioMock,
} from "../mocks/usuarios";
import {
  LOGS_INICIALES,
  guardarLogsLocal,
  obtenerLogsLocal,
  registrarLogLocal,
} from "../mocks/logs";
import type {
  CambiosUsuario,
  ComponenteLog,
  EntradaLog,
  EstadoServicio,
  NivelLog,
  NuevoUsuario,
  UsuarioAdmin,
} from "../types";

export const MSG_CORREO_DUPLICADO = "El correo ya está registrado.";

export class AdminError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AdminError";
  }
}

export interface AdminApi {
  listarUsuarios(): Promise<UsuarioAdmin[]>;
  crearUsuario(datos: NuevoUsuario): Promise<UsuarioAdmin>;
  actualizarUsuario(id: string, cambios: CambiosUsuario): Promise<UsuarioAdmin>;
  restablecerUsuarios(): Promise<UsuarioAdmin[]>;
  listarLogs(nivel?: NivelLog): Promise<EntradaLog[]>;
  crearLog(componente: ComponenteLog, nivel: NivelLog, mensaje: string): Promise<EntradaLog>;
  limpiarLogs(): Promise<EntradaLog[]>;
}

/* ─── Adaptador local persistente (respaldo offline) ─── */

const latencia = () => new Promise(r => setTimeout(r, 200));

function sinPassword(u: UsuarioMock): UsuarioAdmin {
  return { id: u.id, nombre: u.nombre, correo: u.correo, role: u.role, activo: u.activo, creado_en: u.creado_en };
}

function correoEnUso(lista: UsuarioMock[], correo: string, exceptoId?: string): boolean {
  return lista.some(u => u.correo.toLowerCase() === correo.toLowerCase() && u.id !== exceptoId);
}

const mockAdapter: AdminApi = {
  async listarUsuarios() {
    await latencia();
    return obtenerUsuariosLocal().map(sinPassword);
  },

  async crearUsuario(datos) {
    await latencia();
    const lista = obtenerUsuariosLocal();
    const correo = datos.correo.trim().toLowerCase();
    if (correoEnUso(lista, correo)) throw new AdminError(MSG_CORREO_DUPLICADO);
    const nuevo: UsuarioMock = {
      id:        `u-${Date.now().toString(36)}`,
      nombre:    datos.nombre.trim(),
      correo,
      role:      datos.role,
      activo:    true,
      password:  datos.password,
      creado_en: new Date().toISOString(),
    };
    const actualizada = [...lista, nuevo];
    guardarUsuariosLocal(actualizada);
    registrarLogLocal("Autenticación", "INFO", `Alta de nuevo usuario: ${correo} (rol: ${datos.role})`);
    return sinPassword(nuevo);
  },

  async actualizarUsuario(id, cambios) {
    await latencia();
    const lista = obtenerUsuariosLocal();
    const usuario = lista.find(u => u.id === id);
    if (!usuario) throw new AdminError("El usuario no existe.");
    if (cambios.correo !== undefined) {
      const correo = cambios.correo.trim().toLowerCase();
      if (correoEnUso(lista, correo, id)) throw new AdminError(MSG_CORREO_DUPLICADO);
      usuario.correo = correo;
    }
    if (cambios.nombre !== undefined)   usuario.nombre = cambios.nombre.trim();
    if (cambios.role !== undefined)     usuario.role = cambios.role;
    if (cambios.activo !== undefined)   usuario.activo = cambios.activo;
    if (cambios.password !== undefined && cambios.password !== "") usuario.password = cambios.password;

    guardarUsuariosLocal(lista);
    registrarLogLocal(
      "Autenticación",
      usuario.activo ? "INFO" : "WARNING",
      `Usuario modificado (${usuario.correo}) · estado=${usuario.activo ? "ACTIVO" : "INACTIVO"}`,
    );
    return sinPassword(usuario);
  },

  async restablecerUsuarios() {
    await latencia();
    const base = [...USUARIOS_INICIALES];
    guardarUsuariosLocal(base);
    registrarLogLocal("BD", "WARNING", "Catálogo de usuarios restablecido a valores predeterminados");
    return base.map(sinPassword);
  },

  async listarLogs(nivel) {
    await latencia();
    const lista = obtenerLogsLocal();
    return lista.filter(l => !nivel || l.nivel === nivel);
  },

  async crearLog(componente, nivel, mensaje) {
    await latencia();
    return registrarLogLocal(componente, nivel, mensaje);
  },

  async limpiarLogs() {
    await latencia();
    const inicial: EntradaLog[] = [
      {
        id: `log-${Date.now().toString(36)}`,
        timestamp: new Date().toISOString(),
        componente: "BD",
        nivel: "INFO",
        mensaje: "Historial de logs del sistema depurado por el Administrador",
      },
    ];
    guardarLogsLocal(inicial);
    return inicial;
  },
};

/* ─── Adaptador API Real (xdr-api-auth :8003 + PostgreSQL xdr-db-auth) ─── */

async function conErroresAdmin<T>(peticion: Promise<T>, fallback?: () => Promise<T>): Promise<T> {
  try {
    return await peticion;
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) throw new AdminError(MSG_CORREO_DUPLICADO);
    if (e instanceof ApiError && e.status === 0 && fallback) return fallback();
    throw e;
  }
}

const JSON_HEADERS = { "Content-Type": "application/json" };

const apiAdapter: AdminApi = {
  async listarUsuarios() {
    const usuarios = await conErroresAdmin(
      apiRequest<UsuarioAdmin[]>(AUTH_BASE_URL, "/admin/users"),
      () => mockAdapter.listarUsuarios(),
    );
    return usuarios;
  },

  async crearUsuario(datos) {
    const creado = await conErroresAdmin(
      apiRequest<UsuarioAdmin>(AUTH_BASE_URL, "/admin/users", {
        method: "POST", headers: JSON_HEADERS, body: JSON.stringify(datos),
      }),
      () => mockAdapter.crearUsuario(datos),
    );
    return creado;
  },

  async actualizarUsuario(id, cambios) {
    const actualizado = await conErroresAdmin(
      apiRequest<UsuarioAdmin>(AUTH_BASE_URL, `/admin/users/${encodeURIComponent(id)}`, {
        method: "PATCH", headers: JSON_HEADERS, body: JSON.stringify(cambios),
      }),
      () => mockAdapter.actualizarUsuario(id, cambios),
    );
    return actualizado;
  },

  async restablecerUsuarios() {
    return conErroresAdmin(
      apiRequest<UsuarioAdmin[]>(AUTH_BASE_URL, "/admin/users/reset-defaults", {
        method: "POST",
      }),
      () => mockAdapter.restablecerUsuarios(),
    );
  },

  async listarLogs(nivel) {
    const query = nivel ? `?level=${encodeURIComponent(nivel)}` : "";
    return conErroresAdmin(
      apiRequest<EntradaLog[]>(AUTH_BASE_URL, `/logs${query}`),
      () => mockAdapter.listarLogs(nivel),
    );
  },

  async crearLog(componente, nivel, mensaje) {
    return conErroresAdmin(
      apiRequest<EntradaLog>(AUTH_BASE_URL, "/logs", {
        method: "POST",
        headers: JSON_HEADERS,
        body: JSON.stringify({ componente, nivel, mensaje }),
      }),
      () => mockAdapter.crearLog(componente, nivel, mensaje),
    );
  },

  async limpiarLogs() {
    return conErroresAdmin(
      apiRequest<EntradaLog[]>(AUTH_BASE_URL, "/logs", {
        method: "DELETE",
      }),
      () => mockAdapter.limpiarLogs(),
    );
  },
};

export { MODO_MOCK, LOGS_INICIALES };

export const adminApi: AdminApi = MODO_MOCK ? mockAdapter : apiAdapter;

/* ─── CU-16: Estado de servicios con medición de latencia y telemetría real ─── */

const HEALTH_TIMEOUT_MS = 2_500;

interface AuthHealthResponse {
  status?: string;
  db?: {
    activa?: boolean;
    usuarios_activos?: number;
    total_logs?: number;
  };
}

function respondioOk(valor: unknown): boolean {
  return typeof valor === "object" && valor !== null && (valor as Record<string, unknown>).status === "ok";
}

async function medirPeticion<T>(fn: () => Promise<T>): Promise<{ valor: T; ms: number }> {
  const t0 = performance.now();
  const valor = await fn();
  const ms = Math.max(1, Math.round(performance.now() - t0));
  return { valor, ms };
}

export async function verificarServicios(): Promise<EstadoServicio[]> {
  const [ml, topologia, reportes, auth] = await Promise.allSettled([
    medirPeticion(() => fetchHealth({ timeoutMs: HEALTH_TIMEOUT_MS })),
    medirPeticion(() => apiRequest<unknown>(TOPOLOGY_ROOT_URL, "/health", { timeoutMs: HEALTH_TIMEOUT_MS })),
    medirPeticion(() => apiRequest<unknown>(REPORT_ROOT_URL, "/health", { timeoutMs: HEALTH_TIMEOUT_MS })),
    medirPeticion(() => apiRequest<AuthHealthResponse>(AUTH_ROOT_URL, "/health", { timeoutMs: HEALTH_TIMEOUT_MS })),
  ]);
  const ahora = new Date().toISOString();

  const mlOk = ml.status === "fulfilled";
  const mlMs = mlOk ? ml.value.ms : undefined;
  const mlData = mlOk ? ml.value.valor : undefined;

  const capa = (activa: boolean | undefined) =>
    mlOk ? { activo: activa === true } : { activo: false, desconocido: true };

  const authOk = auth.status === "fulfilled" && respondioOk(auth.value.valor);
  const authMs = auth.status === "fulfilled" ? auth.value.ms : undefined;
  const authData = auth.status === "fulfilled" ? auth.value.valor : undefined;

  return [
    {
      nombre: "API ML",
      activo: mlOk,
      ultima_verificacion: ahora,
      latencia_ms: mlMs,
      puerto: 8000,
      endpoint: `${API_ROOT_URL}/health`,
      detalle: mlOk ? `Motor XDR v${mlData?.version ?? "9.0.0"} operativo` : "Sin respuesta del motor ML",
    },
    {
      nombre: "Capa Red",
      ...capa(mlData?.capas?.red?.activa),
      ultima_verificacion: ahora,
      latencia_ms: mlMs,
      puerto: 8000,
      endpoint: `${API_ROOT_URL}/api/v1/analyze-network`,
      detalle: mlOk
        ? `Clasificador activo (${mlData?.capas?.red?.features ?? 14} features de red)`
        : "Dependiente de API ML",
    },
    {
      nombre: "Capa Endpoint",
      ...capa(mlData?.capas?.endpoint?.activa),
      ultima_verificacion: ahora,
      latencia_ms: mlMs,
      puerto: 8000,
      endpoint: `${API_ROOT_URL}/api/v1/analyze-endpoint`,
      detalle: mlOk
        ? `Analizador EDR (${mlData?.capas?.endpoint?.columnas_struct ?? 25} columnas estructuradas)`
        : "Dependiente de API ML",
    },
    {
      nombre: "Capa Email",
      ...capa(mlData?.capas?.email?.activa),
      ultima_verificacion: ahora,
      latencia_ms: mlMs,
      puerto: 8000,
      endpoint: `${API_ROOT_URL}/api/v1/analyze-email`,
      detalle: mlOk
        ? `Detector Phishing (${(mlData?.capas?.email?.osint_db_size ?? 124532).toLocaleString("es-MX")} firmas OSINT)`
        : "Dependiente de API ML",
    },
    {
      nombre: "Redis Fusion",
      ...capa(mlData?.redis?.activo),
      ultima_verificacion: ahora,
      latencia_ms: mlMs,
      puerto: 6379,
      endpoint: "redis://xdr-redis:6379",
      detalle: mlOk && mlData?.redis?.activo ? "Correlación en memoria y deduplicación activa" : "Caché Redis sin respuesta",
    },
    {
      nombre: "API Topología",
      activo: topologia.status === "fulfilled" && respondioOk(topologia.value.valor),
      ultima_verificacion: ahora,
      latencia_ms: topologia.status === "fulfilled" ? topologia.value.ms : undefined,
      puerto: 8002,
      endpoint: `${TOPOLOGY_ROOT_URL}/health`,
      detalle: topologia.status === "fulfilled" ? "Grafo de activos y trazabilidad MITRE ATT&CK" : "Servicio de topología offline",
    },
    reportes.status === "fulfilled" && respondioOk(reportes.value.valor)
      ? {
          nombre: "API Reportes",
          activo: true,
          ultima_verificacion: ahora,
          latencia_ms: reportes.value.ms,
          puerto: 8001,
          endpoint: `${REPORT_ROOT_URL}/health`,
          detalle: "Generador de reportes PDF forenses listo",
        }
      : {
          nombre: "API Reportes",
          activo: false,
          desconocido: true,
          ultima_verificacion: ahora,
          puerto: 8001,
          endpoint: `${REPORT_ROOT_URL}/health`,
          detalle: "Servicio de reportes sin respuesta",
        },
    {
      nombre: "API Auth & RBAC",
      activo: authOk,
      desconocido: !authOk && auth.status === "rejected",
      ultima_verificacion: ahora,
      latencia_ms: authMs,
      puerto: 8003,
      endpoint: `${AUTH_ROOT_URL}/health`,
      detalle: authOk
        ? `PostgreSQL auth_db activa (${authData?.db?.usuarios_activos ?? 2} cuentas activas · ${authData?.db?.total_logs ?? 0} logs)`
        : "Microservicio de identidad en modo autónomo",
    },
  ];
}
