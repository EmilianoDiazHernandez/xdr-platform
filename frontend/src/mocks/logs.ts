// Almacén de respaldo para desarrollo local (cuando VITE_AUTH_MODE=mock).
// En entorno Docker opera contra la tabla system_logs en PostgreSQL vía xdr-api-auth (:8003).
import type { ComponenteLog, EntradaLog, NivelLog } from "../types";

const STORAGE_KEY_LOGS = "xdr.mock.logs.v1";

export const LOGS_INICIALES: EntradaLog[] = [
  { id: "log-0001", timestamp: "2026-10-15T09:58:12Z", componente: "API",           nivel: "INFO",    mensaje: "GET /api/v1/alertas 200 (28 ms) - Consulta de alertas activas" },
  { id: "log-0002", timestamp: "2026-10-15T09:57:40Z", componente: "BD",            nivel: "WARNING", mensaje: "Consulta de agregación pesada en hipertabla flujos_trafico (1.4 s)" },
  { id: "log-0003", timestamp: "2026-10-15T09:55:03Z", componente: "Servidor web",  nivel: "INFO",    mensaje: "Proxy inverso y servidor de recursos estáticos activos en puerto 3000" },
  { id: "log-0004", timestamp: "2026-10-15T09:52:47Z", componente: "Autenticación", nivel: "INFO",    mensaje: "Servicio de identidad RBAC inicializado correctamente (JWT HS256)" },
  { id: "log-0005", timestamp: "2026-10-15T09:50:19Z", componente: "BD",            nivel: "INFO",    mensaje: "Conexión verificada hacia hipertablas TimescaleDB y pool de auth_db" },
  { id: "log-0006", timestamp: "2026-10-15T09:47:31Z", componente: "Autenticación", nivel: "WARNING", mensaje: "Intento de inicio de sesión rechazado para cuenta desactivada (inactivo@xdr.local)" },
  { id: "log-0007", timestamp: "2026-10-15T09:44:08Z", componente: "API",           nivel: "ERROR",   mensaje: "Reintento de conexión exitoso tras latencia transitoria en colector Zeek" },
  { id: "log-0008", timestamp: "2026-10-15T09:40:55Z", componente: "API",           nivel: "INFO",    mensaje: "POST /api/v1/reports/generate 200 (1.9 s) - Reporte PDF forense generado" },
  { id: "log-0009", timestamp: "2026-10-15T09:36:22Z", componente: "BD",            nivel: "INFO",    mensaje: "Mantenimiento automático de índices y estadísticas completado" },
  { id: "log-0010", timestamp: "2026-10-15T09:31:10Z", componente: "Servidor web",  nivel: "WARNING", mensaje: "Certificado TLS local próximo a renovación programada (14 días)" },
  { id: "log-0011", timestamp: "2026-10-15T09:27:45Z", componente: "Autenticación", nivel: "INFO",    mensaje: "Inicio de sesión exitoso: admin_sistema@xdr.local (rol: sys_admin)" },
  { id: "log-0012", timestamp: "2026-10-15T09:20:03Z", componente: "API",           nivel: "INFO",    mensaje: "Motor de correlación XDR sincronizado con Redis (ventana activa)" },
];

export function obtenerLogsLocal(): EntradaLog[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_LOGS);
    if (!raw) return [...LOGS_INICIALES];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [...LOGS_INICIALES];
  } catch {
    return [...LOGS_INICIALES];
  }
}

export function guardarLogsLocal(lista: EntradaLog[]): void {
  try {
    localStorage.setItem(STORAGE_KEY_LOGS, JSON.stringify(lista));
  } catch {
    // Ignorar errores de cuota
  }
}

export function registrarLogLocal(componente: ComponenteLog, nivel: NivelLog, mensaje: string): EntradaLog {
  const actual = obtenerLogsLocal();
  const nuevo: EntradaLog = {
    id: `log-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
    componente,
    nivel,
    mensaje,
  };
  const actualizado = [nuevo, ...actual].slice(0, 500);
  guardarLogsLocal(actualizado);
  return nuevo;
}

export const logsMock: EntradaLog[] = obtenerLogsLocal();
