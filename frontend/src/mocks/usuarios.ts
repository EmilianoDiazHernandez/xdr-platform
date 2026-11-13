// Almacén de respaldo para desarrollo local (cuando VITE_AUTH_MODE=mock).
// En producción/entorno Docker opera contra PostgreSQL vía xdr-api-auth (:8003).
import type { Role } from "../types";

export interface UsuarioMock {
  id:        string;
  nombre:    string;
  correo:    string;
  role:      Role;
  activo:    boolean;
  password:  string;
  creado_en: string;
}

const PASSWORD_DEMO = "Demo1234!";
const STORAGE_KEY_USERS = "xdr.mock.usuarios.v1";

export const USUARIOS_INICIALES: UsuarioMock[] = [
  { id: "00000000-0000-0000-0000-000000000001", nombre: "Analista 01",      correo: "analista_01@xdr.local",   role: "security_analyst", activo: true,  password: PASSWORD_DEMO, creado_en: "2026-01-15T09:00:00Z" },
  { id: "00000000-0000-0000-0000-000000000002", nombre: "Admin Sistema",    correo: "admin_sistema@xdr.local", role: "sys_admin",        activo: true,  password: PASSWORD_DEMO, creado_en: "2026-01-15T09:05:00Z" },
  { id: "00000000-0000-0000-0000-000000000003", nombre: "Usuario Inactivo", correo: "inactivo@xdr.local",      role: "security_analyst", activo: false, password: PASSWORD_DEMO, creado_en: "2026-02-01T12:00:00Z" },
];

export function obtenerUsuariosLocal(): UsuarioMock[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_USERS);
    if (!raw) return [...USUARIOS_INICIALES];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : [...USUARIOS_INICIALES];
  } catch {
    return [...USUARIOS_INICIALES];
  }
}

export function guardarUsuariosLocal(lista: UsuarioMock[]): void {
  try {
    localStorage.setItem(STORAGE_KEY_USERS, JSON.stringify(lista));
  } catch {
    // Ignorar errores de cuota
  }
}

export const usuariosMock: UsuarioMock[] = obtenerUsuariosLocal();
