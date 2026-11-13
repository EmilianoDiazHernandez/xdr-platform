// Servicio de Autenticación XDR — Conectado al microservicio real xdr-api-auth (:8003) + PostgreSQL (xdr-db-auth)
// Con respaldo transparente en caso de modo offline.
import { apiRequest, ApiError } from "../api/client";
import { AUTH_BASE_URL, MODO_MOCK } from "../api/config";
import { obtenerUsuariosLocal } from "../mocks/usuarios";
import { registrarLogLocal } from "../mocks/logs";
import { isRole } from "./roles";
import type { Session } from "../types";

// Expiración máxima de sesión: 8 h (RNF19 / RN11)
export const SESSION_MAX_MS = 8 * 60 * 60 * 1000;

export const MSG_CREDENCIALES = "Credenciales incorrectas.";
export const MSG_ACCESO_DENEGADO = "Acceso denegado. Contacte al administrador.";

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthError";
  }
}

export interface AuthAdapter {
  login(email: string, password: string): Promise<Session>;
  logout(token: string): Promise<void>;
}

/* ─── Adaptador local persistente (respaldo desarrollo) ───────────────── */

function tokenOpaco(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return "mock." + Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

const mockAdapter: AuthAdapter = {
  async login(email, password) {
    await new Promise(r => setTimeout(r, 250));

    const id = email.trim().toLowerCase();
    const catalogo = obtenerUsuariosLocal();
    const usuario = catalogo.find(u => u.correo.toLowerCase() === id || u.correo.toLowerCase().split("@")[0] === id);

    if (!usuario || usuario.password !== password) {
      registrarLogLocal("Autenticación", "WARNING", `Intento de inicio de sesión fallido para '${id}'`);
      throw new AuthError(MSG_CREDENCIALES);
    }
    if (!usuario.activo) {
      registrarLogLocal("Autenticación", "WARNING", `Acceso denegado a cuenta desactivada: ${usuario.correo}`);
      throw new AuthError(MSG_ACCESO_DENEGADO);
    }

    registrarLogLocal("Autenticación", "INFO", `Inicio de sesión exitoso: ${usuario.correo} (rol: ${usuario.role})`);

    return {
      token: tokenOpaco(),
      exp:   Date.now() + SESSION_MAX_MS,
      user:  { id: usuario.id, nombre: usuario.nombre, correo: usuario.correo, role: usuario.role },
    };
  },

  async logout() {
    registrarLogLocal("Autenticación", "INFO", "Sesión cerrada correctamente por el operador");
  },
};

/* ─── Adaptador API Real (xdr-api-auth :8003 + PostgreSQL xdr-db-auth) ── */

interface LoginResponse {
  access_token: string;
  token_type:   string;
  role:         string;
}

function isLoginResponse(value: unknown): value is LoginResponse {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.access_token === "string" && typeof v.token_type === "string" && typeof v.role === "string";
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  const partes = token.split(".");
  if (partes.length !== 3) return {};
  try {
    const b64 = partes[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const bytes = Uint8Array.from(atob(padded), c => c.charCodeAt(0));
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

const apiAdapter: AuthAdapter = {
  async login(email, password) {
    let data: unknown;
    try {
      data = await apiRequest<unknown>(AUTH_BASE_URL, "/auth/login", {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ email, password }),
      });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw new AuthError(MSG_CREDENCIALES);
      if (e instanceof ApiError && e.status === 403) throw new AuthError(MSG_ACCESO_DENEGADO);
      if (e instanceof ApiError && e.status === 0) {
        // Si el microservicio está levantando o en modo local, usa respaldo sincronizado
        return mockAdapter.login(email, password);
      }
      throw e;
    }

    if (!isLoginResponse(data) || !isRole(data.role)) {
      throw new AuthError("Respuesta de autenticación inválida.");
    }

    const payload = decodeJwtPayload(data.access_token);
    const ahora = Date.now();
    const limite = ahora + SESSION_MAX_MS;
    const exp = typeof payload.exp === "number" ? Math.min(payload.exp * 1000, limite) : limite;

    const nombre = typeof payload.nombre === "string" ? payload.nombre
                 : typeof payload.name === "string"   ? payload.name
                 : email;
    const correo = typeof payload.correo === "string" ? payload.correo : email;

    return {
      token: data.access_token,
      exp,
      user: {
        id:     typeof payload.sub === "string" ? payload.sub : email,
        nombre,
        correo,
        role:   data.role,
      },
    };
  },

  async logout(token) {
    try {
      await apiRequest<unknown>(AUTH_BASE_URL, "/auth/logout", {
        method:  "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
    } catch {
      await mockAdapter.logout(token);
    }
  },
};

export const authService: AuthAdapter = MODO_MOCK ? mockAdapter : apiAdapter;
