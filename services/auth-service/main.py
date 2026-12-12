import os
import time
from datetime import datetime, timezone
from typing import List, Optional, Literal

import jwt
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, HTTPException, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# Configuración de Entorno
DB_HOST = os.getenv("AUTH_DB_HOST", "auth-db")
DB_PORT = int(os.getenv("AUTH_DB_PORT", "5432"))
DB_USER = os.getenv("AUTH_DB_USER", "auth_user")
DB_PASSWORD = os.getenv("AUTH_DB_PASSWORD", "auth_password")
DB_NAME = os.getenv("AUTH_DB_NAME", "auth_db")

JWT_SECRET = os.getenv("JWT_SECRET", "xdr-super-secret-jwt-key-2026-escom-ipn")
JWT_ALGORITHM = "HS256"
SESSION_MAX_SECONDS = 8 * 60 * 60  # 8 horas (RN11)

app = FastAPI(
    title="XDR Auth & Admin Service",
    description="Microservicio desacoplado de Identidad, RBAC y Auditoría del Sistema XDR",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db_connection():
    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        dbname=DB_NAME,
        cursor_factory=RealDictCursor,
    )


def ensure_schema_and_seed():
    """Garantiza que las tablas, extensiones y usuarios base existan siempre en auth-db."""
    retries = 15
    for attempt in range(retries):
        try:
            conn = get_db_connection()
            with conn:
                with conn.cursor() as cur:
                    cur.execute('CREATE EXTENSION IF NOT EXISTS "uuid-ossp";')
                    cur.execute('CREATE EXTENSION IF NOT EXISTS "pgcrypto";')

                    # Verificar si la tabla users tiene la estructura completa esperada
                    cur.execute("""
                        SELECT column_name
                        FROM information_schema.columns
                        WHERE table_name = 'users';
                    """)
                    cols = {r["column_name"] for r in cur.fetchall()}

                    if cols and "correo" not in cols:
                        # Migrar tabla antigua (username -> correo/nombre/activo)
                        cur.execute("DROP TABLE IF EXISTS audit_logs CASCADE;")
                        cur.execute("DROP TABLE IF EXISTS users CASCADE;")

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS users (
                            id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                            nombre VARCHAR(120) NOT NULL,
                            correo VARCHAR(150) NOT NULL UNIQUE,
                            password_hash VARCHAR(255) NOT NULL,
                            role VARCHAR(50) NOT NULL CHECK (role IN ('security_analyst', 'sys_admin')),
                            activo BOOLEAN NOT NULL DEFAULT TRUE,
                            creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
                        );
                    """)

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS system_logs (
                            id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                            timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                            componente VARCHAR(50) NOT NULL CHECK (componente IN ('BD', 'API', 'Servidor web', 'Autenticación')),
                            nivel VARCHAR(20) NOT NULL CHECK (nivel IN ('INFO', 'WARNING', 'ERROR')),
                            mensaje TEXT NOT NULL
                        );
                    """)

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_logs (
                            id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                            user_id UUID REFERENCES users(id) ON DELETE SET NULL,
                            action_description TEXT NOT NULL,
                            impact_level VARCHAR(10) NOT NULL CHECK (impact_level IN ('low', 'medium', 'high')),
                            timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
                        );
                    """)

                    # Semilla idempotente de usuarios por defecto
                    cur.execute("""
                        INSERT INTO users (id, nombre, correo, password_hash, role, activo, creado_en)
                        VALUES
                            ('00000000-0000-0000-0000-000000000001', 'Analista 01', 'analista_01@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'security_analyst', TRUE, NOW() - INTERVAL '30 days'),
                            ('00000000-0000-0000-0000-000000000002', 'Admin Sistema', 'admin_sistema@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'sys_admin', TRUE, NOW() - INTERVAL '30 days'),
                            ('00000000-0000-0000-0000-000000000003', 'Usuario Inactivo', 'inactivo@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'security_analyst', FALSE, NOW() - INTERVAL '15 days')
                        ON CONFLICT (correo) DO NOTHING;
                    """)

                    # Semilla de logs iniciales si la tabla está vacía
                    cur.execute("SELECT COUNT(*) AS total FROM system_logs;")
                    count_row = cur.fetchone()
                    if count_row and count_row["total"] == 0:
                        cur.execute("""
                            INSERT INTO system_logs (timestamp, componente, nivel, mensaje)
                            VALUES
                                (NOW() - INTERVAL '2 minutes',  'API',           'INFO',    'GET /api/v1/alertas 200 (28 ms) - Consulta de alertas activas'),
                                (NOW() - INTERVAL '5 minutes',  'BD',            'INFO',    'Conexión verificada hacia hipertablas TimescaleDB y pool de auth_db'),
                                (NOW() - INTERVAL '9 minutes',  'Autenticación', 'INFO',    'Servicio de identidad RBAC inicializado correctamente (JWT HS256)'),
                                (NOW() - INTERVAL '14 minutes', 'Servidor web',  'INFO',    'Proxy inverso y servidor de recursos estáticos activos en puerto 3000'),
                                (NOW() - INTERVAL '22 minutes', 'BD',            'WARNING', 'Consulta de agregación pesada en hipertabla flujos_trafico (1.4 s)'),
                                (NOW() - INTERVAL '35 minutes', 'API',           'INFO',    'Motor de correlación XDR sincronizado con Redis (ventana activa)'),
                                (NOW() - INTERVAL '48 minutes', 'Autenticación', 'WARNING', 'Intento de inicio de sesión rechazado para cuenta desactivada (inactivo@xdr.local)'),
                                (NOW() - INTERVAL '1 hour',     'API',           'INFO',    'POST /api/v1/reports/generate 200 (1.9 s) - Reporte PDF forense generado'),
                                (NOW() - INTERVAL '2 hours',    'BD',            'INFO',    'Mantenimiento automático de índices y estadísticas completado'),
                                (NOW() - INTERVAL '3 hours',    'Servidor web',  'WARNING', 'Certificado TLS local próximo a renovación programada (14 días)'),
                                (NOW() - INTERVAL '4 hours',    'API',           'ERROR',   'Reintento de conexión exitoso tras latencia transitoria en colector Zeek'),
                                (NOW() - INTERVAL '5 hours',    'Autenticación', 'INFO',    'Inicio de sesión exitoso: admin_sistema@xdr.local (rol: sys_admin)');
                        """)
            conn.close()
            print("[AUTH-SERVICE] Esquema y semillas en PostgreSQL verificados correctamente.")
            return
        except Exception as e:
            print(f"[AUTH-SERVICE] Esperando a auth-db ({attempt + 1}/{retries}): {e}")
            time.sleep(2)


@app.on_event("startup")
def on_startup():
    ensure_schema_and_seed()


def registrar_log_db(cur, componente: str, nivel: str, mensaje: str):
    cur.execute(
        """
        INSERT INTO system_logs (componente, nivel, mensaje, timestamp)
        VALUES (%s, %s, %s, NOW())
        """,
        (componente, nivel, mensaje),
    )


def registrar_auditoria_db(cur, user_id: Optional[str], descripcion: str, impacto: str = "medium"):
    cur.execute(
        """
        INSERT INTO audit_logs (user_id, action_description, impact_level, timestamp)
        VALUES (%s, %s, %s, NOW())
        """,
        (user_id, descripcion, impacto),
    )


def format_iso(dt) -> str:
    if isinstance(dt, datetime):
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(dt)


def row_to_usuario_admin(row: dict) -> dict:
    return {
        "id": str(row["id"]),
        "nombre": row["nombre"],
        "correo": row["correo"],
        "role": row["role"],
        "activo": bool(row["activo"]),
        "creado_en": format_iso(row["creado_en"]),
    }


def row_to_log(row: dict) -> dict:
    return {
        "id": str(row["id"]),
        "timestamp": format_iso(row["timestamp"]),
        "componente": row["componente"],
        "nivel": row["nivel"],
        "mensaje": row["mensaje"],
    }


# ─── Modelos Pydantic ────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    email: str
    password: str


class NuevoUsuarioRequest(BaseModel):
    nombre: str = Field(..., min_length=1)
    correo: str = Field(..., min_length=3)
    role: Literal["security_analyst", "sys_admin"]
    password: str = Field(..., min_length=8)


class CambiosUsuarioRequest(BaseModel):
    nombre: Optional[str] = None
    correo: Optional[str] = None
    role: Optional[Literal["security_analyst", "sys_admin"]] = None
    activo: Optional[bool] = None
    password: Optional[str] = None


class NuevoLogRequest(BaseModel):
    componente: Literal["BD", "API", "Servidor web", "Autenticación"] = "API"
    nivel: Literal["INFO", "WARNING", "ERROR"] = "INFO"
    mensaje: str = Field(..., min_length=1)


# ─── Endpoints de Salud ──────────────────────────────────────────────────────

@app.get("/health")
def health():
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS activos FROM users WHERE activo = TRUE;")
            usuarios_activos = cur.fetchone()["activos"]
            cur.execute("SELECT COUNT(*) AS total FROM system_logs;")
            total_logs = cur.fetchone()["total"]
        conn.close()
        return {
            "status": "ok",
            "service": "auth",
            "db": {
                "activa": True,
                "usuarios_activos": usuarios_activos,
                "total_logs": total_logs,
            },
            "version": "1.0.0",
        }
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Base de datos no disponible: {e}")


# ─── Endpoints de Autenticación ──────────────────────────────────────────────

@app.post("/api/v1/auth/login")
def login(payload: LoginRequest):
    identificador = payload.email.strip().lower()
    if not identificador or not payload.password:
        raise HTTPException(status_code=401, detail="Credenciales incorrectas.")

    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                # Permite iniciar sesión por correo completo o por nombre de usuario local
                cur.execute(
                    """
                    SELECT id, nombre, correo, role, activo,
                           (password_hash = crypt(%s, password_hash)) AS password_ok
                    FROM users
                    WHERE LOWER(correo) = %s
                       OR SPLIT_PART(LOWER(correo), '@', 1) = %s
                    LIMIT 1;
                    """,
                    (payload.password, identificador, identificador),
                )
                user = cur.fetchone()

                if not user or not user["password_ok"]:
                    registrar_log_db(
                        cur,
                        "Autenticación",
                        "WARNING",
                        f"Intento de inicio de sesión fallido (credenciales inválidas) para '{identificador}'",
                    )
                    raise HTTPException(status_code=401, detail="Credenciales incorrectas.")

                if not user["activo"]:
                    registrar_log_db(
                        cur,
                        "Autenticación",
                        "WARNING",
                        f"Acceso denegado a cuenta desactivada: {user['correo']}",
                    )
                    raise HTTPException(status_code=403, detail="Acceso denegado. Contacte al administrador.")

                ahora = int(time.time())
                exp = ahora + SESSION_MAX_SECONDS
                jwt_payload = {
                    "sub": str(user["id"]),
                    "nombre": user["nombre"],
                    "correo": user["correo"],
                    "role": user["role"],
                    "iat": ahora,
                    "exp": exp,
                }
                token = jwt.encode(jwt_payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

                registrar_log_db(
                    cur,
                    "Autenticación",
                    "INFO",
                    f"Inicio de sesión exitoso: {user['correo']} (rol: {user['role']})",
                )
                registrar_auditoria_db(
                    cur,
                    str(user["id"]),
                    f"Inicio de sesión exitoso en consola XDR ({user['correo']})",
                    "low",
                )

                return {
                    "access_token": token,
                    "token_type": "bearer",
                    "role": user["role"],
                }
    finally:
        conn.close()


@app.post("/api/v1/auth/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    correo_usuario = "operador"
    user_id = None
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization.split(" ", 1)[1]
        try:
            decoded = jwt.decode(raw_token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            correo_usuario = decoded.get("correo", correo_usuario)
            user_id = decoded.get("sub")
        except Exception:
            pass

    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                registrar_log_db(
                    cur,
                    "Autenticación",
                    "INFO",
                    f"Sesión cerrada correctamente por el usuario: {correo_usuario}",
                )
                if user_id:
                    registrar_auditoria_db(cur, user_id, f"Cierre de sesión ({correo_usuario})", "low")
    finally:
        conn.close()

    return {"status": "ok"}


# ─── Endpoints de Gestión de Usuarios (CU-15) ────────────────────────────────

@app.get("/api/v1/admin/users")
def listar_usuarios():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, nombre, correo, role, activo, creado_en
                FROM users
                ORDER BY creado_en ASC;
                """
            )
            rows = cur.fetchall()
            return [row_to_usuario_admin(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/v1/admin/users", status_code=201)
def crear_usuario(datos: NuevoUsuarioRequest):
    correo = datos.correo.strip().lower()
    nombre = datos.nombre.strip()

    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM users WHERE LOWER(correo) = %s;", (correo,))
                if cur.fetchone():
                    raise HTTPException(status_code=409, detail="El correo ya está registrado.")

                cur.execute(
                    """
                    INSERT INTO users (nombre, correo, password_hash, role, activo, creado_en)
                    VALUES (%s, %s, crypt(%s, gen_salt('bf')), %s, TRUE, NOW())
                    RETURNING id, nombre, correo, role, activo, creado_en;
                    """,
                    (nombre, correo, datos.password, datos.role),
                )
                nuevo = cur.fetchone()

                registrar_log_db(
                    cur,
                    "Autenticación",
                    "INFO",
                    f"Alta de nuevo usuario en BD: {correo} (nombre: {nombre}, rol: {datos.role})",
                )
                registrar_auditoria_db(
                    cur,
                    str(nuevo["id"]),
                    f"Creación de cuenta de usuario {correo} con rol {datos.role}",
                    "medium",
                )
                return row_to_usuario_admin(nuevo)
    finally:
        conn.close()


@app.patch("/api/v1/admin/users/{user_id}")
def actualizar_usuario(user_id: str, cambios: CambiosUsuarioRequest):
    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, nombre, correo, role, activo, creado_en FROM users WHERE id::text = %s;",
                    (user_id,),
                )
                actual = cur.fetchone()
                if not actual:
                    raise HTTPException(status_code=404, detail="El usuario no existe.")

                detalles_cambio = []

                nuevo_nombre = actual["nombre"]
                if cambios.nombre is not None and cambios.nombre.strip() != actual["nombre"]:
                    nuevo_nombre = cambios.nombre.strip()
                    detalles_cambio.append(f"nombre='{nuevo_nombre}'")

                nuevo_correo = actual["correo"]
                if cambios.correo is not None:
                    c_norm = cambios.correo.strip().lower()
                    if c_norm != actual["correo"].lower():
                        cur.execute(
                            "SELECT id FROM users WHERE LOWER(correo) = %s AND id::text <> %s;",
                            (c_norm, user_id),
                        )
                        if cur.fetchone():
                            raise HTTPException(status_code=409, detail="El correo ya está registrado.")
                        nuevo_correo = c_norm
                        detalles_cambio.append(f"correo='{nuevo_correo}'")

                nuevo_rol = actual["role"]
                if cambios.role is not None and cambios.role != actual["role"]:
                    nuevo_rol = cambios.role
                    detalles_cambio.append(f"rol='{nuevo_rol}'")

                nuevo_activo = actual["activo"]
                if cambios.activo is not None and cambios.activo != actual["activo"]:
                    nuevo_activo = cambios.activo
                    estado_txt = "ACTIVADO" if nuevo_activo else "DESACTIVADO"
                    detalles_cambio.append(f"estado={estado_txt}")

                if cambios.password is not None and cambios.password != "":
                    cur.execute(
                        """
                        UPDATE users
                        SET nombre = %s,
                            correo = %s,
                            role = %s,
                            activo = %s,
                            password_hash = crypt(%s, gen_salt('bf'))
                        WHERE id::text = %s
                        RETURNING id, nombre, correo, role, activo, creado_en;
                        """,
                        (nuevo_nombre, nuevo_correo, nuevo_rol, nuevo_activo, cambios.password, user_id),
                    )
                    detalles_cambio.append("contraseña actualizada")
                else:
                    cur.execute(
                        """
                        UPDATE users
                        SET nombre = %s,
                            correo = %s,
                            role = %s,
                            activo = %s
                        WHERE id::text = %s
                        RETURNING id, nombre, correo, role, activo, creado_en;
                        """,
                        (nuevo_nombre, nuevo_correo, nuevo_rol, nuevo_activo, user_id),
                    )

                actualizado = cur.fetchone()
                if detalles_cambio:
                    resumen = ", ".join(detalles_cambio)
                    registrar_log_db(
                        cur,
                        "Autenticación",
                        "INFO" if nuevo_activo else "WARNING",
                        f"Usuario modificado ({actualizado['correo']}): {resumen}",
                    )
                    registrar_auditoria_db(
                        cur,
                        str(actualizado["id"]),
                        f"Modificación de usuario {actualizado['correo']}: {resumen}",
                        "high" if not nuevo_activo or cambios.role else "medium",
                    )

                return row_to_usuario_admin(actualizado)
    finally:
        conn.close()


@app.post("/api/v1/admin/users/reset-defaults")
def restablecer_usuarios_por_defecto():
    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM users;")
                cur.execute(
                    """
                    INSERT INTO users (id, nombre, correo, password_hash, role, activo, creado_en)
                    VALUES
                        ('00000000-0000-0000-0000-000000000001', 'Analista 01', 'analista_01@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'security_analyst', TRUE, NOW() - INTERVAL '30 days'),
                        ('00000000-0000-0000-0000-000000000002', 'Admin Sistema', 'admin_sistema@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'sys_admin', TRUE, NOW() - INTERVAL '30 days'),
                        ('00000000-0000-0000-0000-000000000003', 'Usuario Inactivo', 'inactivo@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'security_analyst', FALSE, NOW() - INTERVAL '15 days')
                    RETURNING id, nombre, correo, role, activo, creado_en;
                    """
                )
                rows = cur.fetchall()
                registrar_log_db(
                    cur,
                    "BD",
                    "WARNING",
                    "Catálogo de usuarios restablecido a los valores predeterminados de fábrica",
                )
                return [row_to_usuario_admin(r) for r in rows]
    finally:
        conn.close()


# ─── Endpoints de Logs del Sistema (CU-17) ───────────────────────────────────

@app.get("/api/v1/logs")
def listar_logs(
    level: Optional[str] = Query(default=None),
    componente: Optional[str] = Query(default=None),
    limit: int = Query(default=300, ge=1, le=1000),
):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            condiciones = []
            params = []
            if level and level in ("INFO", "WARNING", "ERROR"):
                condiciones.append("nivel = %s")
                params.append(level)
            if componente and componente in ("BD", "API", "Servidor web", "Autenticación"):
                condiciones.append("componente = %s")
                params.append(componente)

            where_sql = f"WHERE {' AND '.join(condiciones)}" if condiciones else ""
            params.append(limit)

            cur.execute(
                f"""
                SELECT id, timestamp, componente, nivel, mensaje
                FROM system_logs
                {where_sql}
                ORDER BY timestamp DESC
                LIMIT %s;
                """,
                tuple(params),
            )
            rows = cur.fetchall()
            return [row_to_log(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/v1/logs", status_code=201)
def crear_log(entrada: NuevoLogRequest):
    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO system_logs (componente, nivel, mensaje, timestamp)
                    VALUES (%s, %s, %s, NOW())
                    RETURNING id, timestamp, componente, nivel, mensaje;
                    """,
                    (entrada.componente, entrada.nivel, entrada.mensaje.strip()),
                )
                creado = cur.fetchone()
                return row_to_log(creado)
    finally:
        conn.close()


@app.delete("/api/v1/logs")
def limpiar_logs():
    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM system_logs;")
                cur.execute(
                    """
                    INSERT INTO system_logs (componente, nivel, mensaje, timestamp)
                    VALUES ('BD', 'INFO', 'Historial de logs del sistema depurado por el Administrador', NOW())
                    RETURNING id, timestamp, componente, nivel, mensaje;
                    """
                )
                nuevo = cur.fetchone()
                return [row_to_log(nuevo)]
    finally:
        conn.close()
