-- =====================================================================
-- 01_auth_schema.sql
-- Esquema de Identidad, Control de Acceso (RBAC) y Logs del Sistema XDR
-- =====================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. TABLA DE USUARIOS DE LA PLATAFORMA
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    nombre VARCHAR(120) NOT NULL,
    correo VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL CHECK (role IN ('security_analyst', 'sys_admin')),
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_correo ON users(correo);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

-- 2. TABLA DE LOGS DEL SISTEMA Y AUDITORÍA
CREATE TABLE IF NOT EXISTS system_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    componente VARCHAR(50) NOT NULL CHECK (componente IN ('BD', 'API', 'Servidor web', 'Autenticación')),
    nivel VARCHAR(20) NOT NULL CHECK (nivel IN ('INFO', 'WARNING', 'ERROR')),
    mensaje TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_system_logs_timestamp ON system_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_system_logs_nivel ON system_logs(nivel);
CREATE INDEX IF NOT EXISTS idx_system_logs_componente ON system_logs(componente);

-- 3. TABLA DE AUDITORÍA DE ACCIONES CRÍTICAS (Compatibilidad con esquema base)
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action_description TEXT NOT NULL,
    impact_level VARCHAR(10) NOT NULL CHECK (impact_level IN ('low', 'medium', 'high')),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
