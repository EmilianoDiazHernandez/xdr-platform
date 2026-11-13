-- =====================================================================
-- 02_seed_data.sql
-- Semillas iniciales para Usuarios RBAC y Logs del Sistema XDR
-- =====================================================================

-- 1. USUARIOS INICIALES (Contraseña de todos: Demo1234!)
INSERT INTO users (id, nombre, correo, password_hash, role, activo, creado_en)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'Analista 01', 'analista_01@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'security_analyst', TRUE, NOW() - INTERVAL '30 days'),
    ('00000000-0000-0000-0000-000000000002', 'Admin Sistema', 'admin_sistema@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'sys_admin', TRUE, NOW() - INTERVAL '30 days'),
    ('00000000-0000-0000-0000-000000000003', 'Usuario Inactivo', 'inactivo@xdr.local', crypt('Demo1234!', gen_salt('bf')), 'security_analyst', FALSE, NOW() - INTERVAL '15 days')
ON CONFLICT (correo) DO NOTHING;

-- 2. LOGS INICIALES DEL SISTEMA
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

-- 3. REGISTRO INICIAL EN AUDIT_LOGS
INSERT INTO audit_logs (user_id, action_description, impact_level, timestamp)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'Inicialización de políticas RBAC y catálogo de usuarios XDR', 'high', NOW() - INTERVAL '30 days');
