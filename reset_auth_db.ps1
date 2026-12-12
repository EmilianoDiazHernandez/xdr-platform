# ==========================================================
# reset_auth_db.ps1 - Reinicio e Inicialización de BD Auth & RBAC
# ==========================================================
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   Reiniciando Base de Datos de Usuarios y Logs (auth-db) " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# 1. Verificar que los contenedores auth-db y api-auth esten activos
Write-Host "`n[1/3] Verificando contenedores xdr-db-auth y xdr-api-auth..." -ForegroundColor Yellow
docker compose up -d --build auth-db api-auth

Start-Sleep -Seconds 3

# 2. Aplicar esquema y semillas SQL directamente en xdr-db-auth (UTF-8 nativo)
Write-Host "[2/3] Ejecutando scripts SQL de esquema y datos iniciales..." -ForegroundColor Yellow
docker cp ".\database\auth-db\init-scripts\01_auth_schema.sql" xdr-db-auth:/tmp/01_auth_schema.sql
docker cp ".\database\auth-db\init-scripts\02_seed_data.sql" xdr-db-auth:/tmp/02_seed_data.sql
docker exec -e PGCLIENTENCODING=UTF8 xdr-db-auth psql -v ON_ERROR_STOP=1 -U auth_user -d auth_db -f /tmp/01_auth_schema.sql
docker exec -e PGCLIENTENCODING=UTF8 xdr-db-auth psql -v ON_ERROR_STOP=1 -U auth_user -d auth_db -c "TRUNCATE TABLE audit_logs, system_logs, users RESTART IDENTITY CASCADE;"
docker exec -e PGCLIENTENCODING=UTF8 xdr-db-auth psql -v ON_ERROR_STOP=1 -U auth_user -d auth_db -f /tmp/02_seed_data.sql

# 3. Verificar salud del microservicio de autenticacion
Write-Host "[3/3] Verificando microservicio xdr-api-auth (http://localhost:8003/health)..." -ForegroundColor Yellow
$res = Invoke-RestMethod -Uri "http://localhost:8003/health" -Method Get -TimeoutSec 5

Write-Host "`n  [OK] Base de datos auth_db inicializada con exito." -ForegroundColor Green
Write-Host "  [OK] Usuarios activos en BD: $($res.db.usuarios_activos)" -ForegroundColor Green
Write-Host "  [OK] Registros en system_logs: $($res.db.total_logs)" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan
