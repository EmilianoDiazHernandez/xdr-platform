# Plataforma XDR y Cyber Range (TT 2026-B139)

Paquete de entrega que contiene el código fuente, modelos de Machine Learning entrenados, definiciones de dependencias (librerías), scripts SQL de bases de datos, definiciones de contenedores Docker y scripts de automatización para desplegar y ejecutar la plataforma XDR completa junto con su entorno de emulación de red (Cyber Range).

---

## 1. Requisitos previos

* **Sistema Operativo:** Windows 10/11 (con PowerShell) o Linux/macOS.
* **Docker Desktop** (con soporte para `docker compose` v2) en ejecución.
* **Conexión a Internet** durante el primer arranque para descargar las imágenes base y construir las dependencias listadas en `requirements.txt` y `package-lock.json`.
* **Puertos locales disponibles:** `3000`, `5432`, `5433`, `6379`, `8000`, `8001`, `8002`, `8003` y `9000`.

> **Nota para ejecución desde CD/DVD:** Copie primero esta carpeta completa a una ubicación con permisos de escritura en el disco duro (por ejemplo, `C:\xdr-platform\`), ya que Docker necesita escribir logs y volúmenes durante la ejecución.

---

## 2. Estructura del paquete

```text
.
├── docker-compose.yml        # Orquestación de los servicios principales de la plataforma XDR
├── start_all.ps1             # Script de inicio automático (Plataforma XDR + Cyber Range)
├── stop_all.ps1              # Script para detener limpiamente todos los contenedores
├── reset_db.ps1              # Script para purgar datos operativos en TimescaleDB y caché Redis
├── reset_auth_db.ps1         # Script para inicializar/reiniciar usuarios y logs en auth-db
├── backend/                  # Microservicios FastAPI (api-ml, api-reports, api-topology)
│   ├── Dockerfile
│   ├── requirements.txt      # Librerías Python del backend
│   ├── models_data/          # Modelos ML entrenados (.pkl) para Red, Email, Endpoint y No Supervisado
│   ├── src/                  # Código fuente del backend y motor de correlación
│   └── tests/                # Pruebas automatizadas del backend
├── services/
│   └── auth-service/         # Microservicio independiente de autenticación JWT, RBAC y auditoría (:8003)
├── frontend/                 # Interfaz web SOC/Admin (React + TypeScript + Vite + Tailwind + Tauri)
│   ├── Dockerfile
│   ├── package.json          # Librerías Node.js del frontend
│   ├── package-lock.json
│   └── src/
├── collector/                # Agente recolector de logs Zeek hacia api-ml
├── database/                 # Dockerfiles y scripts SQL de inicialización (TimescaleDB y Auth DB)
└── emulation/                # Entorno de emulación de red (Cyber Range, dispositivos y dashboard C2)
    ├── README.md             # Guía detallada de escenarios de prueba y topologías
    ├── dashboard/            # Panel de control C2 (:9000)
    ├── dispositivos/         # Imágenes Docker de atacante, router Zeek, web, mail, workstation y DB
    ├── pipeline_ingesta/     # Adaptador de streaming Zeek -> CICFlowMeter -> api-ml
    ├── topologias/           # Manifiestos docker-compose de topologías virtuales
    └── validation_infrastructure/  # Scripts y reportes de validación experimental
```

---

## 3. Ejecución rápida (Windows / PowerShell)

1. Abra una terminal **PowerShell** en la raíz de la carpeta copiada al disco local.
2. Ejecute el orquestador global:

```powershell
# Inicio estándar (construye imágenes y levanta XDR + Cyber Range)
powershell -ExecutionPolicy Bypass -File .\start_all.ps1

# Opcional: inicio con limpieza previa de alertas/flujos en base de datos
powershell -ExecutionPolicy Bypass -File .\start_all.ps1 -Clean
```

3. Si necesita inicializar o restablecer las cuentas de usuario RBAC:

```powershell
powershell -ExecutionPolicy Bypass -File .\reset_auth_db.ps1
```

4. Para detener todos los servicios al finalizar:

```powershell
powershell -ExecutionPolicy Bypass -File .\stop_all.ps1
```

### Ejecución manual (Linux / macOS / sin scripts PowerShell)

```bash
# 1. Levantar Plataforma XDR
docker compose up -d --build

# 2. Levantar Cyber Range (Red Corporativa Base)
docker compose -f emulation/topologias/red-corporativa-base/docker-compose.yml up -d
```

---

## 4. Puntos de acceso y servicios

| Servicio | URL / Puerto | Descripción |
| :--- | :--- | :--- |
| **Dashboard XDR (Frontend)** | `http://localhost:3000` | Consola web para Analista de Seguridad y Administrador |
| **Consola C2 (Emulación)** | `http://localhost:9000` | Panel para lanzar tráfico normal y ataques simulados |
| **API ML y Correlación** | `http://localhost:8000/docs` | Documentación OpenAPI e inferencia ML (`/health`) |
| **API de Reportes PDF** | `http://localhost:8001/docs` | Generación de reportes forenses PDF |
| **API de Topología** | `http://localhost:8002/docs` | Descubrimiento de red y eventos correlacionados |
| **API de Autenticación** | `http://localhost:8003/health` | Servicio de usuarios, RBAC, JWT y auditoría |
| **TimescaleDB / Auth DB / Redis** | `5432` / `5433` / `6379` | Persistencia forense, usuarios y caché de correlación |

---

## 5. Credenciales iniciales de prueba

Definidas en `database/auth-db/init-scripts/02_seed_data.sql` (contraseña para todas las cuentas: `Demo1234!`):

| Correo | Rol | Estado |
| :--- | :--- | :--- |
| `analista_01@xdr.local` | Analista de Seguridad (`security_analyst`) | Activo |
| `admin_sistema@xdr.local` | Administrador de Sistemas (`sys_admin`) | Activo |
| `inactivo@xdr.local` | Analista de Seguridad (`security_analyst`) | Inactivo (prueba de bloqueo de acceso) |

---

## 6. Documentación adicional

* **Frontend:** consulte `frontend/README.md` para ejecución local con Node.js (`npm install && npm run dev`) o compilación de producción (`npm run build`).
* **Cyber Range y pruebas unitarias:** consulte `emulation/README.md` para ejecutar las pruebas offline y los 5 escenarios de ataque/correlación desde el panel C2.
