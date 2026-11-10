# Análisis Técnico de Implementación: Escenario Principal — Tráfico Legítimo Reproducible

**Ruta evaluada:** `xdr-platform/emulation/`  
**Destino de artefactos de validación:** `emulation/validation_infrastructure/`  
**Fecha de auditoría:** 28 de octubre de 2026  
**Rama Git observada:** `develop` (sub-repositorio en `xdr-platform`)  
**Especialidad:** SOC, XDR, Ingeniería de Tráfico de Red, Zeek, Sysmon, Simulación de Escenarios y Validación Experimental  

---

## 1. Resumen Ejecutivo y Dictamen de Viabilidad

El plan propuesto para la construcción del **Escenario A — Actividad Legítima (Benign Activity)** ha sido sometido a una revisión exhaustiva de ingeniería contra el estado real del repositorio, la topología de red disponible, los contenedores activos y las restricciones no negociables de preservación del producto XDR.

### Dictamen Global: **VIABLE CON CORRECCIONES ARQUITECTÓNICAS CRÍTICAS**

El plan está formulado con un rigor metodológico sobresaliente: exige telemetría real (sin generación de logs sintéticos ficticios), desacoplamiento estricto respecto a los modelos ML y bases de datos de producción, inmutabilidad de los datasets originales, trazabilidad mediante identificadores únicos de ejecución (`run_id`) y una correlación temporal-espacial explicable.

Sin embargo, la inspección técnica sobre `xdr-platform/emulation` revela **tres divergencias fundamentales** entre las premisas teóricas del plan y la realidad operativa del sistema:

1. **Conflicto en la Topología Existente de 15 Nodos:**  
   En `emulation/topologias/red-corporativa-15-nodos/` ya existe un script previo denominado `simulate_legitimate_traffic.sh`. Este script **viola de forma directa la restricción 3.2 del plan**, pues en su "Fase 5/5" ejecuta sentencias `psql` destructivas/mutables sobre `xdr-db-timescale` (`UPDATE dispositivo_ips...`, `UPDATE dispositivos...`). Dicho enfoque debe ser completamente descartado y reemplazado por la arquitectura aislada en `emulation/validation_infrastructure/`.
2. **Estado Real de Sysmon (Ausencia de Endpoint Windows Nativo):**  
   No existe actualmente en la infraestructura una máquina virtual ni un host Windows instrumentado y enlazado a la red de Docker. Las workstations emuladas en Docker (`xdr-legit-pc-*`) son contenedores Linux que ejecutan `edr_agent.py`, el cual genera payloads JSON estáticos en memoria. El plan exige explícitamente: *"No trates los procesos de los contenedores Linux como si fueran endpoints Windows monitorizados por Sysmon"*. Por ende, la telemetría Sysmon real debe declararse en **bloqueo técnico justificado** para ejecuciones en vivo, recurriendo a eventos reales extraídos de datasets EVTX crudos como referencia controlada.
3. **Discrepancia de Rama Git y Configuración de Trabajo:**  
   El plan asume la rama `test/integration-api`. La inspección de Git demuestra que el repositorio `xdr-platform` se encuentra en la rama **`develop`** (y forma parte de un entorno anidado dentro de `IPN/TT`). No debe forzarse un cambio de rama para evitar pérdida de trabajo local.

---

## 2. Auditoría Técnica de la Infraestructura Existente

### 2.1. Estado de Git y Control de Versiones
- **Workspace:** `C:\Users\spide\Documents\IPN\TT\xdr-platform`
- **Rama activa:** `develop`
- **Repositorio padre:** `C:\Users\spide\Documents\IPN\TT` (rama `master`, contiene los directorios masivos `DATASET/`, `ML/`, `ETL_capas/`, etc.).
- **Regla aplicada:** Se mantiene intacta la rama `develop`, sin checkout ni resets.

### 2.2. Inventario de Componentes en `xdr-platform/emulation`

```
emulation/
├── dashboard/               -> Orquestador web FastAPI para visualización de topología
├── dispositivos/            -> Plantillas Dockerfile y agentes de red/endpoint
│   ├── attacker/            -> Generador de tráfico / socio externo
│   ├── base/                -> Imagen base Ubuntu con herramientas de red (curl, iptables)
│   ├── router-sensor/       -> Gateway L3 multi-homed con Zeek sniffer (zeek -C -i $DMZ_IFACE)
│   ├── server-db/           -> Mock de bases de datos relacionales/documentales
│   ├── server-mail/         -> Servidor de correo SMTP :25
│   ├── server-web/          -> Servidores HTTP de Intranet y ERP
│   ├── switch/              -> Agentes emuladores de switches L2/L3 (SNMP/HTTP)
│   └── workstation/         -> Estaciones de trabajo Linux con user_simulator.py y edr_agent.py
├── pipeline_ingesta/        -> zeek_stream_adapter.py (adaptador de streaming hacia backend)
├── topologias/
│   ├── red-corporativa-base -> Topología mínima previa de 6 nodos
│   └── red-corporativa-15-nodos -> Topología corporativa completa (15 dispositivos interconectados)
└── validation_infrastructure/ -> DIRECTORIO PERMITIDO Y CONTROLADO
    ├── runs/                -> Evidencias históricas e incrementales de pruebas (run_<id>)
    ├── zeek_pipeline_poc/   -> Adaptador offline (zeek_event_adapter.py, test_adapter.py)
    ├── validate_zeek_capture.ps1 -> Prueba de captura en vivo con namespace compartido
    ├── validate_benign_http.py   -> Petición benigna de referencia HTTP GET
    ├── REPORT.md            -> Auditoría de visibilidad y telemetría inicial
    └── REPORT_ZEEK_CAPTURE.md -> Validación de viabilidad de Zeek en Docker Desktop
```

### 2.3. Punto de Captura de Zeek: Análisis Comparativo

Existen dos arquitecturas viables para la captura de Zeek en el entorno actual:

| Característica | Opción A: Namespace Compartido (`--net=container:X`) | Opción B: Router L3 (`xdr-legit-router`) |
| :--- | :--- | :--- |
| **Ubicación** | Probada en `validation_infrastructure/validate_zeek_capture.ps1` | Configurada en `topologias/red-corporativa-15-nodos` |
| **Visibilidad** | Exclusiva del contenedor anfitrión (ej. `xdr-emu-red`) | Global para todo el tráfico inter-segmento (WAN, DMZ, LAN) |
| **Interfase de captura** | `eth0` compartida del emisor | Interfaz DMZ / LAN conectada al router central |
| **Aislamiento** | Contenedor temporal efímero con volumen en `runs/` | Requiere que la topología completa de 15 nodos esté encendida |
| **Idoneidad para el Plan** | **Ideal para pruebas atómicas de validación (A01_benign_web)** | **Ideal para escenarios de tráfico multi-dispositivo complejo** |

### 2.4. Diagnóstico de la Telemetría Sysmon y Windows
- **En Windows Host:** El sistema operativo anfitrión es Windows, pero los scripts históricos de ingesta de Sysmon (`backend/clients/envio_sysmon2.py`) fueron eliminados en commits pasados.
- **En Contenedores:** Los contenedores `workstation` ejecutan scripts Python que generan estructuras JSON emuladas. No interactúan con el kernel de Windows ni con el subsistema de eventos de Windows (`Microsoft-Windows-Sysmon/Operational`).
- **En Datasets:** En `C:\Users\spide\Documents\IPN\TT\DATASET` se identificaron colecciones reales:
  - `win10-client/` y `win10-client.tgz` (70.8 MB): Logs de eventos EVTX de cliente Windows 10.
  - `evtx-baseline/`: Líneas base de comportamiento normal en endpoints Windows.
  - `Atomic_EVTX/`: Trazas reales de eventos de endpoint.
  - `botsv2_extraido/`: Capturas BOTS v2 de Splunk con telemetría mixta de red y endpoint.

---

## 3. Análisis Crítico Fase por Fase del Plan de Implementación

### Fase 0 — Inspección Obligatoria antes de Implementar
- **Evaluación:** Cumplida en un 80% mediante los reportes previos (`REPORT.md`, `REPORT_ZEEK_CAPTURE.md`, `CONTRACT_AUDIT.md`).
- **Acción requerida:** Formalizar el informe de inspección actualizado en `validation_infrastructure/`, consolidando la topología de 15 nodos, el estado de la rama `develop` y los datasets ubicados en `C:\Users\spide\Documents\IPN\TT\DATASET`.

### Fase 1 — Inventario y Perfilado del Dataset Benigno
- **Desafío técnico:** El dataset supera los 5 GB (ej. IoT-23 comprimido tiene 9.37 GB, BOTSv2 3.43 GB). Si un script intenta cargarlo completo en memoria con `pandas.read_csv()` o cargando un JSON entero, colapsará por falta de RAM (*Out-Of-Memory*).
- **Diseño del perfilador:**
  - Debe construirse un módulo `dataset_profiler.py` en `validation_infrastructure/reference/`.
  - Debe emplear lectura por streaming línea por línea (usando generadores Python o `ijson` para JSON).
  - En archivos Zeek TSV: parsear el encabezado (`#fields`, `#types`) y acumular estadísticas en streaming (conteo de flujos, duración media, distribución de protocolos L4/L7, puertos de servicio, bytes transferidos).
  - En capturas PCAP (si se identifican): procesar paquetes con `pyshark` o iteradores de `scapy.PcapReader` sin volcar el stream completo a memoria.
  - Guardar únicamente el perfil derivado en `validation_infrastructure/reference/benign_profile.json` (rango temporal, matriz de frecuencia, distribución de inter-arrival times).

### Fase 2 — Diseño del Escenario Legítimo Reproducible (`A01_benign_web`)
- **Diseño del Manifiesto:**  
  Debe definirse un archivo declarativo (JSON o YAML), por ejemplo `emulation/validation_infrastructure/scenarios/A01_benign_web.json`.
- **Contenido obligatorio:**
  - `scenario_id`: `"A01_benign_web"`
  - `version`: `"1.0.0"`
  - `random_seed`: `42` (para reproducibilidad estricta de las pausas estocásticas).
  - `actors`:
    - `client`: `xdr-legit-pc-rrhh` (`10.20.30.104`) o `xdr-emu-red` (`172.22.0.3`).
    - `server`: `xdr-legit-web-intranet` (`172.16.0.10:80`) o `xdr-api-ml` (`172.22.0.10:8000/health`).
  - `sequence`:
    1. $t=0.0\text{ s}$: Inicio de sesión del usuario.
    2. $t=1.2\text{ s}$: Petición HTTP GET legítima (con header `X-Test-Run-ID: <run_id>`).
    3. $t=5.0\text{ s}$: Pausa representativa de tiempo de lectura (tiempo de inactividad o *think time*).
    4. $t=8.3\text{ s}$: Segunda petición HTTP GET (recurso estático o subpágina).
    5. $t=10.0\text{ s}$: Cierre de sesión y desconexión TCP (FIN/ACK natural).
  - `expected_evidence`:
    - Zeek: registro en `conn.log` con `service="http"`, `conn_state="SF"`, IPs y puertos coincidentes.
    - Zeek: registro en `http.log` con método `GET`, status `200`, host y uri documentados.
    - Sysmon: si se conecta endpoint Windows, Event ID 1 (ejecución del navegador o curl) y Event ID 3 (conexión TCP saliente hacia el puerto web).

### Fase 3 — SimPy y Ejecución de Acciones Reales
- **Uso justificado de SimPy:**  
  SimPy es una biblioteca de simulación de eventos discretos. Es extraordinariamente útil para modelar el **planificador de procesos estocásticos** (e.g. calcular tiempos entre llegadas según una distribución exponencial o gamma derivada de la Fase 1).
- **Separación de responsabilidades:**
  ```
  +-------------------------------------------------------------+
  |              1. PLANIFICADOR (SimPy Engine)                 |
  |  - Modela el tiempo virtual, colas y pausas estocásticas    |
  |  - Dispara callbacks en los instantes calculados            |
  +-------------------------------------------------------------+
                                |
                                v
  +-------------------------------------------------------------+
  |               2. EJECUTOR DE ACCIONES REALES                |
  |  - Realiza llamadas reales vía sockets o HTTP (requests)    |
  |  - Conecta hacia los endpoints de red en los contenedores   |
  +-------------------------------------------------------------+
                                |
                                v
  +-------------------------------------------------------------+
  |               3. RECOLECTOR DE EVIDENCIAS                   |
  |  - Extrae logs crudos de Zeek (/zeek_logs/conn.log)         |
  |  - Lee eventos Sysmon (EVTX o socket del colector)          |
  +-------------------------------------------------------------+
                                |
                                v
  +-------------------------------------------------------------+
  |               4. VALIDADOR Y CORRELACIONADOR                |
  |  - Cruza 5-tupla, timestamps y IDs independientes           |
  |  - Genera veredicto matemático en summary.json              |
  +-------------------------------------------------------------+
  ```
- **Regla de oro:** El simulador no debe inventar filas de log; su función termina cuando instruye al ejecutor a emitir el tráfico real.

### Fase 4 — Telemetría de Red mediante Zeek
- **Preservación de logs:** Los archivos generados por Zeek (`conn.log`, `http.log`, `dns.log`, `files.log`) deben archivarse en modo de solo lectura dentro de `emulation/validation_infrastructure/runs/run_<timestamp>_<uuid>/`.
- **Protección del producto:** No debe sobreescribirse `./collector/logs/conn.log`, ni transmitirse tráfico hacia `POST /api/v1/analyze-network`, ni tocar tablas de TimescaleDB.

### Fase 5 — Telemetría Real de Endpoint mediante Sysmon
- **Tratamiento del bloqueo:** Dado que en el host actual los contenedores corren en Linux y no hay un demonio Sysmon de Windows conectado a la red virtual de Docker:
  1. El informe debe documentar formalmente este bloqueo en el ítem correspondiente.
  2. Para validar la lógica de correlación de la Fase 6 sin fabricar datos falsos, se debe proveer un modo de **prueba controlada con telemetría de referencia**: leer eventos reales extraídos de `DATASET/win10-client/` o `DATASET/evtx-baseline/` convirtiéndolos a un formato normalizado de solo lectura con metadatos de auditoría explícitos (`source: "reference_dataset_win10"`).
  3. Si en el futuro se proporciona acceso al servicio Sysmon local de Windows (`Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational"`), el ejecutor contará con la interfaz lista para recolectar los eventos en vivo sin modificar el core.

### Fase 6 — Correlación Independiente entre Zeek y Sysmon
- **Algoritmo de Correlación:**
  - **Criterio 1: Alineación Temporal ($\Delta t$):** $|t_{\text{zeek}} - t_{\text{sysmon}}| \le \epsilon$, donde $\epsilon$ se calibra para compensar el retardo de buffer o desvío de reloj (típicamente $1.5\text{ s}$).
  - **Criterio 2: Coincidencia de 5-tupla:**
    - `zeek.id.orig_h == sysmon.SourceIp`
    - `zeek.id.orig_p == sysmon.SourcePort`
    - `zeek.id.resp_h == sysmon.DestinationIp`
    - `zeek.id.resp_p == sysmon.DestinationPort`
    - `zeek.proto.lower() == sysmon.Protocol.lower()`
  - **Criterio 3: Contexto de Proceso:** Relacionar el `ProcessGuid` y `Image` (ej. `curl.exe` o `python.exe`) con la conexión observada.
  - **Tratamiento de Ambigüedades:** Si existen múltiples conexiones efímeras con la misma tupla en la ventana $\Delta t$, el algoritmo debe marcar la relación como `AMBIGUOUS_MATCH` con la lista de candidatos, en lugar de elegir una al azar.

### Fase 7 — Ejecuciones Reproducibles y Gestión de Evidencia
- Cada ejecución creará una carpeta aislada:
  `emulation/validation_infrastructure/runs/run_<YYYYMMDD_HHMMSS>_<GUID8>/`
- Contenido estandarizado:
  - `manifest_applied.json`: Copia exacta del escenario y semilla configurada.
  - `environment.json`: Versión de Docker, kernel, interfaz de captura, IPs asignadas.
  - `zeek_raw/`: Copia inmutable de `conn.log`, `http.log`, etc.
  - `sysmon_raw/`: Eventos crudos capturados (JSON o EVTX).
  - `correlation_result.json`: Matriz explicativa de matching paso a paso.
  - `checksums.sha256`: Hashes criptográficos de todos los archivos generados.

### Fase 8 — Pruebas y Criterios de Aceptación
- La suite de pruebas debe implementarse con `unittest` o `pytest` dentro de `emulation/validation_infrastructure/tests/`:
  - `test_manifest_schema.py`: Valida estructura y rangos del manifiesto del escenario.
  - `test_streaming_profiler.py`: Verifica que el perfilador lea archivos grandes en trozos pequeños sin consumir memoria excesiva.
  - `test_correlator_engine.py`: Valida correlación exacta, rechazo por desfase temporal y reporte de ambigüedad con datos sintéticos y reales.
  - `test_run_isolation.py`: Comprueba que no se modifiquen archivos fuera de `runs/`.

### Fase 9 — Informe Final y Garantías de Integridad
- Generar `REPORT_IMPLEMENTATION_BENIGN.md` que incluya la salida de `git diff --stat` demostrando cero modificaciones en `backend/`, `frontend/`, `collector/` o `docker-compose.yml` de producción.

---

## 4. Matriz de Riesgos Técnicos y Medidas de Mitigación

| # | Riesgo Técnico Identificado | Impacto | Probabilidad | Medida de Mitigación en la Implementación |
| :-: | :--- | :---: | :---: | :--- |
| **R1** | **Mutación inadvertida de bases de datos o backend** (como en `simulate_legitimate_traffic.sh`) | Crítico | Alta | Aislar todo el código en `validation_infrastructure/`. Prohibir comandos `psql`, `redis-cli` o peticiones `POST` a `/api/v1/analyze-*`. |
| **R2** | **Desbordamiento de memoria (OOM)** al leer datasets >5 GB | Alto | Media | Implementar procesamiento en streaming mediante generadores y lectura por bloques (chunk size configurable $\le 64\text{ KB}$). |
| **R3** | **Ausencia de endpoint Windows con Sysmon activo** en el host de pruebas | Medio | Alta | Declarar la fase Sysmon en bloqueo documentado; utilizar colecciones de referencia EVTX preexistentes para validar el algoritmo correlacionador de manera agnóstica. |
| **R4** | **Desincronización de reloj (Clock Drift)** entre contenedores Docker y el host | Medio | Media | Calcular el offset temporal $\Delta t_{\text{offset}}$ al inicio de la ejecución comparando timestamps del contenedor y del host. |
| **R5** | **Colisión de puertos efímeros** en escenarios concurrentes | Bajo | Media | Instrumentar peticiones HTTP con identificadores en cabeceras (`X-Run-ID`, `X-Action-ID`) y desambiguación explícita en el reporte. |

---

## 5. Hoja de Ruta de Implementación Recomendada

Para proceder con la implementación técnica sin comprometer ninguna parte del sistema, se recomienda el siguiente orden de ejecución:

```mermaid
flowchart TD
    subgraph Fase0 ["Fase 0: Auditoría y Aislamiento"]
        A0["Inspección de Git y Topología"] --> A1["Creación de estructura en validation_infrastructure/"]
    end
    subgraph Fase1 ["Fase 1: Perfilado del Dataset"]
        B0["Localizar dataset en DATASET/"] --> B1["Perfilador por streaming (dataset_profiler.py)"]
        B1 --> B2["Generar reference/benign_profile.json"]
    end
    subgraph Fase2 ["Fase 2: Escenario y Manifiesto"]
        C0["Diseñar manifiesto A01_benign_web.json"] --> C1["Validar esquema con test_manifest.py"]
    end
    subgraph Fase3 ["Fase 3: Ejecución y Captura"]
        D0["Orquestador SimPy / Requests"] --> D1["Disparar tráfico sobre topología de laboratorio"]
        D1 --> D2["Captura Zeek en runs/run_id/"]
    end
    subgraph Fase4 ["Fase 4: Correlación e Informe"]
        E0["Motor de Correlación Explicable"] --> E1["Generar correlation_result.json y summary.json"]
        E1 --> E2["Auditoría Git Diff: 0 cambios en backend"]
    end

    Fase0 --> Fase1
    Fase1 --> Fase2
    Fase2 --> Fase3
    Fase3 --> Fase4
```

### Estructura de Directorios Resultante

```text
emulation/validation_infrastructure/
├── reference/
│   ├── dataset_profiler.py       <- Analizador incremental por streaming
│   └── benign_profile.json       <- Perfil estadístico derivado
├── scenarios/
│   ├── A01_benign_web.json       <- Manifiesto declarativo reproducible
│   └── scenario_runner.py        <- Ejecutor desacoplado (SimPy + Sockets reales)
├── correlation/
│   ├── correlator.py             <- Motor de correlación explicable (Zeek <-> Sysmon)
│   └── test_correlator.py        <- Pruebas unitarias de desambiguación y matching
├── runs/                         <- Evidencia de ejecuciones (run_<timestamp>_<id>/)
├── tests/
│   ├── test_manifest.py
│   └── test_profiler.py
├── ANALISIS_IMPLEMENTACION_TRAFICO_LEGITIMO.md <- Este análisis técnico
└── REPORT_FINAL_BENIGN.md        <- Reporte de cierre con auditoría git diff
```

---

## 6. Conclusión Técnica

El plan presentado es **metodológicamente sólido y necesario** para la validación científica de la infraestructura de telemetría de la tesis. Sus restricciones de no intervención sobre el backend, frontend y modelos ML protegen la integridad de la plataforma. 

La adopción de las recomendaciones de este análisis —específicamente el descarte de mutaciones SQL, el procesamiento por streaming para los datasets masivos y la gestión transparente del estado de Sysmon— garantiza un desarrollo limpio, reproducible y científicamente defendible.
