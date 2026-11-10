#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_calibration_profiles.py — Generador automatizado de perfiles de calibración (v1 y v2).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapas 4 y 5)

Este script procesa muestras representativas y acotadas de los datasets reales
disponibles en DATASET/ mediante los adaptadores offline y genera perfiles JSON
versionados bajo validation_infrastructure/profiles/.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Ajustar sys.path para importar componentes de validation_infrastructure
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR.parent))

from validation_infrastructure.adapters import (
    ZeekTSVAdapter,
    SysmonEVTXAdapter,
    CICFlowMeterCSVAdapter,
    EmailDatasetAdapter,
)
from validation_infrastructure.profilers.statistical_calibrator import StatisticalCalibrator


WORKSPACE_ROOT = BASE_DIR.parent.parent.parent
DATASET_DIR = WORKSPACE_ROOT / "DATASET"
PROFILES_DIR = BASE_DIR / "profiles"


def generate_v2_profiles(sample_limit: int = 10000) -> dict:
    """
    Genera la versión v2 de los perfiles tras la auditoría de calidad de la Etapa 5:
      - IoT-23 Malicioso: explicita el alcance muestral (5,538 retenidos de muestra de 10,000 líneas).
      - CTU-13: mantiene benign, malicious y unlabeled diferenciados (no clasifica automáticamente como benigno).
      - Sysmon: explicita que la tasa de 642 ev/s es una ráfaga de logging del kernel y NO es apta como tasa global de acciones de red.
      - SpamAssassin: explicita que las fechas abarcan 2001-2020 de remitentes heterogéneos y NO representan think time de un único usuario.
      - CIC-IDS2017: restringe el perfil a puertos y duraciones disponibles sin inferir 5-tupla ausente.
    """
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)
    generated = {}

    # 1. IoT-23 Benigno v2
    iot23_honeypot_path = DATASET_DIR / "iot_23/opt/Malware-Project/BigDataset/IoTScenarios/CTU-Honeypot-Capture-4-1/bro/conn.log.labeled"
    if iot23_honeypot_path.is_file():
        print(f"[*] Calibrando IoT-23 Benigno v2 desde {iot23_honeypot_path.name}...")
        adapter = ZeekTSVAdapter(
            filepath=iot23_honeypot_path,
            source_dataset="IoT-23-Honeypot-4",
            max_records=sample_limit,
        )
        calibrator = StatisticalCalibrator(
            profile_id="PROF-IOT23-BENIGN-V2",
            schema_version="2.0.0",
            source_dataset="IoT-23",
            source_file=str(iot23_honeypot_path.relative_to(WORKSPACE_ROOT)),
            profile_category="network",
            label_filter="benign",
            sampling_scope_note="FULL_FILE_452_RECORDS",
            think_time_usable_for_generation=True,
            activity_rate_usable_for_generation=True,
            manual_parameters={
                "min_pause_s": {"value": 0.5, "justification": "Parámetro de temporización de red corporativa para evitar congestión de sockets"},
                "max_pause_s": {"value": 15.0, "justification": "Tiempo máximo de inactividad de usuario antes de reconexión"}
            },
            sampling_bias_notes=[
                "Captura obtenida en entorno honeypot IoT; representa actividad pasiva de sondeo de red sin navegación humana activa.",
                "Tráfico predominantemente UDP (NTP puerto 123 y SSDP puerto 1900)."
            ]
        )
        calibrator.feed_events(adapter.stream_events())
        prof = calibrator.generate_profile()
        out_file = PROFILES_DIR / "profile_iot23_benign_v2.json"
        prof.save_json(out_file)
        generated["iot23_benign_v2"] = str(out_file)
        print(f"    [+] Perfil v2 guardado: {out_file.name} ({prof.data_quality['records_retained']} registros retenidos)")

    # 2. IoT-23 Malicioso v2
    iot23_malware_path = DATASET_DIR / "iot_23/opt/Malware-Project/BigDataset/IoTScenarios/CTU-IoT-Malware-Capture-1-1/bro/conn.log.labeled"
    if iot23_malware_path.is_file():
        print(f"[*] Calibrando IoT-23 Malicioso v2 desde {iot23_malware_path.name}...")
        adapter = ZeekTSVAdapter(
            filepath=iot23_malware_path,
            source_dataset="IoT-23-Malware-1",
            max_records=sample_limit,
        )
        calibrator = StatisticalCalibrator(
            profile_id="PROF-IOT23-MALICIOUS-V2",
            schema_version="2.0.0",
            source_dataset="IoT-23",
            source_file=str(iot23_malware_path.relative_to(WORKSPACE_ROOT)),
            profile_category="network",
            label_filter="malicious",
            sampling_scope_note="SAMPLE_10000_RECORDS_OF_APPROX_1200000_TOTAL_LINES (141.44 MB)",
            think_time_usable_for_generation=True,
            activity_rate_usable_for_generation=True,
            manual_parameters={
                "anomaly_burst_batch_size": {"value": 5, "justification": "Tamaño de ráfaga SYN controlada para emular sondeo de botnet en simulación"}
            },
            sampling_bias_notes=[
                "Infección activa de botnet IoT (Mirai/IRC); tráfico de escaneo masivo TCP SYN a puertos Telnet (23, 2323) y HTTP alterno (8080).",
                "MUESTRA ACOTADA: Los 5,538 registros retenidos proceden de una muestra secuencial de 10,000 registros del archivo (4,462 descartados por etiqueta benign). No representa la totalidad de los ~1.2M eventos del archivo.",
                "Sesgo severo: tasa de conexiones artificialmente alta por actividad de escaneo automatizado."
            ]
        )
        calibrator.feed_events(adapter.stream_events())
        prof = calibrator.generate_profile()
        out_file = PROFILES_DIR / "profile_iot23_malicious_v2.json"
        prof.save_json(out_file)
        generated["iot23_malicious_v2"] = str(out_file)
        print(f"    [+] Perfil v2 guardado: {out_file.name} ({prof.data_quality['records_retained']} registros retenidos)")

    # 3. CTU-13 v2
    ctu13_path = DATASET_DIR / "CTU-13-Dataset/conn_ctu_1.log"
    if ctu13_path.is_file():
        print(f"[*] Calibrando CTU-13 v2 desde {ctu13_path.name}...")
        adapter = ZeekTSVAdapter(
            filepath=ctu13_path,
            source_dataset="CTU-13-Scenario-1",
            infected_ips={"147.32.84.165"},
            max_records=sample_limit,
        )
        calibrator = StatisticalCalibrator(
            profile_id="PROF-CTU13-HISTORICAL-V2",
            schema_version="2.0.0",
            source_dataset="CTU-13",
            source_file=str(ctu13_path.relative_to(WORKSPACE_ROOT)),
            profile_category="network",
            label_filter=None,
            sampling_scope_note="SAMPLE_10000_RECORDS_OF_APPROX_2800000_TOTAL_LINES (498 MB)",
            think_time_usable_for_generation=True,
            activity_rate_usable_for_generation=True,
            manual_parameters={
                "corporate_workstation_think_time_mu": {"value": 1.0, "justification": "Tiempo de reflexión medio de usuario de oficina"}
            },
            sampling_bias_notes=[
                "Captura de campus universitario (2011); no incluye protocolos modernos como QUIC o TLS 1.3.",
                "TRAZABILIDAD DE ETIQUETAS: Los registros en conn.log crudo carecen de columna inline. Los flujos no asociados a 147.32.84.165 se marcan estrictamente como 'unlabeled'; NO se asumen como benignos."
            ]
        )
        calibrator.feed_events(adapter.stream_events())
        prof = calibrator.generate_profile()
        out_file = PROFILES_DIR / "profile_ctu13_historical_v2.json"
        prof.save_json(out_file)
        generated["ctu13_v2"] = str(out_file)
        print(f"    [+] Perfil v2 guardado: {out_file.name} ({prof.data_quality['records_retained']} registros retenidos)")

    # 4. Sysmon Baseline v2
    sysmon_path = DATASET_DIR / "evtx-baseline/Microsoft-Windows-Sysmon%4Operational.evtx"
    if sysmon_path.is_file():
        print(f"[*] Calibrando Sysmon Baseline v2 desde {sysmon_path.name}...")
        adapter = SysmonEVTXAdapter(
            filepath=sysmon_path,
            source_dataset="Sysmon-Baseline-Win10",
            default_label="benign",
            max_records=2000,
        )
        calibrator = StatisticalCalibrator(
            profile_id="PROF-SYSMON-BASELINE-V2",
            schema_version="2.0.0",
            source_dataset="Sysmon-Baseline",
            source_file=str(sysmon_path.relative_to(WORKSPACE_ROOT)),
            profile_category="endpoint",
            label_filter="benign",
            sampling_scope_note="SAMPLE_2000_RECORDS_OF_762MB_EVTX",
            think_time_usable_for_generation=False,  # Marcar como NO apto para simulación de usuario
            activity_rate_usable_for_generation=False,  # Ráfaga de kernel OS no es tasa de usuario
            manual_parameters={
                "workstation_network_action_lambda": {"value": 0.2, "justification": "Tasa calibrada empíricamente para acciones de red humanas (1 acción cada 5s en promedio)"},
                "process_execution_batch_size": {"value": 1, "justification": "Ejecución secuencial estándar de procesos de endpoint"}
            },
            sampling_bias_notes=[
                "Telemetría operacional Windows 10 en reposo; predominan cargas DLL (EventID 7) y cambios de registro (EventID 12 y 13).",
                "SEPARACIÓN TEMPORAL: La tasa observada (~642 ev/s) corresponde a un volcado en ráfaga de 3.11s en el kernel. NO es representativa de la tasa continua de generación de acciones de un usuario de estación de trabajo."
            ]
        )
        calibrator.feed_events(adapter.stream_events())
        prof = calibrator.generate_profile()
        out_file = PROFILES_DIR / "profile_sysmon_baseline_v2.json"
        prof.save_json(out_file)
        generated["sysmon_baseline_v2"] = str(out_file)
        print(f"    [+] Perfil v2 guardado: {out_file.name} ({prof.data_quality['records_retained']} registros retenidos)")

    # 5. CICFlowMeter v2
    cic_monday_path = DATASET_DIR / "MachineLearningCSV/MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv"
    if cic_monday_path.is_file():
        print(f"[*] Calibrando CIC-IDS2017 Monday v2 desde {cic_monday_path.name}...")
        adapter = CICFlowMeterCSVAdapter(
            filepath=cic_monday_path,
            source_dataset="CIC-IDS2017-Monday",
            max_records=sample_limit,
        )
        calibrator = StatisticalCalibrator(
            profile_id="PROF-CIC-MONDAY-BENIGN-V2",
            schema_version="2.0.0",
            source_dataset="CIC-IDS2017",
            source_file=str(cic_monday_path.relative_to(WORKSPACE_ROOT)),
            profile_category="network",
            label_filter="benign",
            sampling_scope_note="SAMPLE_10000_RECORDS_OF_168MB_CSV",
            think_time_usable_for_generation=False,  # Timestamps ausentes en ISCX
            activity_rate_usable_for_generation=False,
            manual_parameters={
                "corporate_workstation_think_time_mu": {"value": 1.0, "justification": "Tiempo de reflexión medio de usuario"}
            },
            sampling_bias_notes=[
                "LIMITACIÓN ISCX: La 5-tupla y marcas temporales fueron removidas durante el preprocesamiento ML de ISCX.",
                "El perfil se restringe rigurosamente a la distribución observada de puertos destino (80, 443, 53) y duraciones de flujo."
            ]
        )
        calibrator.feed_events(adapter.stream_events())
        prof = calibrator.generate_profile()
        out_file = PROFILES_DIR / "profile_cicflowmeter_benign_v2.json"
        prof.save_json(out_file)
        generated["cic_monday_v2"] = str(out_file)
        print(f"    [+] Perfil v2 guardado: {out_file.name} ({prof.data_quality['records_retained']} registros retenidos)")

    # 6. Email (SpamAssassin) v2
    spam_dir = DATASET_DIR / "SpamAssasin/spam"
    if spam_dir.is_dir():
        print(f"[*] Calibrando Email SpamAssassin v2 desde {spam_dir.name}...")
        adapter = EmailDatasetAdapter(
            directory_path=spam_dir,
            source_dataset="SpamAssassin-Spam",
            default_label="malicious",
            max_records=1000,
        )
        calibrator = StatisticalCalibrator(
            profile_id="PROF-EMAIL-SPAMASSASSIN-V2",
            schema_version="2.0.0",
            source_dataset="SpamAssassin",
            source_file=str(spam_dir.relative_to(WORKSPACE_ROOT)),
            profile_category="email",
            label_filter="malicious",
            sampling_scope_note="501_FILES_IN_SPAM_DIRECTORY",
            think_time_usable_for_generation=False,  # Colección multi-emisor, no es think time de un usuario
            activity_rate_usable_for_generation=False,
            manual_parameters={
                "corporate_mail_sending_lambda": {"value": 0.05, "justification": "Tasa estimada de envío para un usuario de oficina (~1 correo cada 20-60 segundos en simulación)"},
                "corporate_recipient_domain": {"value": "corp.local", "justification": "Dominio interno de la topología corporativa simulada"}
            },
            sampling_bias_notes=[
                "Colección histórica agregada de múltiples emisores (2001-2020); cabeceras dispares.",
                "NO APTO PARA THINK TIME: Los intervalos entre mensajes de diferentes remitentes no reflejan la cadencia de emisión de un usuario individual. Se preservan únicamente las distribuciones descriptivas de dominios y asuntos."
            ]
        )
        calibrator.feed_events(adapter.stream_events())
        prof = calibrator.generate_profile()
        out_file = PROFILES_DIR / "profile_email_spamassassin_v2.json"
        prof.save_json(out_file)
        generated["email_spamassassin_v2"] = str(out_file)
        print(f"    [+] Perfil v2 guardado: {out_file.name} ({prof.data_quality['records_retained']} registros retenidos)")

    return generated


if __name__ == "__main__":
    generate_v2_profiles()
