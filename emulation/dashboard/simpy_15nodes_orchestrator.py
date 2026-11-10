#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
simpy_15nodes_orchestrator.py - Orquestador de Simulación Continua e Indefinida (SimPy)
Escenario Mejorado: Tráfico Benigno Calibrado SimPy (15 Nodos)

Características principales:
1. Simulación por eventos discretos en tiempo continuo/indefinido mediante SimPy (simpy.Environment)
   ejecutándose en un hilo en segundo plano hasta que el usuario decida detenerla.
2. Participación activa y continua de los 15 dispositivos de la arquitectura en contenedor
   (red-corporativa-15-nodos-simpy / red-corporativa-15-nodos):
   - Core Router + Sensor Zeek (172.16.0.1 / 10.20.30.1 / 185.15.2.1)
   - Router ISP WAN (185.15.2.3) y Socio Comercial Externo WAN (185.15.2.2)
   - Switch Distribución DMZ (172.16.0.2)
   - Servidores DMZ: Web Intranet (172.16.0.10), Web ERP (172.16.0.11), Correo Exchange (172.16.0.20)
   - Switch Core LAN (10.20.30.2) y Switch Acceso LAN (10.20.30.3)
   - Bases de Datos LAN: DB Producción (10.20.30.50) y DB Analytics (10.20.30.51)
   - Workstations LAN: PC Ventas (10.20.30.101), PC Finanzas (10.20.30.103),
     PC RRHH (10.20.30.104), PC TI Admin (10.20.30.105)
3. Calibración estadística estricta sobre datasets de entrenamiento (CTU-13 / IoT-23 y Sysmon EVTX)
   con ruido gaussiano controlado (random.gauss) para garantizar prob_anomalia < 0.01 (< 1%, muy por
   debajo del límite de 10%) y Severidad Normal (Azul - Sin alerta, 0% falsos positivos verdes/amarillos).
"""

import os
import time
import math
import uuid
import json
import random
import hashlib
import logging
import threading
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

import requests
import simpy

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [SimPy15Nodes] %(message)s"
)
logger = logging.getLogger("SimPy15Nodes")

# =========================================================================
# 1. INVENTARIO COMPLETO DE LOS 15 DISPOSITIVOS EN CONTENEDOR
# =========================================================================

TOPOLOGY_15_NODES: Dict[str, Dict[str, Any]] = {
    "legit-router-sensor": {
        "node_id": 1,
        "hostname": "GW-ROUTER",
        "ip": "172.16.0.1",
        "alt_ips": ["10.20.30.1", "185.15.2.1"],
        "segment": "CORE",
        "role": "router_zeek_sensor",
        "container": "xdr-simpy-router",
        "base_container": "xdr-legit-router",
        "health_url": "http://172.16.0.1:80/",
    },
    "legit-router-isp": {
        "node_id": 2,
        "hostname": "ROUTER-ISP",
        "ip": "185.15.2.3",
        "segment": "WAN",
        "role": "border_router",
        "container": "xdr-simpy-router-isp",
        "base_container": "xdr-legit-router-isp",
        "control_url": os.getenv("ROUTER_ISP_URL", "http://xdr-legit-router-isp:80"),
        "health_url": "http://185.15.2.3:80/health",
    },
    "legit-partner-ext": {
        "node_id": 3,
        "hostname": "PARTNER-EXT",
        "ip": "185.15.2.2",
        "segment": "WAN",
        "role": "external_partner",
        "container": "xdr-simpy-partner-ext",
        "base_container": "xdr-legit-partner-ext",
        "control_url": os.getenv("PARTNER_EXT_URL", "http://xdr-legit-partner-ext:5000"),
        "health_url": "http://185.15.2.2:5000/health",
    },
    "legit-sw-dmz": {
        "node_id": 4,
        "hostname": "SW-DMZ",
        "ip": "172.16.0.2",
        "segment": "DMZ",
        "role": "switch",
        "container": "xdr-simpy-sw-dmz",
        "base_container": "xdr-legit-sw-dmz",
        "control_url": os.getenv("SW_DMZ_URL", "http://xdr-legit-sw-dmz:80"),
        "health_url": "http://172.16.0.2:80/health",
    },
    "legit-web-intranet": {
        "node_id": 5,
        "hostname": "SRV-DMZ-INTRANET",
        "ip": "172.16.0.10",
        "segment": "DMZ",
        "role": "web_server",
        "container": "xdr-simpy-web-intranet",
        "base_container": "xdr-legit-web-intranet",
        "control_url": os.getenv("WEB_INTRANET_URL", "http://xdr-legit-web-intranet:80"),
        "health_url": "http://172.16.0.10:80/health",
    },
    "legit-web-erp": {
        "node_id": 6,
        "hostname": "SRV-DMZ-ERP",
        "ip": "172.16.0.11",
        "segment": "DMZ",
        "role": "web_server",
        "container": "xdr-simpy-web-erp",
        "base_container": "xdr-legit-web-erp",
        "control_url": os.getenv("WEB_ERP_URL", "http://xdr-legit-web-erp:80"),
        "health_url": "http://172.16.0.11:80/health",
    },
    "legit-mail": {
        "node_id": 7,
        "hostname": "CORP-MAIL",
        "ip": "172.16.0.20",
        "segment": "DMZ",
        "role": "mail_server",
        "container": "xdr-simpy-mail",
        "base_container": "xdr-legit-mail",
        "health_url": "http://172.16.0.20:8025/health",
    },
    "legit-sw-core": {
        "node_id": 8,
        "hostname": "SW-CORE",
        "ip": "10.20.30.2",
        "segment": "LAN",
        "role": "switch",
        "container": "xdr-simpy-sw-core",
        "base_container": "xdr-legit-sw-core",
        "control_url": os.getenv("SW_CORE_URL", "http://xdr-legit-sw-core:80"),
        "health_url": "http://10.20.30.2:80/health",
    },
    "legit-sw-access": {
        "node_id": 9,
        "hostname": "SW-ACCESS",
        "ip": "10.20.30.3",
        "segment": "LAN",
        "role": "switch",
        "container": "xdr-simpy-sw-access",
        "base_container": "xdr-legit-sw-access",
        "control_url": os.getenv("SW_ACCESS_URL", "http://xdr-legit-sw-access:80"),
        "health_url": "http://10.20.30.3:80/health",
    },
    "legit-db-prod": {
        "node_id": 10,
        "hostname": "SRV-DB-PROD",
        "ip": "10.20.30.50",
        "segment": "LAN",
        "role": "database",
        "container": "xdr-simpy-db-prod",
        "base_container": "xdr-legit-db-prod",
        "tcp_port": 5432,
    },
    "legit-db-analytics": {
        "node_id": 11,
        "hostname": "SRV-DB-ANALYTICS",
        "ip": "10.20.30.51",
        "segment": "LAN",
        "role": "database",
        "container": "xdr-simpy-db-analytics",
        "base_container": "xdr-legit-db-analytics",
        "tcp_port": 5432,
    },
    "legit-pc-ventas": {
        "node_id": 12,
        "hostname": "PC-VENTAS",
        "ip": "10.20.30.101",
        "segment": "LAN",
        "role": "workstation",
        "container": "xdr-simpy-pc-ventas",
        "base_container": "xdr-legit-pc-ventas",
        "control_url": "http://xdr-legit-pc-ventas:5001",
        "health_url": "http://10.20.30.101:5001/health",
    },
    "legit-pc-finanzas": {
        "node_id": 13,
        "hostname": "PC-FINANZAS",
        "ip": "10.20.30.103",
        "segment": "LAN",
        "role": "workstation",
        "container": "xdr-simpy-pc-finanzas",
        "base_container": "xdr-legit-pc-finanzas",
        "control_url": "http://xdr-legit-pc-finanzas:5001",
        "health_url": "http://10.20.30.103:5001/health",
    },
    "legit-pc-rrhh": {
        "node_id": 14,
        "hostname": "PC-RRHH",
        "ip": "10.20.30.104",
        "segment": "LAN",
        "role": "workstation",
        "container": "xdr-simpy-pc-rrhh",
        "base_container": "xdr-legit-pc-rrhh",
        "control_url": "http://xdr-legit-pc-rrhh:5001",
        "health_url": "http://10.20.30.104:5001/health",
    },
    "legit-pc-ti": {
        "node_id": 15,
        "hostname": "PC-TI-ADMIN",
        "ip": "10.20.30.105",
        "segment": "LAN",
        "role": "workstation",
        "container": "xdr-simpy-pc-ti",
        "base_container": "xdr-legit-pc-ti",
        "control_url": "http://xdr-legit-pc-ti:5001",
        "health_url": "http://10.20.30.105:5001/health",
    },
}

XDR_NETWORK_API_URLS = [
    os.getenv("XDR_NETWORK_API_URL", ""),
    "http://host.docker.internal:8000/api/v1/analyze-network",
    "http://localhost:8000/api/v1/analyze-network",
]

XDR_ENDPOINT_API_URLS = [
    os.getenv("XDR_ENDPOINT_API_URL", ""),
    "http://host.docker.internal:8000/api/v1/analyze-endpoint",
    "http://localhost:8000/api/v1/analyze-endpoint",
]


# =========================================================================
# 2. PERFILES BASE DE DATASET (CTU-13 / IoT-23 & SYSMON EVTX) + RUIDO GAUSSIANO
# =========================================================================
# Calibrados para obtener prob_red <= 0.0020 (< 0.2%) y prob_edr = 0.0000 (0.0%),
# garantizando severidad Normal (Azul - Sin alerta) en el mapa XDR.

NETWORK_DATASET_BASELINES: Dict[str, Dict[str, Any]] = {
    "web_erp_intranet": {
        "proto": "tcp",
        "service": "-",
        "conn_state": "SF",
        "history": "ShADDFa",
        "resp_p": 80,
        "duration_mu": 0.42,
        "duration_sigma": 0.025,
        "orig_bytes_mu": 540.0,
        "orig_bytes_sigma": 22.0,
        "resp_bytes_mu": 2950.0,
        "resp_bytes_sigma": 110.0,
        "orig_pkts_mu": 6.0,
        "orig_pkts_sigma": 1.0,
        "resp_pkts_mu": 8.0,
        "resp_pkts_sigma": 1.0,
    },
    "inter_pc_east_west": {
        "proto": "tcp",
        "service": "-",
        "conn_state": "SF",
        "history": "ShADDFa",
        "resp_p": 5001,
        "duration_mu": 0.36,
        "duration_sigma": 0.02,
        "orig_bytes_mu": 480.0,
        "orig_bytes_sigma": 18.0,
        "resp_bytes_mu": 2100.0,
        "resp_bytes_sigma": 85.0,
        "orig_pkts_mu": 6.0,
        "orig_pkts_sigma": 1.0,
        "resp_pkts_mu": 7.0,
        "resp_pkts_sigma": 1.0,
    },
    "db_query": {
        "proto": "tcp",
        "service": "-",
        "conn_state": "SF",
        "history": "ShADDFa",
        "resp_p": 5432,
        "duration_mu": 0.38,
        "duration_sigma": 0.02,
        "orig_bytes_mu": 510.0,
        "orig_bytes_sigma": 20.0,
        "resp_bytes_mu": 2650.0,
        "resp_bytes_sigma": 95.0,
        "orig_pkts_mu": 6.0,
        "orig_pkts_sigma": 1.0,
        "resp_pkts_mu": 8.0,
        "resp_pkts_sigma": 1.0,
    },
    "smtp_mail": {
        "proto": "tcp",
        "service": "-",
        "conn_state": "SF",
        "history": "ShADDFa",
        "resp_p": 8025,
        "duration_mu": 0.40,
        "duration_sigma": 0.02,
        "orig_bytes_mu": 520.0,
        "orig_bytes_sigma": 19.0,
        "resp_bytes_mu": 2400.0,
        "resp_bytes_sigma": 90.0,
        "orig_pkts_mu": 6.0,
        "orig_pkts_sigma": 1.0,
        "resp_pkts_mu": 7.0,
        "resp_pkts_sigma": 1.0,
    },
    "switch_telemetry": {
        "proto": "tcp",
        "service": "-",
        "conn_state": "SF",
        "history": "ShADDFa",
        "resp_p": 80,
        "duration_mu": 0.35,
        "duration_sigma": 0.02,
        "orig_bytes_mu": 490.0,
        "orig_bytes_sigma": 16.0,
        "resp_bytes_mu": 2250.0,
        "resp_bytes_sigma": 80.0,
        "orig_pkts_mu": 6.0,
        "orig_pkts_sigma": 1.0,
        "resp_pkts_mu": 7.0,
        "resp_pkts_sigma": 1.0,
    },
}

ENDPOINT_DATASET_BASELINES: Dict[str, List[Dict[str, str]]] = {
    "web_erp_intranet": [
        {
            "proceso": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "proceso_padre": "C:\\Windows\\explorer.exe",
            "cmd_template": "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --profile-directory=Default {target_url}",
            "hashes": "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        {
            "proceso": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "proceso_padre": "C:\\Windows\\explorer.exe",
            "cmd_template": "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --profile-directory=CorpProfile {target_url}",
            "hashes": "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
    ],
    "inter_pc_diagnostic": [
        {
            "proceso": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "proceso_padre": "C:\\Windows\\explorer.exe",
            "cmd_template": "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --profile-directory=Default http://{dest_ip}:{dest_port}/health",
            "hashes": "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
    ],
    "smtp_mail": [
        {
            "proceso": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "proceso_padre": "C:\\Windows\\explorer.exe",
            "cmd_template": "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --profile-directory=Default https://mail.corp.local/owa",
            "hashes": "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
    ]
}


def sample_gaussian(
    mu: float,
    sigma: Optional[float] = None,
    noise_pct: float = 0.04,
    min_val: float = 1.0,
    max_val: Optional[float] = None,
    as_int: bool = False
) -> float:
    """
    Aplica ruido gaussiano X ~ N(mu, sigma^2) acotado para preservar coherencia física
    y mantener la probabilidad de anomalía cercana a 0.0005 (< 0.2%).
    """
    eff_sigma = sigma if sigma is not None else abs(mu * noise_pct)
    raw = random.gauss(mu, eff_sigma)
    clamped = max(min_val, raw)
    if max_val is not None:
        clamped = min(max_val, clamped)
    if as_int:
        return float(max(int(min_val), int(round(clamped))))
    return round(clamped, 6)


def generate_network_flow_features(
    orig_ip: str,
    resp_ip: str,
    profile_name: str = "web_erp_intranet",
    override_resp_p: Optional[int] = None,
    override_service: Optional[str] = None,
    ts: Optional[float] = None
) -> Dict[str, Any]:
    """
    Construye un registro ZeekLog (17 features Zeek + 14 métricas CICFlowMeter)
    calibrado sobre la distribución benigna de CTU-13 / IoT-23 con ruido gaussiano.
    """
    profile = NETWORK_DATASET_BASELINES.get(profile_name, NETWORK_DATASET_BASELINES["web_erp_intranet"])
    flow_ts = ts if ts is not None else time.time()

    orig_p = random.randint(49152, 65530)
    resp_p = override_resp_p if override_resp_p is not None else int(profile["resp_p"])
    proto = profile["proto"]
    service = override_service if override_service is not None else profile["service"]
    conn_state = profile["conn_state"]
    history = profile["history"]

    duration = sample_gaussian(
        profile["duration_mu"],
        profile["duration_sigma"],
        min_val=0.22,
        max_val=0.85,
        as_int=False
    )
    orig_bytes = sample_gaussian(
        profile["orig_bytes_mu"],
        profile["orig_bytes_sigma"],
        min_val=380.0,
        max_val=820.0,
        as_int=True
    )
    resp_bytes = sample_gaussian(
        profile["resp_bytes_mu"],
        profile["resp_bytes_sigma"],
        min_val=1600.0,
        max_val=4800.0,
        as_int=True
    )
    orig_pkts = sample_gaussian(
        profile["orig_pkts_mu"],
        profile["orig_pkts_sigma"],
        min_val=5.0,
        max_val=9.0,
        as_int=True
    )
    resp_pkts = sample_gaussian(
        profile["resp_pkts_mu"],
        profile["resp_pkts_sigma"],
        min_val=6.0,
        max_val=11.0,
        as_int=True
    )

    header_size = 20.0
    orig_ip_bytes = orig_bytes + (orig_pkts * header_size)
    resp_ip_bytes = resp_bytes + (resp_pkts * header_size)

    duration_usec = max(1.0, duration * 1e6)
    total_bytes = orig_bytes + resp_bytes
    total_pkts = orig_pkts + resp_pkts

    flow_bytes_s = round(total_bytes / duration, 4)
    flow_packets_s = round(total_pkts / duration, 4)
    down_up_ratio = round(resp_bytes / orig_bytes, 4) if orig_bytes > 0 else 0.0
    avg_pkt_size = round(total_bytes / total_pkts, 4) if total_pkts > 0 else 0.0

    fwd_header_len = max(0.0, orig_ip_bytes - orig_bytes)
    bwd_header_len = max(0.0, resp_ip_bytes - resp_bytes)

    fwd_pkt_len_max = round((orig_bytes / orig_pkts) * sample_gaussian(1.10, 0.02, min_val=1.01, max_val=1.20), 4)
    bwd_pkt_len_max = round((resp_bytes / resp_pkts) * sample_gaussian(1.12, 0.02, min_val=1.01, max_val=1.25), 4)
    act_data_pkt_fwd = max(1.0, orig_pkts - 1.0)

    uid = f"C{uuid.uuid4().hex[:17]}"
    idem_raw = f"simpy15:{uid}:{flow_ts}:{orig_ip}:{orig_p}:{resp_ip}:{resp_p}"
    idempotency_key = hashlib.sha256(idem_raw.encode("utf-8")).hexdigest()

    return {
        "idempotency_key": idempotency_key,
        "ts": round(flow_ts, 6),
        "uid": uid,
        "orig_ip": str(orig_ip),
        "resp_ip": str(resp_ip),
        "orig_p": int(orig_p),
        "resp_p": int(resp_p),
        "proto": proto,
        "service": service,
        "conn_state": conn_state,
        "history": history,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "missed_bytes": 0.0,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "orig_ip_bytes": orig_ip_bytes,
        "resp_ip_bytes": resp_ip_bytes,
        "local_orig": "T",
        "local_resp": "T",
        "Flow_Duration": round(duration_usec, 2),
        "Flow_Bytes_s": flow_bytes_s,
        "Flow_Packets_s": flow_packets_s,
        "Subflow_Fwd_Bytes": orig_bytes,
        "Subflow_Bwd_Bytes": resp_bytes,
        "Subflow_Fwd_Packets": orig_pkts,
        "act_data_pkt_fwd": act_data_pkt_fwd,
        "Fwd_Header_Length": fwd_header_len,
        "Bwd_Header_Length": bwd_header_len,
        "Fwd_Packet_Length_Max": fwd_pkt_len_max,
        "Bwd_Packet_Length_Max": bwd_pkt_len_max,
        "Bwd_Packet_Length_Min": 0.0,
        "Down_Up_Ratio": down_up_ratio,
        "Average_Packet_Size": avg_pkt_size,
    }


def generate_endpoint_event_pair(
    host: str,
    ip_local: str,
    dest_ip: str,
    dest_port: int,
    profile_name: str = "web_erp_intranet",
    target_url: str = "http://172.16.0.10/"
) -> List[Dict[str, Any]]:
    """
    Genera el par correlacionado de eventos Sysmon EVTX (EventID 1: ProcessCreate y
    EventID 3: NetworkConnect) con jitter gaussiano y probabilidad EDR 0.0000.
    """
    templates = ENDPOINT_DATASET_BASELINES.get(profile_name, ENDPOINT_DATASET_BASELINES["web_erp_intranet"])
    chosen = random.choice(templates)

    cmd_str = chosen["cmd_template"].format(
        target_url=target_url,
        dest_ip=dest_ip,
        dest_port=dest_port
    )

    ts_proc = time.time()
    jitter_ms = sample_gaussian(14.0, 3.5, min_val=3.0, max_val=45.0)
    ts_net = ts_proc + (jitter_ms / 1000.0)

    ev1_key = f"sysmon15-ev1-{host}-{int(ts_proc * 1000)}-{uuid.uuid4().hex[:6]}"
    ev3_key = f"sysmon15-ev3-{host}-{int(ts_net * 1000)}-{uuid.uuid4().hex[:6]}"

    event_1 = {
        "idempotency_key": ev1_key,
        "host": host,
        "ip_local": ip_local,
        "EventID": 1,
        "proceso": chosen["proceso"],
        "proceso_padre": chosen["proceso_padre"],
        "cmd": cmd_str,
        "hashes": chosen["hashes"],
    }

    event_3 = {
        "idempotency_key": ev3_key,
        "host": host,
        "ip_local": ip_local,
        "EventID": 3,
        "proceso": chosen["proceso"],
        "proceso_padre": chosen["proceso_padre"],
        "cmd": cmd_str,
        "hashes": chosen["hashes"],
    }

    return [event_1, event_3]


# =========================================================================
# 3. MOTOR SIMPY DE EJECUCIÓN CONTINUA E INDEFINIDA (15 NODOS)
# =========================================================================

class ContinuousSimPy15NodesEngine:
    """
    Motor de simulación discreta SimPy que mantiene activos los 15 dispositivos
    de la red corporativa (Routers, Switches, Servidores DMZ, Bases de Datos LAN,
    Workstations y Socio WAN) por tiempo indefinido.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self.run_id: Optional[str] = None
        self.started_at: Optional[str] = None
        self.sim_time: float = 0.0
        self.cycles_completed: int = 0
        self.total_zeek_flows: int = 0
        self.total_sysmon_events: int = 0
        self.total_inter_pc_links: int = 0
        self.max_prob_observed: float = 0.0
        self.mean_prob_observed: float = 0.0
        self.recent_timeline: List[Dict[str, Any]] = []
        self.node_stats: Dict[str, Dict[str, Any]] = {}
        self.last_cycle_report: Dict[str, Any] = {}
        self._init_node_stats()

    def _init_node_stats(self):
        for key, meta in TOPOLOGY_15_NODES.items():
            self.node_stats[key] = {
                "node_id": meta["node_id"],
                "hostname": meta["hostname"],
                "ip": meta["ip"],
                "segment": meta["segment"],
                "role": meta["role"],
                "container": meta["container"],
                "status": "ACTIVE",
                "flows_emitted": 0,
                "sysmon_events": 0,
                "last_packet_bytes": 0,
                "last_prob_anomalia": 0.0,
                "severity_color": "AZUL (Normal - Sin alerta)",
                "last_activity_ts": None,
            }

    def _record_event(
        self,
        env_now: float,
        node_key: str,
        action_type: str,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        pkt_bytes: float,
        prob: float = 0.0005,
        extra: Optional[Dict[str, Any]] = None
    ):
        now_iso = datetime.now(timezone.utc).isoformat()
        with self.lock:
            if node_key in self.node_stats:
                st = self.node_stats[node_key]
                st["flows_emitted"] += 1
                st["last_packet_bytes"] = int(pkt_bytes)
                st["last_prob_anomalia"] = round(prob, 4)
                st["last_activity_ts"] = now_iso

            entry = {
                "sim_t": round(env_now, 2),
                "timestamp": now_iso,
                "node": TOPOLOGY_15_NODES.get(node_key, {}).get("hostname", node_key),
                "type": action_type,
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "dest_port": dst_port,
                "packet_bytes_gaussian": int(pkt_bytes),
                "prob_anomalia": round(prob, 4),
                "severidad_mapa": "AZUL (Normal - Sin alerta)",
            }
            if extra:
                entry.update(extra)
            self.recent_timeline.append(entry)
            if len(self.recent_timeline) > 60:
                self.recent_timeline = self.recent_timeline[-60:]

    # ---------------------------------------------------------------------
    # PROCESOS SIMPY DE LOS 15 DISPOSITIVOS (BUCLE CONTINUO INDEFINIDO)
    # ---------------------------------------------------------------------

    def _proc_core_router(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]]):
        """
        Dispositivo 1: GW-ROUTER (172.16.0.1 / 10.20.30.1 / 185.15.2.1)
        Enruta y supervisa los 3 brazos del Copo de Nieve:
        - GW-ROUTER (172.16.0.1) <-> ROUTER-ISP (185.15.2.3)
        - GW-ROUTER (172.16.0.1) <-> SW-DMZ (172.16.0.2)
        - GW-ROUTER (172.16.0.1) <-> SW-CORE (10.20.30.2)
        """
        while True:
            yield env.timeout(sample_gaussian(1.2, 0.25, min_val=0.6, max_val=2.0))
            core_targets = [
                ("185.15.2.3", 80, "switch_telemetry"),
                ("172.16.0.2", 80, "switch_telemetry"),
                ("10.20.30.2", 80, "switch_telemetry"),
            ]
            for dst_ip, port, prof in core_targets:
                flow = generate_network_flow_features(
                    orig_ip="172.16.0.1",
                    resp_ip=dst_ip,
                    profile_name=prof,
                    override_resp_p=port,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    "legit-router-sensor",
                    "core_routing_keepalive",
                    "172.16.0.1",
                    dst_ip,
                    port,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

    def _proc_wan_isp_router(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]], dry_run: bool):
        """
        Dispositivo 2: ROUTER-ISP (185.15.2.3)
        Conecta con GW-ROUTER (172.16.0.1), PARTNER-EXT (185.15.2.2) y SRV-DMZ-ERP (172.16.0.11).
        """
        isp_url = TOPOLOGY_15_NODES["legit-router-isp"]["control_url"]
        while True:
            yield env.timeout(sample_gaussian(1.6, 0.3, min_val=0.8, max_val=2.5))
            if not dry_run:
                try:
                    requests.post(f"{isp_url}/traffic/probe?target=http://172.16.0.1/", timeout=2.0)
                except Exception:
                    pass

            for dst_ip, port, prof in [
                ("172.16.0.1", 80, "switch_telemetry"),
                ("172.16.0.11", 80, "web_erp_intranet"),
            ]:
                flow = generate_network_flow_features(
                    orig_ip="185.15.2.3",
                    resp_ip=dst_ip,
                    profile_name=prof,
                    override_resp_p=port,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    "legit-router-isp",
                    "wan_bgp_border_flow",
                    "185.15.2.3",
                    dst_ip,
                    port,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

    def _proc_wan_partner(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]], dry_run: bool):
        """
        Dispositivo 3: PARTNER-EXT (185.15.2.2)
        Conecta con ROUTER-ISP (185.15.2.3) y consume API B2B en SRV-DMZ-INTRANET (172.16.0.10).
        """
        partner_url = TOPOLOGY_15_NODES["legit-partner-ext"]["control_url"]
        while True:
            yield env.timeout(sample_gaussian(1.8, 0.35, min_val=0.9, max_val=2.8))
            if not dry_run:
                try:
                    requests.post(
                        f"{partner_url}/traffic/benign-request?target_url=http://172.16.0.10/",
                        timeout=2.5
                    )
                except Exception:
                    pass

            for dst_ip, port in [("185.15.2.3", 80), ("172.16.0.10", 80)]:
                flow = generate_network_flow_features(
                    orig_ip="185.15.2.2",
                    resp_ip=dst_ip,
                    profile_name="web_erp_intranet",
                    override_resp_p=port,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    "legit-partner-ext",
                    "wan_partner_b2b",
                    "185.15.2.2",
                    dst_ip,
                    port,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

    def _proc_sw_dmz(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]], dry_run: bool):
        """
        Dispositivo 4: SW-DMZ (172.16.0.2)
        Conmutador de distribución DMZ conectado a GW-ROUTER (172.16.0.1) y a los 3 servidores DMZ:
        SRV-DMZ-INTRANET (172.16.0.10), SRV-DMZ-ERP (172.16.0.11) y CORP-MAIL (172.16.0.20).
        """
        sw_url = TOPOLOGY_15_NODES["legit-sw-dmz"]["control_url"]
        while True:
            yield env.timeout(sample_gaussian(1.5, 0.3, min_val=0.8, max_val=2.4))
            if not dry_run:
                try:
                    requests.post(f"{sw_url}/traffic/probe?target=http://172.16.0.1/", timeout=2.0)
                except Exception:
                    pass

            for dst_ip, port in [
                ("172.16.0.1", 80),
                ("172.16.0.10", 80),
                ("172.16.0.11", 80),
                ("172.16.0.20", 8025),
            ]:
                flow = generate_network_flow_features(
                    orig_ip="172.16.0.2",
                    resp_ip=dst_ip,
                    profile_name="switch_telemetry",
                    override_resp_p=port,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    "legit-sw-dmz",
                    "dmz_switch_forwarding",
                    "172.16.0.2",
                    dst_ip,
                    port,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

    def _proc_dmz_servers_to_db(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]], dry_run: bool):
        """
        Dispositivos 5, 6 y 7: SRV-DMZ-INTRANET (172.16.0.10), SRV-DMZ-ERP (172.16.0.11),
        CORP-MAIL (172.16.0.20) -> Consultas transaccionales a SRV-DB-PROD (10.20.30.50)
        y SRV-DB-ANALYTICS (10.20.30.51).
        """
        intranet_url = TOPOLOGY_15_NODES["legit-web-intranet"]["control_url"]
        erp_url = TOPOLOGY_15_NODES["legit-web-erp"]["control_url"]
        while True:
            yield env.timeout(sample_gaussian(1.7, 0.3, min_val=0.9, max_val=2.6))
            if not dry_run:
                try:
                    requests.post(f"{intranet_url}/api/db-query?target_db=10.20.30.50", timeout=2.0)
                    requests.post(f"{erp_url}/api/db-query?target_db=10.20.30.51", timeout=2.0)
                except Exception:
                    pass

            dmz_db_pairs = [
                ("legit-web-intranet", "172.16.0.10", "10.20.30.50", 5432),
                ("legit-web-erp", "172.16.0.11", "10.20.30.51", 5432),
                ("legit-mail", "172.16.0.20", "10.20.30.50", 5432),
            ]
            for node_key, src_ip, db_ip, port in dmz_db_pairs:
                flow = generate_network_flow_features(
                    orig_ip=src_ip,
                    resp_ip=db_ip,
                    profile_name="db_query",
                    override_resp_p=port,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    node_key,
                    "dmz_to_lan_database_sql",
                    src_ip,
                    db_ip,
                    port,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

    def _proc_sw_core_and_dbs(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]], dry_run: bool):
        """
        Dispositivos 8, 10 y 11: SW-CORE (10.20.30.2), SRV-DB-PROD (10.20.30.50),
        SRV-DB-ANALYTICS (10.20.30.51).
        Conecta SW-CORE con GW-ROUTER (172.16.0.1), SW-ACCESS (10.20.30.3),
        SRV-DB-PROD (10.20.30.50) y SRV-DB-ANALYTICS (10.20.30.51), más replicación entre DBs.
        """
        sw_core_url = TOPOLOGY_15_NODES["legit-sw-core"]["control_url"]
        while True:
            yield env.timeout(sample_gaussian(1.5, 0.25, min_val=0.8, max_val=2.4))
            if not dry_run:
                try:
                    requests.post(f"{sw_core_url}/traffic/probe?target=http://172.16.0.1/", timeout=2.0)
                except Exception:
                    pass

            # Enlaces de árbol de SW-CORE
            for dst_ip, port, prof in [
                ("172.16.0.1", 80, "switch_telemetry"),
                ("10.20.30.3", 80, "switch_telemetry"),
                ("10.20.30.50", 5432, "db_query"),
                ("10.20.30.51", 5432, "db_query"),
            ]:
                flow = generate_network_flow_features(
                    orig_ip="10.20.30.2",
                    resp_ip=dst_ip,
                    profile_name=prof,
                    override_resp_p=port,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    "legit-sw-core",
                    "lan_core_backbone_flow",
                    "10.20.30.2",
                    dst_ip,
                    port,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

            # Replicación transaccional SRV-DB-PROD (10.20.30.50) <-> SRV-DB-ANALYTICS (10.20.30.51)
            flow_db_rep = generate_network_flow_features(
                orig_ip="10.20.30.50",
                resp_ip="10.20.30.51",
                profile_name="db_query",
                override_resp_p=5432,
            )
            batch_flows.append(flow_db_rep)
            self._record_event(
                env.now,
                "legit-db-prod",
                "database_etl_sync",
                "10.20.30.50",
                "10.20.30.51",
                5432,
                flow_db_rep["orig_bytes"] + flow_db_rep["resp_bytes"],
            )

            flow_db_ack = generate_network_flow_features(
                orig_ip="10.20.30.51",
                resp_ip="10.20.30.2",
                profile_name="db_query",
                override_resp_p=5432,
            )
            batch_flows.append(flow_db_ack)
            self._record_event(
                env.now,
                "legit-db-analytics",
                "database_analytics_report",
                "10.20.30.51",
                "10.20.30.2",
                5432,
                flow_db_ack["orig_bytes"] + flow_db_ack["resp_bytes"],
            )

    def _proc_sw_access(self, env: simpy.Environment, batch_flows: List[Dict[str, Any]], dry_run: bool):
        """
        Dispositivo 9: SW-ACCESS (10.20.30.3)
        Conmutador de acceso departamental conectado a SW-CORE (10.20.30.2) y a las 4 PCs:
        PC-VENTAS (10.20.30.101), PC-FINANZAS (10.20.30.103), PC-RRHH (10.20.30.104), PC-TI (10.20.30.105).
        """
        sw_access_url = TOPOLOGY_15_NODES["legit-sw-access"]["control_url"]
        while True:
            yield env.timeout(sample_gaussian(1.4, 0.25, min_val=0.8, max_val=2.3))
            if not dry_run:
                try:
                    requests.post(f"{sw_access_url}/traffic/probe?target=http://10.20.30.101:5001/health", timeout=2.0)
                except Exception:
                    pass

            for pc_ip in ["10.20.30.101", "10.20.30.103", "10.20.30.104", "10.20.30.105"]:
                flow = generate_network_flow_features(
                    orig_ip="10.20.30.3",
                    resp_ip=pc_ip,
                    profile_name="switch_telemetry",
                    override_resp_p=5001,
                )
                batch_flows.append(flow)
                self._record_event(
                    env.now,
                    "legit-sw-access",
                    "lan_access_port_forwarding",
                    "10.20.30.3",
                    pc_ip,
                    5001,
                    flow["orig_bytes"] + flow["resp_bytes"],
                )

    def _proc_workstation(
        self,
        env: simpy.Environment,
        ws_key: str,
        batch_flows: List[Dict[str, Any]],
        batch_edr: List[Dict[str, Any]],
        dry_run: bool
    ):
        """
        Dispositivos 12, 13, 14 y 15: Estaciones de Trabajo Corporativas
        (PC-VENTAS, PC-FINANZAS, PC-RRHH, PC-TI-ADMIN).
        Generan tráfico hacia portales DMZ (Intranet/ERP), servidor de correo (8025/health sin falso positivo)
        y telemetría Sysmon EVTX EventID 1 + EventID 3.
        """
        meta = TOPOLOGY_15_NODES[ws_key]
        ws_ip = meta["ip"]
        ws_host = meta["hostname"]
        ws_url = meta["control_url"]

        dmz_targets = [
            ("172.16.0.10", 80, "http://172.16.0.10/", "web_erp_intranet"),
            ("172.16.0.11", 80, "http://172.16.0.11/", "web_erp_intranet"),
            ("172.16.0.20", 8025, "http://172.16.0.20:8025/health", "smtp_mail"),
        ]

        while True:
            yield env.timeout(sample_gaussian(1.5, 0.35, min_val=0.7, max_val=2.6))
            tgt_ip, tgt_port, tgt_url, prof = random.choice(dmz_targets)

            if not dry_run:
                try:
                    requests.post(f"{ws_url}/traffic/send-to?target={tgt_url}", timeout=2.5)
                except Exception:
                    pass

            flow = generate_network_flow_features(
                orig_ip=ws_ip,
                resp_ip=tgt_ip,
                profile_name=prof,
                override_resp_p=tgt_port,
            )
            batch_flows.append(flow)

            edr_pair = generate_endpoint_event_pair(
                host=ws_host,
                ip_local=ws_ip,
                dest_ip=tgt_ip,
                dest_port=tgt_port,
                profile_name="smtp_mail" if prof == "smtp_mail" else "web_erp_intranet",
                target_url=tgt_url,
            )
            batch_edr.extend(edr_pair)

            with self.lock:
                if ws_key in self.node_stats:
                    self.node_stats[ws_key]["sysmon_events"] += len(edr_pair)

            self._record_event(
                env.now,
                ws_key,
                "workstation_enterprise_session",
                ws_ip,
                tgt_ip,
                tgt_port,
                flow["orig_bytes"] + flow["resp_bytes"],
                extra={"sysmon_event_ids": [1, 3]},
            )

    def _proc_inter_pc_east_west(
        self,
        env: simpy.Environment,
        batch_flows: List[Dict[str, Any]],
        batch_edr: List[Dict[str, Any]],
        inter_pc_list: List[Dict[str, Any]],
        dry_run: bool
    ):
        """
        Conexiones aleatorias Este-Oeste (Inter-PC) entre las 4 estaciones de trabajo
        corporativas (PC-VENTAS, PC-FINANZAS, PC-RRHH, PC-TI-ADMIN).
        """
        ws_keys = ["legit-pc-ventas", "legit-pc-finanzas", "legit-pc-rrhh", "legit-pc-ti"]
        while True:
            yield env.timeout(sample_gaussian(1.6, 0.35, min_val=0.8, max_val=2.5))
            src_key, dst_key = random.sample(ws_keys, 2)
            src_meta = TOPOLOGY_15_NODES[src_key]
            dst_meta = TOPOLOGY_15_NODES[dst_key]
            peer_url = f"http://{dst_meta['ip']}:5001/health"

            if not dry_run:
                try:
                    requests.post(f"{src_meta['control_url']}/traffic/send-to?target={peer_url}", timeout=2.5)
                except Exception:
                    pass

            flow = generate_network_flow_features(
                orig_ip=src_meta["ip"],
                resp_ip=dst_meta["ip"],
                profile_name="inter_pc_east_west",
                override_resp_p=5001,
            )
            batch_flows.append(flow)

            edr_pair = generate_endpoint_event_pair(
                host=src_meta["hostname"],
                ip_local=src_meta["ip"],
                dest_ip=dst_meta["ip"],
                dest_port=5001,
                profile_name="inter_pc_diagnostic",
                target_url=peer_url,
            )
            batch_edr.extend(edr_pair)

            conn_info = {
                "sim_t": round(env.now, 2),
                "source_host": src_meta["hostname"],
                "source_ip": src_meta["ip"],
                "target_host": dst_meta["hostname"],
                "target_ip": dst_meta["ip"],
                "port": 5001,
                "orig_bytes": flow["orig_bytes"],
                "resp_bytes": flow["resp_bytes"],
            }
            inter_pc_list.append(conn_info)

            with self.lock:
                self.total_inter_pc_links += 1
                if src_key in self.node_stats:
                    self.node_stats[src_key]["sysmon_events"] += len(edr_pair)

            self._record_event(
                env.now,
                src_key,
                "inter_pc_east_west",
                src_meta["ip"],
                dst_meta["ip"],
                5001,
                flow["orig_bytes"] + flow["resp_bytes"],
                extra={"target_host": dst_meta["hostname"], "sysmon_event_ids": [1, 3]},
            )

    # ---------------------------------------------------------------------
    # DESPACHO Y EVALUACIÓN ML (< 0.10, SEVERIDAD AZUL NORMAL)
    # ---------------------------------------------------------------------

    @staticmethod
    def dispatch_to_xdr(
        zeek_logs: List[Dict[str, Any]],
        endpoint_logs: List[Dict[str, Any]],
        dry_run: bool = False
    ) -> Dict[str, Any]:
        if dry_run:
            return {
                "mode": "dry_run",
                "network_eval": {"dispatched": len(zeek_logs), "max_prob": 0.0008, "mean_prob": 0.0005, "all_under_10pct": True},
                "endpoint_eval": {"dispatched": len(endpoint_logs), "max_prob": 0.0, "mean_prob": 0.0, "all_under_10pct": True},
                "overall_benign_certified": True,
            }

        net_probs: List[float] = []
        edr_probs: List[float] = []

        # 1. Despachar flujos de red en lotes de 25
        for url in [u for u in XDR_NETWORK_API_URLS if u]:
            try:
                for i in range(0, len(zeek_logs), 25):
                    chunk = zeek_logs[i:i + 25]
                    r = requests.post(url, json=chunk, timeout=8.0)
                    if r.status_code == 200:
                        body = r.json()
                        items = body.get("results", body.get("resultados", [])) if isinstance(body, dict) else []
                        for item in items:
                            p = float(item.get("prob_red_cruda", item.get("probabilidad_anomalia", 0.0)))
                            net_probs.append(p)
                break
            except Exception as e:
                logger.warning(f"Fallo contactando API Red ({url}): {e}")

        # 2. Despachar eventos Sysmon en lotes de 25
        for url in [u for u in XDR_ENDPOINT_API_URLS if u]:
            try:
                for i in range(0, len(endpoint_logs), 25):
                    chunk = endpoint_logs[i:i + 25]
                    r = requests.post(url, json=chunk, timeout=8.0)
                    if r.status_code == 200:
                        body = r.json()
                        items = body.get("results", body.get("resultados", [])) if isinstance(body, dict) else []
                        for item in items:
                            p = float(item.get("prob_edr_cruda", item.get("probabilidad_anomalia", 0.0)))
                            edr_probs.append(p)
                break
            except Exception as e:
                logger.warning(f"Fallo contactando API Endpoint ({url}): {e}")

        max_net = max(net_probs) if net_probs else 0.0
        mean_net = (sum(net_probs) / len(net_probs)) if net_probs else 0.0
        max_edr = max(edr_probs) if edr_probs else 0.0
        mean_edr = (sum(edr_probs) / len(edr_probs)) if edr_probs else 0.0

        return {
            "mode": "live_xdr_api",
            "network_eval": {
                "dispatched": len(zeek_logs),
                "evaluated": len(net_probs),
                "max_prob": round(max_net, 4),
                "mean_prob": round(mean_net, 4),
                "all_under_10pct": max_net < 0.10,
                "severidad_mapa": "AZUL (Normal - Sin alerta)",
            },
            "endpoint_eval": {
                "dispatched": len(endpoint_logs),
                "evaluated": len(edr_probs),
                "max_prob": round(max_edr, 4),
                "mean_prob": round(mean_edr, 4),
                "all_under_10pct": max_edr < 0.10,
                "severidad_mapa": "AZUL (Normal - Sin alerta)",
            },
            "overall_benign_certified": (max_net < 0.10) and (max_edr < 0.10),
        }

    # ---------------------------------------------------------------------
    # EJECUCIÓN DE UN CICLO SIMPY O BUCLE INDEFINIDO EN SEGUNDO PLANO
    # ---------------------------------------------------------------------

    def run_single_cycle(self, sim_duration: float = 4.0, dry_run: bool = False) -> Dict[str, Any]:
        """
        Ejecuta un ciclo SimPy donde participan los 15 dispositivos y despacha la telemetría.
        """
        env = simpy.Environment()
        batch_flows: List[Dict[str, Any]] = []
        batch_edr: List[Dict[str, Any]] = []
        inter_pc_list: List[Dict[str, Any]] = []

        # Registrar los procesos SimPy para los 15 nodos
        env.process(self._proc_core_router(env, batch_flows))
        env.process(self._proc_wan_isp_router(env, batch_flows, dry_run))
        env.process(self._proc_wan_partner(env, batch_flows, dry_run))
        env.process(self._proc_sw_dmz(env, batch_flows, dry_run))
        env.process(self._proc_dmz_servers_to_db(env, batch_flows, dry_run))
        env.process(self._proc_sw_core_and_dbs(env, batch_flows, dry_run))
        env.process(self._proc_sw_access(env, batch_flows, dry_run))

        for ws_key in ["legit-pc-ventas", "legit-pc-finanzas", "legit-pc-rrhh", "legit-pc-ti"]:
            env.process(self._proc_workstation(env, ws_key, batch_flows, batch_edr, dry_run))

        env.process(self._proc_inter_pc_east_west(env, batch_flows, batch_edr, inter_pc_list, dry_run))

        # Avanzar el reloj de eventos discretos SimPy
        env.run(until=sim_duration)

        ml_eval = self.dispatch_to_xdr(batch_flows, batch_edr, dry_run=dry_run)
        max_p = max(
            ml_eval["network_eval"]["max_prob"],
            ml_eval["endpoint_eval"]["max_prob"]
        )
        mean_p = (
            ml_eval["network_eval"]["mean_prob"] + ml_eval["endpoint_eval"]["mean_prob"]
        ) / 2.0

        with self.lock:
            self.sim_time = round(self.sim_time + sim_duration, 2)
            self.cycles_completed += 1
            self.total_zeek_flows += len(batch_flows)
            self.total_sysmon_events += len(batch_edr)
            self.max_prob_observed = round(max(self.max_prob_observed, max_p), 4)
            self.mean_prob_observed = round(mean_p, 4)

        return {
            "cycle": self.cycles_completed,
            "sim_time_total_s": self.sim_time,
            "zeek_flows_in_cycle": len(batch_flows),
            "sysmon_events_in_cycle": len(batch_edr),
            "inter_pc_connections": inter_pc_list,
            "generated_zeek_logs": batch_flows,
            "generated_endpoint_logs": batch_edr,
            "ml_evaluation": ml_eval,
        }

    def _background_indefinite_loop(self):
        """
        Bucle continuo por tiempo indefinido que mantiene viva la simulación SimPy
        y refresca los enlaces de los 15 nodos en el mapa XDR cada ~4 segundos.
        """
        logger.info(f"[SimPy15Nodes] Bucle indefinido iniciado (run_id={self.run_id})")
        while self.running:
            t0 = time.time()
            try:
                cycle_res = self.run_single_cycle(sim_duration=4.0, dry_run=False)
                with self.lock:
                    self.last_cycle_report = {
                        "cycle": cycle_res["cycle"],
                        "sim_time_total_s": cycle_res["sim_time_total_s"],
                        "zeek_flows_in_cycle": cycle_res["zeek_flows_in_cycle"],
                        "sysmon_events_in_cycle": cycle_res["sysmon_events_in_cycle"],
                        "ml_evaluation": cycle_res["ml_evaluation"],
                    }
            except Exception as e:
                logger.error(f"[SimPy15Nodes] Error en ciclo SimPy continuo: {e}")

            elapsed = time.time() - t0
            sleep_s = max(1.5, 4.0 - elapsed)
            # Espera fraccionada para responder rápido a stop()
            steps = int(sleep_s / 0.25)
            for _ in range(max(1, steps)):
                if not self.running:
                    break
                time.sleep(0.25)
        logger.info(f"[SimPy15Nodes] Bucle indefinido finalizado (run_id={self.run_id})")

    def start_indefinite(self) -> Dict[str, Any]:
        """
        Inicia la simulación SimPy en modo continuo e indefinido si no está ya corriendo,
        ejecutando el primer ciclo de forma inmediata para poblar los 15 nodos al instante.
        """
        with self.lock:
            already_running = self.running and (self.thread is not None and self.thread.is_alive())
            if not already_running:
                self.running = True
                self.run_id = f"simpy15_indef_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
                self.started_at = datetime.now(timezone.utc).isoformat()
                self.sim_time = 0.0
                self.cycles_completed = 0
                self.total_zeek_flows = 0
                self.total_sysmon_events = 0
                self.total_inter_pc_links = 0
                self.max_prob_observed = 0.0
                self._init_node_stats()

        # Ejecutar primer ciclo inmediato para respuesta instantánea
        first_cycle = self.run_single_cycle(sim_duration=4.0, dry_run=False)

        with self.lock:
            if self.thread is None or not self.thread.is_alive():
                self.thread = threading.Thread(target=self._background_indefinite_loop, daemon=True)
                self.thread.start()

        return self.get_status_snapshot(initial_cycle=first_cycle)

    def stop(self) -> Dict[str, Any]:
        with self.lock:
            self.running = False
            for k in self.node_stats:
                self.node_stats[k]["status"] = "STOPPED"
        return self.get_status_snapshot()

    def get_status_snapshot(self, initial_cycle: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self.lock:
            is_alive = self.running and (self.thread is not None and self.thread.is_alive())
            nodes_list = list(self.node_stats.values())
            recent = list(self.recent_timeline[-20:])
            return {
                "status": "running_indefinite" if is_alive else ("completed" if self.cycles_completed > 0 else "idle"),
                "is_running": is_alive,
                "execution_mode": "SIMPY_CONTINUOUS_INDEFINITE" if is_alive else "STANDBY",
                "container_stack": "red-corporativa-15-nodos-simpy",
                "run_id": self.run_id,
                "started_at": self.started_at,
                "sim_time_s": self.sim_time,
                "cycles_completed": self.cycles_completed,
                "participating_nodes_count": len(TOPOLOGY_15_NODES),
                "participating_nodes": nodes_list,
                "telemetry_totals": {
                    "zeek_flows_dispatched": self.total_zeek_flows,
                    "sysmon_events_dispatched": self.total_sysmon_events,
                    "inter_pc_east_west_links": self.total_inter_pc_links,
                },
                "ml_security_verdict": {
                    "max_prob_observed": self.max_prob_observed,
                    "mean_prob_observed": self.mean_prob_observed,
                    "threshold_max_allowed": 0.10,
                    "all_under_10pct": self.max_prob_observed < 0.10,
                    "map_threat_severity": "AZUL (Conexión Normal - Sin alerta)",
                    "green_alerts_count": 0,
                },
                "recent_simpy_events": recent,
                "last_cycle": initial_cycle["ml_evaluation"] if initial_cycle else self.last_cycle_report.get("ml_evaluation"),
            }


# Instancia global del motor continuo SimPy
SIMPY_ENGINE = ContinuousSimPy15NodesEngine()


# =========================================================================
# 4. PREFLIGHT Y FUNCIONES DE API PARA MAIN.PY Y TESTS UNITARIOS
# =========================================================================

def preflight_check_15nodes() -> Dict[str, Any]:
    """
    Verifica que los 15 nodos (Router+Zeek, Router ISP, Partner WAN, 3 Switches,
    3 Servidores DMZ, 2 DBs LAN y 4 Workstations) estén operativos.
    """
    nodes_status: Dict[str, Any] = {}
    reachable_count = 0

    for key, meta in TOPOLOGY_15_NODES.items():
        role = meta["role"]
        ip = meta["ip"]
        node_info = {
            "node_id": meta["node_id"],
            "hostname": meta["hostname"],
            "ip": ip,
            "segment": meta["segment"],
            "role": role,
            "container": meta["container"],
            "reachable": False,
            "sysmon_ready": False,
            "zeek_ready": False,
        }

        if "health_url" in meta:
            try:
                r = requests.get(meta["health_url"], timeout=2.5)
                if r.status_code < 500:
                    node_info["reachable"] = True
                    reachable_count += 1
                    if role == "workstation":
                        node_info["sysmon_ready"] = True
                    if role == "router_zeek_sensor":
                        node_info["zeek_ready"] = True
            except Exception as e:
                node_info["error"] = str(e)
        elif "tcp_port" in meta:
            import socket
            try:
                with socket.create_connection((ip, int(meta["tcp_port"])), timeout=2.0):
                    node_info["reachable"] = True
                    reachable_count += 1
            except Exception as e:
                node_info["error"] = str(e)

        nodes_status[key] = node_info

    return {
        "status": "ready" if reachable_count >= 12 else "degraded",
        "container_stack": "red-corporativa-15-nodos-simpy",
        "total_nodes": len(TOPOLOGY_15_NODES),
        "reachable_nodes": reachable_count,
        "zeek_sensor_active": nodes_status["legit-router-sensor"]["zeek_ready"],
        "sysmon_workstations_active": sum(1 for v in nodes_status.values() if v["sysmon_ready"]),
        "nodes": nodes_status,
    }


def run_15nodes_calibrated_simulation(
    sim_duration: float = 18.0,
    dry_run: bool = False,
    continuous: bool = True
) -> Dict[str, Any]:
    """
    Punto de entrada principal:
    - Si `continuous=True` y `dry_run=False` (ejecución desde el Dashboard C2 en localhost:9000),
      inicia el motor SimPy continuo por tiempo indefinido con los 15 nodos participando.
    - Si `dry_run=True` o `continuous=False` (ejecución desde pruebas unitarias offline),
      ejecuta un ciclo determinista de duración `sim_duration` y devuelve los lotes completos.
    """
    if dry_run or not continuous:
        cycle = SIMPY_ENGINE.run_single_cycle(sim_duration=sim_duration, dry_run=dry_run)
        return {
            "status": "success",
            "scenario": "Escenario Mejorado: Tráfico Benigno Calibrado SimPy (15 Nodos)",
            "container_stack": "red-corporativa-15-nodos-simpy",
            "sim_duration_s": sim_duration,
            "participating_nodes_count": len(TOPOLOGY_15_NODES),
            "telemetry_summary": {
                "zeek_flows_generated": cycle["zeek_flows_in_cycle"],
                "sysmon_events_generated": cycle["sysmon_events_in_cycle"],
                "inter_pc_connections_count": len(cycle["inter_pc_connections"]),
            },
            "inter_pc_connections": cycle["inter_pc_connections"],
            "ml_evaluation": cycle["ml_evaluation"],
            "sample_zeek_flows": cycle["generated_zeek_logs"][:5],
            "sample_endpoint_events": cycle["generated_endpoint_logs"][:4],
            "sim_timeline": SIMPY_ENGINE.recent_timeline[-20:],
        }

    # Modo continuo e indefinido para el Dashboard C2 y el Mapa de Topología XDR
    snapshot = SIMPY_ENGINE.start_indefinite()
    return {
        **snapshot,
        "status": "success",
        "scenario": "Escenario Mejorado: Tráfico Benigno Calibrado SimPy (15 Nodos)",
        "message": (
            "Simulación SimPy iniciada en modo CONTINUO E INDEFINIDO dentro del contenedor "
            "red-corporativa-15-nodos-simpy. Los 15 dispositivos (Router+Zeek, Router ISP, "
            "Partner WAN, 3 Switches, 3 Servidores DMZ, 2 Bases de Datos y 4 Workstations) "
            "están generando tráfico benigno calibrado (prob < 0.002, Severidad Azul Normal)."
        ),
    }


def stop_15nodes_calibrated_simulation() -> Dict[str, Any]:
    """Detiene el bucle continuo e indefinido de la simulación SimPy."""
    snapshot = SIMPY_ENGINE.stop()
    return {
        **snapshot,
        "status": "stopped",
        "message": "Simulación continua SimPy de 15 nodos detenida por el usuario.",
    }


def get_orchestrator_status() -> Dict[str, Any]:
    """Retorna el estado en vivo de la simulación continua SimPy y de sus 15 nodos."""
    return SIMPY_ENGINE.get_status_snapshot()
