#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scenario_integrator.py — Integrador Offline del Escenario Corporativo.
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 3)

Este componente orquesta el flujo completo de simulación en modo offline:
  1. Configura el escenario estocástico reproducible mediante semilla configurable.
  2. Genera y valida el plan determinista usando CorporateSimulationPlanner.
  3. Ejecuta las acciones a través de NetworkActionWorker usando exclusivamente transportes simulados (mocks).
  4. Recopila registros de ejecución, errores y métricas de rendimiento.
  5. Desacopla la identidad declarada (Capa 7) de la identidad observable pasivamente por Zeek (Capa 3/4).
  6. Calcula un hash de reproducibilidad determinista excluyendo marcas de tiempo de pared.
  7. Genera un informe estructurado con detalle por protocolo, estado y limitaciones de simulación.
  8. CERO emisión de paquetes reales, cero sockets abiertos y cero llamadas a la plataforma XDR.
"""

from __future__ import annotations

import os
import json
import time
import hashlib
from pathlib import Path
from dataclasses import asdict
from typing import Dict, List, Any, Optional, Tuple, Set

try:
    from .simpy_planner import (
        ActionState,
        PlannedAction,
        SimulationConfig,
        SimulationManifest,
        CorporateSimulationPlanner,
        SimulationConfigurationError,
    )
    from .network_action_worker import (
        NetworkActionWorker,
        AllowedTargetProfile,
        ExecutionRecord,
        HTTPTransport,
        SMTPTransport,
        DNSTransport,
        TCPTransport,
        DEFAULT_ALLOWED_PROFILES,
        WorkerSecurityError,
    )
except ImportError:
    from simulation.simpy_planner import (
        ActionState,
        PlannedAction,
        SimulationConfig,
        SimulationManifest,
        CorporateSimulationPlanner,
        SimulationConfigurationError,
    )
    from simulation.network_action_worker import (
        NetworkActionWorker,
        AllowedTargetProfile,
        ExecutionRecord,
        HTTPTransport,
        SMTPTransport,
        DNSTransport,
        TCPTransport,
        DEFAULT_ALLOWED_PROFILES,
        WorkerSecurityError,
    )


# =============================================================================
# TRANSPORTES SIMULADOS POR DEFECTO (OFFLINE / ZERO NETWORK)
# =============================================================================

class SimulatedHTTPTransport(HTTPTransport):
    """Transporte HTTP puramente simulado en memoria sin abrir sockets."""
    def __init__(self, status: int = 200, body: bytes = b"<html><body>Corporate Portal OK</body></html>"):
        self.status = status
        self.body = body
        self.call_history: List[Dict[str, Any]] = []

    def get(self, url: str, headers: Dict[str, str], timeout_s: float) -> Tuple[int, bytes, Dict[str, str]]:
        self.call_history.append({"url": url, "headers": headers, "timeout_s": timeout_s})
        resp_headers = {"Content-Type": "text/html; charset=utf-8", "Server": "SimulatedIntranet/1.0"}
        return self.status, self.body, resp_headers


class SimulatedSMTPTransport(SMTPTransport):
    """Transporte SMTP puramente simulado en memoria sin abrir sockets."""
    def __init__(self, code: int = 250, response: str = "250 2.0.0 OK Message queued for simulated delivery"):
        self.code = code
        self.response = response
        self.call_history: List[Dict[str, Any]] = []

    def send_mail(
        self, host: str, port: int, sender: str, recipient: str,
        headers: Dict[str, str], body: str, timeout_s: float
    ) -> Tuple[int, str]:
        self.call_history.append({
            "host": host, "port": port, "sender": sender,
            "recipient": recipient, "headers": headers, "timeout_s": timeout_s
        })
        return self.code, self.response


class SimulatedDNSTransport(DNSTransport):
    """Transporte DNS puramente simulado en memoria sin abrir sockets."""
    def __init__(self, rcode: int = 0):
        self.rcode = rcode
        self.call_history: List[Dict[str, Any]] = []

    def query_a(self, server_ip: str, port: int, query_name: str, timeout_s: float) -> Tuple[int, bytes]:
        self.call_history.append({
            "server_ip": server_ip, "port": port, "query_name": query_name, "timeout_s": timeout_s
        })
        # Payload sintético simulando respuesta A (RFC 1035: 172.16.0.10)
        simulated_answer = b"\x00\x00\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        return self.rcode, simulated_answer


class SimulatedTCPTransport(TCPTransport):
    """Transporte TCP de sondeo puramente simulado en memoria sin abrir sockets."""
    def __init__(self, connected: bool = True, banner: bytes = b"N"):
        self.connected = connected
        self.banner = banner
        self.call_history: List[Dict[str, Any]] = []

    def probe_connection(self, host: str, port: int, timeout_s: float) -> Tuple[bool, Optional[bytes]]:
        self.call_history.append({"host": host, "port": port, "timeout_s": timeout_s})
        return self.connected, self.banner


# =============================================================================
# CONSTRUCTORES DE ESCENARIOS DE REFERENCIA (PEQUEÑO Y 22 ENTIDADES)
# =============================================================================

def get_minimal_scenario_config(seed: int = 42, horizon_s: float = 30.0) -> SimulationConfig:
    """Construye un escenario mínimo de prueba para verificación rápida y determinista."""
    actors = [
        {
            "actor_id": "WS-VENTAS-01",
            "logical_actor": "VENTAS-PC",
            "source_ip": "10.20.30.101",
            "allowed_protocols": ["http"]
        },
        {
            "actor_id": "WS-FINANZAS-01",
            "logical_actor": "FINANZAS-PC",
            "source_ip": "10.20.30.103",
            "allowed_protocols": ["http", "tcp_db"]
        },
        {
            "actor_id": "WS-RRHH-01",
            "logical_actor": "RRHH-PC",
            "source_ip": "10.20.30.104",
            "allowed_protocols": ["smtp"]
        },
        {
            "actor_id": "WS-TI-ADMIN",
            "logical_actor": "TI-PC",
            "source_ip": "10.20.30.105",
            "allowed_protocols": ["dns"]
        }
    ]
    return SimulationConfig(
        seed=seed,
        time_horizon_s=horizon_s,
        deterministic_ids=True,
        actors=actors,
        activity_rate_lambda=0.2,
        think_time_mu=1.0,
        think_time_sigma=0.3,
        min_pause_s=0.5,
        max_pause_s=10.0
    )


def get_22_entity_scenario_config(seed: int = 42, horizon_s: float = 60.0) -> SimulationConfig:
    """
    Construye la configuración del escenario corporativo de 22 entidades lógicas identificables.
    
    ACLARACIÓN ARQUITECTÓNICA:
      Este modelo representa 22 entidades lógicas identificables en la simulación:
      - 11 actores generadores de actividad (ejecutados concurrentemente sobre 4 estaciones
        físicas LAN, 1 cliente WAN y el ISP).
      - 11 nodos de red e infraestructura pasiva/servidores (router core, switches L2/L3,
        servidores Web, Mail, DNS, DB Prod, DB Analytics y DNS root mock).
      NO se afirma ni se asume que existan 22 hosts físicos o contenedores independientes.
    """
    actors = [
        # Subred LAN: xdr-legit-pc-ventas (10.20.30.101)
        {"actor_id": "WS-VENTAS-01", "logical_actor": "VENTAS-PC-01", "source_ip": "10.20.30.101", "allowed_protocols": ["http"]},
        {"actor_id": "WS-VENTAS-02", "logical_actor": "VENTAS-PC-02", "source_ip": "10.20.30.101", "allowed_protocols": ["http"]},
        {"actor_id": "WS-MKT-01", "logical_actor": "MARKETING-PC", "source_ip": "10.20.30.101", "allowed_protocols": ["http", "smtp"]},
        
        # Subred LAN: xdr-legit-pc-finanzas (10.20.30.103)
        {"actor_id": "WS-FINANZAS-01", "logical_actor": "FINANZAS-PC-01", "source_ip": "10.20.30.103", "allowed_protocols": ["http", "tcp_db"]},
        {"actor_id": "WS-FINANZAS-02", "logical_actor": "FINANZAS-PC-02", "source_ip": "10.20.30.103", "allowed_protocols": ["http", "tcp_db"]},

        # Subred LAN: xdr-legit-pc-rrhh (10.20.30.104)
        {"actor_id": "WS-RRHH-01", "logical_actor": "RRHH-PC", "source_ip": "10.20.30.104", "allowed_protocols": ["smtp", "http"]},

        # Subred LAN: xdr-legit-pc-ti (10.20.30.105)
        {"actor_id": "WS-TI-ADMIN", "logical_actor": "TI-ADMIN-PC", "source_ip": "10.20.30.105", "allowed_protocols": ["http", "dns", "tcp_db"]},
        {"actor_id": "WS-OPS-01", "logical_actor": "OPERACIONES-PC", "source_ip": "10.20.30.105", "allowed_protocols": ["http", "dns"]},

        # Subred WAN: xdr-legit-partner-ext (185.15.2.2)
        {"actor_id": "EXT-PARTNER-01", "logical_actor": "PARTNER-EXT", "source_ip": "185.15.2.2", "allowed_protocols": ["http"]},
        {"actor_id": "EXT-CLIENT-WEB", "logical_actor": "EXT-CLIENT-WEB", "source_ip": "185.15.2.2", "allowed_protocols": ["http"]},

        # Borde WAN: Router ISP (185.15.2.3)
        {"actor_id": "RTR-WAN-ISP", "logical_actor": "ROUTER-ISP-WAN", "source_ip": "185.15.2.3", "allowed_protocols": ["http"]},
    ]

    return SimulationConfig(
        seed=seed,
        time_horizon_s=horizon_s,
        deterministic_ids=True,
        actors=actors,
        activity_rate_lambda=0.15,
        think_time_mu=1.0,
        think_time_sigma=0.4,
        min_pause_s=0.5,
        max_pause_s=15.0
    )


# =============================================================================
# INTEGRADOR Y ORQUESTADOR OFFLINE
# =============================================================================

class ScenarioIntegrator:
    """
    Orquestador offline para planificación, ejecución simulada, trazabilidad y reporte
    del escenario de validación corporativa.
    """
    def __init__(
        self,
        config: SimulationConfig,
        http_transport: Optional[HTTPTransport] = None,
        smtp_transport: Optional[SMTPTransport] = None,
        dns_transport: Optional[DNSTransport] = None,
        tcp_transport: Optional[TCPTransport] = None,
        output_base_dir: Optional[Path] = None,
        save_artifacts: bool = False,
        calibrated_params: Optional[Any] = None,
    ):
        config.validate()
        self.config = config
        self.save_artifacts = save_artifacts
        self.calibrated_params = calibrated_params

        # Directorio seguro de artefactos dentro de validation_infrastructure/runs/
        if output_base_dir is not None:
            self.output_base_dir = Path(output_base_dir)
        else:
            self.output_base_dir = Path(__file__).resolve().parent.parent / "runs"

        # Transportes simulados por defecto (garantiza cero red)
        self.http_transport = http_transport or SimulatedHTTPTransport()
        self.smtp_transport = smtp_transport or SimulatedSMTPTransport()
        self.dns_transport = dns_transport or SimulatedDNSTransport()
        self.tcp_transport = tcp_transport or SimulatedTCPTransport()

        # Componentes desacoplados
        self.planner = CorporateSimulationPlanner(self.config, calibrated_params=self.calibrated_params)
        self.worker = NetworkActionWorker(
            allowed_profiles=DEFAULT_ALLOWED_PROFILES,
            http_transport=self.http_transport,
            smtp_transport=self.smtp_transport,
            dns_transport=self.dns_transport,
            tcp_transport=self.tcp_transport,
            default_timeout_s=1.0
        )

    def plan_and_validate(self) -> SimulationManifest:
        """Genera el plan temporal y valida su integridad y unicidad estructural."""
        manifest = self.planner.generate_plan()

        # Validación 1: Unicidad estricta de action_id
        action_ids = [a.action_id for a in manifest.planned_actions]
        if len(action_ids) != len(set(action_ids)):
            raise ValueError(f"Plan inconsistente: existen action_id duplicados en el run '{manifest.run_id}'.")

        # Validación 2: Monotonicidad temporal estricta
        prev_t = 0.0
        for act in manifest.planned_actions:
            if act.virtual_time_s < prev_t:
                raise ValueError(f"Violación de monotonicidad temporal en acción '{act.action_id}'.")
            if act.virtual_time_s > manifest.time_horizon_s:
                raise ValueError(f"Acción '{act.action_id}' excede el horizonte temporal ({manifest.time_horizon_s}s).")
            prev_t = act.virtual_time_s

        # Validación 3: Referencias de destinos contra allowlist
        for act in manifest.planned_actions:
            if act.target_id not in DEFAULT_ALLOWED_PROFILES:
                raise ValueError(f"Acción '{act.action_id}' referencia un destino desconocido: '{act.target_id}'.")

        return manifest

    def run_offline(self) -> Dict[str, Any]:
        """
        Ejecuta el ciclo de vida completo de la simulación offline:
          Planificación -> Despacho a Worker simulado -> Recolección -> Informe estructurado.
        """
        t_proc_start = time.perf_counter()

        # 1. Planificación e integridad
        manifest = self.plan_and_validate()

        # 2. Despacho y ejecución simulada
        records = self.worker.execute_plan(manifest)

        t_proc_end = time.perf_counter()
        proc_duration_ms = round((t_proc_end - t_proc_start) * 1000, 3)

        # 3. Métricas y estadísticas por protocolo
        stats_by_protocol: Dict[str, Dict[str, int]] = {}
        for r in records:
            proto = r.protocol
            if proto not in stats_by_protocol:
                stats_by_protocol[proto] = {"COMPLETED": 0, "FAILED": 0, "SKIPPED": 0, "REJECTED_VALIDATION": 0}
            
            stats_by_protocol[proto][r.final_state.value] = stats_by_protocol[proto].get(r.final_state.value, 0) + 1
            if r.final_state == ActionState.FAILED and r.error_message and "no autorizado" in r.error_message:
                stats_by_protocol[proto]["REJECTED_VALIDATION"] += 1

        completed_count = sum(1 for r in records if r.final_state == ActionState.COMPLETED)
        failed_count = sum(1 for r in records if r.final_state == ActionState.FAILED)
        skipped_count = sum(1 for r in records if r.final_state == ActionState.SKIPPED)
        validation_rejected_count = sum(
            1 for r in records if r.final_state == ActionState.FAILED and r.error_message and "no autorizado" in r.error_message
        )

        # 4. Desacoplamiento de Identidad y Observabilidad de Zeek
        zeek_observability_summary: List[Dict[str, Any]] = []
        seen_pairs: Set[Tuple[str, str]] = set()
        for r in records:
            pair = (r.actor_id, r.protocol)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                zeek_observability_summary.append({
                    "actor_id": r.actor_id,
                    "logical_actor": r.logical_actor,
                    "source_ip": r.source_ip,
                    "protocol": r.protocol,
                    "target_id": r.target_id,
                    "declared_identity": r.declared_identity,
                    "zeek_observable_identity": r.zeek_observable_identity
                })

        # 5. Construcción del informe estructurado
        report: Dict[str, Any] = {
            "orchestration_mode": "OFFLINE_SIMULATED",
            "run_id": manifest.run_id,
            "seed": manifest.seed,
            "deterministic_ids": manifest.deterministic_ids,
            "time_horizon_s": manifest.time_horizon_s,
            "actors_count": manifest.actors_count,
            "total_planned_actions": manifest.total_actions,
            "is_calibrated": manifest.is_calibrated,
            "is_anomaly_injected": manifest.is_anomaly_injected,
            "anomalies_count": manifest.anomalies_count,
            "calibrated_parameters": manifest.calibrated_parameters,
            "execution_summary": {
                "completed_actions": completed_count,
                "failed_actions": failed_count,
                "skipped_actions": skipped_count,
                "validation_rejected_actions": validation_rejected_count,
                "total_recorded_actions": len(records),
            },
            "protocol_results": stats_by_protocol,
            "temporal_metrics": {
                "virtual_time_horizon_s": manifest.time_horizon_s,
                "virtual_time_span_s": manifest.time_span_virtual_s,
                "process_duration_ms": proc_duration_ms,
                "simulated_vs_wall_clock": "Desacoplado: el tiempo virtual no generó demoras en el host.",
            },
            "identity_and_zeek_observability": zeek_observability_summary,
            "simulation_limitations": [
                "Los transportes son puramente simulados (mocks en memoria); NO se emitieron paquetes físicos.",
                "Zeek no fue ejecutado en vivo en esta etapa; la observabilidad describe el comportamiento esperado del sensor.",
                "En una red corporativa real con Docker, el tráfico intra-LAN (PC -> DB) conmutado en host no es visible por Zeek en router.",
                "Para DNS y TCP DB, Zeek solo registra la IP física de origen; los actores lógicos concurrentes son indistinguibles a nivel de red.",
                "Este informe NO constituye certificación de la plataforma XDR ni prueba de detección en vivo."
            ],
            "planned_actions": [a.to_dict() for a in manifest.planned_actions],
            "execution_records": [r.to_dict() for r in records],
        }

        # 6. Cálculo del hash de reproducibilidad determinista (sin marcas de pared)
        report["reproducibility_hash"] = self.calculate_reproducibility_hash(report)

        # 7. Persistencia opcional de artefactos de validación
        if self.save_artifacts:
            self._save_run_artifacts(report, manifest, records)

        return report

    @staticmethod
    def calculate_reproducibility_hash(report: Dict[str, Any]) -> str:
        """
        Calcula un hash SHA-256 determinista a partir de los datos invariables de la corrida.
        Excluye marcas de tiempo de pared (wall_start, wall_end, latency_ms, process_duration_ms)
        para garantizar reproducibilidad bit a bit ante la misma semilla.
        """
        deterministic_payload = {
            "run_id": report["run_id"],
            "seed": report["seed"],
            "time_horizon_s": report["time_horizon_s"],
            "actors_count": report["actors_count"],
            "total_planned_actions": report["total_planned_actions"],
            "execution_summary": report["execution_summary"],
            "protocol_results": report["protocol_results"],
            "actions": [
                {
                    "action_id": a["action_id"],
                    "virtual_time_s": a["virtual_time_s"],
                    "actor_id": a["actor_id"],
                    "logical_actor": a["logical_actor"],
                    "source_ip": a["source_ip"],
                    "target_id": a["target_id"],
                    "target_ip": a["target_ip"],
                    "protocol": a["protocol"],
                    "action_type": a["action_type"],
                    "final_state": a["final_state"],
                    "status_code": a["status_code"],
                    "error_message": a["error_message"],
                }
                for a in report.get("execution_records", [])
            ]
        }
        if report.get("is_anomaly_injected"):
            deterministic_payload["is_anomaly_injected"] = True
            deterministic_payload["anomalies_count"] = report.get("anomalies_count", 0)

        canonical_json = json.dumps(deterministic_payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def _save_run_artifacts(
        self,
        report: Dict[str, Any],
        manifest: SimulationManifest,
        records: List[ExecutionRecord]
    ) -> Path:
        """Guarda los artefactos JSON/JSONL exclusivamente dentro de validation_infrastructure/runs/<run_id>/."""
        run_dir = self.output_base_dir / manifest.run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        # 1. Informe consolidado
        report_path = run_dir / "simulation_report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        # 2. Manifiesto formal del plan
        manifest_path = run_dir / "simulation_manifest.json"
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest.to_dict(), f, indent=2, ensure_ascii=False)

        # 3. Log crudo de eventos (JSON Lines)
        records_path = run_dir / "execution_log.jsonl"
        with open(records_path, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")

        return run_dir
