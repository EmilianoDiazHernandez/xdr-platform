#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
profile_loader.py — Cargador desacoplado y validador estricto de perfiles de calibración.
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 5)

Este módulo carga perfiles JSON versionados generados en la Etapa 4, validando
exhaustivamente su estructura, coherencia de probabilidades, finitud de tasas y procedencia.
Garantiza:
  1. Falla cerrada (fail-closed): rechaza perfiles corruptos, incompletos o con tasas NaN/Inf/negativas.
  2. Preservación estricta de la distinción entre parámetros observados, derivados y manuales.
  3. Trazabilidad completa de versión y dataset de origen.
  4. Fallback determinista con valores por defecto documentados cuando no se inyecta un perfil.
  5. Cero carga de registros históricos como acciones de simulación (solo distribuciones).
"""

from __future__ import annotations

import os
import json
import math
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Optional, List, Union

from ..adapters.normalized_event import validate_safe_source_path
from .statistical_calibrator import CalibrationProfile


class ProfileValidationError(Exception):
    """Excepción para errores de esquema, probabilidades inconsistentes o tasas inválidas en perfiles."""
    pass


@dataclass
class CalibratedScenarioParameters:
    """Parámetros de escenario extraídos y validados a partir de perfiles de calibración."""
    profile_sources: Dict[str, str] = field(default_factory=dict)  # {"network": "PROF-IOT23-BENIGN-V2@2.0.0", ...}
    protocol_weights: Dict[str, float] = field(default_factory=dict)
    port_weights: Dict[str, float] = field(default_factory=dict)
    activity_rate_lambda: float = 0.2
    think_time_mu: float = 1.0
    think_time_sigma: float = 0.3
    min_pause_s: float = 0.5
    max_pause_s: float = 10.0
    is_calibrated: bool = False
    is_anomaly_injected: bool = False
    anomaly_spec: Optional[Dict[str, Any]] = None
    manual_parameter_justifications: Dict[str, str] = field(default_factory=dict)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ProfileLoader:
    """Cargador desacoplado para perfiles JSON de calibración estadística."""

    def __init__(self, profiles_dir: Optional[Union[str, Path]] = None):
        if profiles_dir is not None:
            self.profiles_dir = Path(profiles_dir).resolve()
        else:
            self.profiles_dir = Path(__file__).resolve().parent.parent / "profiles"

    def load_profile(self, filepath: Union[str, Path]) -> CalibrationProfile:
        """
        Carga y valida exhaustivamente un perfil de calibración JSON.
        Lanza ProfileValidationError si el perfil está incompleto o tiene valores incoherentes.
        """
        p = Path(filepath).resolve()
        validate_safe_source_path(p)

        if not p.is_file():
            raise FileNotFoundError(f"Archivo de perfil no encontrado: {filepath}")

        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as ex:
            raise ProfileValidationError(f"Error al decodificar JSON del perfil '{p.name}': {ex}")

        # 1. Validación de claves obligatorias de primer nivel
        required_keys = [
            "profile_id", "schema_version", "source_dataset", "profile_category",
            "data_quality", "directly_observed_parameters",
            "statistically_derived_parameters", "manually_selected_parameters"
        ]
        for key in required_keys:
            if key not in data:
                raise ProfileValidationError(f"Perfil '{p.name}' inválido: clave obligatoria ausente '{key}'.")

        # 2. Validación de versiones soportadas
        version = str(data["schema_version"])
        if version not in ("1.0.0", "2.0.0"):
            raise ProfileValidationError(f"Versión de esquema no soportada '{version}' en '{p.name}'.")

        # 3. Validación de data_quality
        quality = data["data_quality"]
        if not isinstance(quality, dict):
            raise ProfileValidationError(f"data_quality debe ser un diccionario en '{p.name}'.")

        total_proc = quality.get("total_records_processed", 0)
        retained = quality.get("records_retained", 0)
        if total_proc < 0 or retained < 0 or retained > total_proc:
            raise ProfileValidationError(
                f"Contadores inconsistentes en data_quality: total={total_proc}, retained={retained} en '{p.name}'."
            )

        # 4. Validación de finitud de tasas y métricas numéricas
        derived = data["statistically_derived_parameters"]
        if not isinstance(derived, dict):
            raise ProfileValidationError(f"statistically_derived_parameters debe ser un diccionario en '{p.name}'.")

        raw_lambda = derived.get("activity_rate_lambda_events_per_sec", 0.0)
        if raw_lambda is None or not isinstance(raw_lambda, (int, float)):
            raise ProfileValidationError(f"Tasa lambda no es numérica en '{p.name}'.")
        if math.isnan(raw_lambda) or math.isinf(raw_lambda) or raw_lambda < 0.0:
            raise ProfileValidationError(f"Tasa lambda inválida ({raw_lambda}) en '{p.name}'. Debe ser finita y >= 0.0.")

        time_span = derived.get("time_span_seconds", 0.0)
        if time_span is not None and (math.isnan(time_span) or math.isinf(time_span) or time_span < 0.0):
            raise ProfileValidationError(f"time_span_seconds inválido ({time_span}) en '{p.name}'.")

        # 5. Validación de coherencia en distribuciones probabilísticas observadas
        observed = data["directly_observed_parameters"]
        if not isinstance(observed, dict):
            raise ProfileValidationError(f"directly_observed_parameters debe ser un diccionario en '{p.name}'.")

        for dist_name in ["protocol_distribution", "top_ports_distribution", "connection_state_distribution"]:
            dist = observed.get(dist_name, {})
            if isinstance(dist, dict):
                for k, prob in dist.items():
                    if prob is None or not isinstance(prob, (int, float)) or math.isnan(prob) or math.isinf(prob):
                        raise ProfileValidationError(f"Valor no numérico en distribución '{dist_name}' clave '{k}'.")
                    if prob < 0.0 or prob > 1.05:  # Margen pequeño de redondeo
                        raise ProfileValidationError(f"Probabilidad fuera de rango [0, 1] ({prob}) en '{dist_name}' clave '{k}'.")

        return CalibrationProfile(
            profile_id=data["profile_id"],
            schema_version=data["schema_version"],
            created_at_utc=data.get("created_at_utc", ""),
            source_dataset=data["source_dataset"],
            source_file=data.get("source_file", ""),
            profile_category=data["profile_category"],
            filtering_criteria=data.get("filtering_criteria", {}),
            data_quality=quality,
            directly_observed_parameters=observed,
            statistically_derived_parameters=derived,
            manually_selected_parameters=data.get("manually_selected_parameters", {}),
            statistical_limitations=data.get("statistical_limitations", []),
        )

    def load_profile_by_name(self, filename: str) -> CalibrationProfile:
        """Carga un perfil buscando directamente en el directorio de perfiles."""
        target = self.profiles_dir / filename
        return self.load_profile(target)

    def build_calibrated_parameters(
        self,
        benign_network_profile: Optional[CalibrationProfile] = None,
        malicious_anomaly_profile: Optional[CalibrationProfile] = None,
        override_lambda: Optional[float] = None,
    ) -> CalibratedScenarioParameters:
        """
        Construye la especificación de parámetros calibrados combinando perfiles validados.
        Si no se suministra un perfil, proporciona un fallback con valores por defecto seguros.
        """
        # Fallback determinista por defecto
        if benign_network_profile is None:
            return CalibratedScenarioParameters(
                profile_sources={"network": "DEFAULT_UNPROFILED_FALLBACK"},
                protocol_weights={"http": 0.5, "tcp_db": 0.2, "smtp": 0.15, "dns": 0.15},
                port_weights={"80": 0.4, "443": 0.3, "53": 0.15, "5432": 0.15},
                activity_rate_lambda=0.2,
                think_time_mu=1.0,
                think_time_sigma=0.3,
                min_pause_s=0.5,
                max_pause_s=10.0,
                is_calibrated=False,
                manual_parameter_justifications={
                    "all": "Configuración estándar sintética por defecto sin calibración empírica."
                },
                limitations=["Parámetros puramente arbitrarios de fallback para pruebas unitarias."]
            )

        # Construcción basada en perfil benigno
        sources = {
            "network": f"{benign_network_profile.profile_id}@{benign_network_profile.schema_version} ({benign_network_profile.source_dataset})"
        }
        manual_justifications = {}
        limitations = list(benign_network_profile.statistical_limitations)

        # 1. Pesos de protocolos observados directamente
        proto_obs = benign_network_profile.directly_observed_parameters.get("protocol_distribution", {})
        # Adaptar protocolos a los que soporta la simulación corporativa (http, smtp, dns, tcp_db)
        protocol_weights: Dict[str, float] = {}
        if "tcp" in proto_obs:
            # TCP se reparte entre HTTP (80%) y TCP DB (20%)
            tcp_share = proto_obs["tcp"]
            protocol_weights["http"] = round(tcp_share * 0.75, 4)
            protocol_weights["tcp_db"] = round(tcp_share * 0.25, 4)
        if "udp" in proto_obs:
            # En IoT-23 UDP son principalmente DNS y NTP; mapeamos a DNS
            protocol_weights["dns"] = round(proto_obs["udp"] * 0.7, 4)
            protocol_weights["smtp"] = round(proto_obs["udp"] * 0.3, 4)

        # Normalizar pesos para sumar 1.0
        tot_w = sum(protocol_weights.values())
        if tot_w > 0:
            protocol_weights = {k: round(v / tot_w, 4) for k, v in protocol_weights.items()}
        else:
            protocol_weights = {"http": 0.5, "tcp_db": 0.2, "smtp": 0.15, "dns": 0.15}

        # 2. Puertos observados directamente
        ports_obs = benign_network_profile.directly_observed_parameters.get("top_ports_distribution", {})
        port_weights = dict(ports_obs) if ports_obs else {"80": 0.5, "443": 0.3, "53": 0.2}

        # 3. Tasa de actividad lambda
        derived = benign_network_profile.statistically_derived_parameters
        usable_lambda = derived.get("activity_rate_usable_for_generation", True)
        if usable_lambda and override_lambda is None:
            # En IoT-23 benign honeypot la tasa observada fue 0.0057 (un evento cada 174s)
            # Para una simulación interactiva acotada, si la tasa es menor a 0.05, documentamos aceleración controlada
            raw_rate = derived.get("activity_rate_lambda_events_per_sec", 0.15)
            if raw_rate > 0.0:
                act_lambda = min(max(raw_rate * 25.0, 0.1), 1.0)
                manual_justifications["activity_rate_lambda"] = (
                    f"Tasa empírica escalada para simulación interactiva en horizonte de 60s (base: {raw_rate:.6f} ev/s)."
                )
            else:
                act_lambda = 0.15
        else:
            act_lambda = override_lambda if override_lambda is not None else 0.15
            manual_justifications["activity_rate_lambda"] = "Tasa fijada manualmente por falta de aplicabilidad directa."

        # 4. Tiempos de pausa (think time)
        tt_dist = derived.get("think_time_distribution", {})
        if tt_dist.get("mean") is not None and derived.get("think_time_usable_for_generation", True):
            tt_mu = min(max(float(tt_dist["mean"]) / 60.0, 0.5), 3.0)  # Escalar a segundos interactivos
            tt_sigma = min(max(float(tt_dist.get("std_dev", 0.5)) / 60.0, 0.1), 1.5)
            manual_justifications["think_time"] = (
                f"Tiempos de reflexión derivados de think_time_distribution (media empírica: {tt_dist['mean']:.2f}s) escalados a rango interactivo."
            )
        else:
            tt_mu = 1.0
            tt_sigma = 0.3
            manual_justifications["think_time"] = "Tiempo de reflexión medio de 1.0s +/- 0.3s configurado manualmente."

        # 5. Inyección opcional de anomalía
        is_anomaly = False
        anomaly_spec = None
        if malicious_anomaly_profile is not None:
            is_anomaly = True
            sources["anomaly"] = f"{malicious_anomaly_profile.profile_id}@{malicious_anomaly_profile.schema_version} ({malicious_anomaly_profile.source_dataset})"
            limitations.extend(malicious_anomaly_profile.statistical_limitations)
            
            mal_ports = malicious_anomaly_profile.directly_observed_parameters.get("top_ports_distribution", {})
            mal_derived = malicious_anomaly_profile.statistically_derived_parameters
            anomaly_spec = {
                "anomaly_type": "SYN_PROBE_BURST",
                "source_profile": malicious_anomaly_profile.profile_id,
                "target_ports": list(mal_ports.keys())[:3] if mal_ports else ["23", "8080"],
                "burst_lambda": round(mal_derived.get("activity_rate_lambda_events_per_sec", 1.5), 2),
                "burst_interval_s": 0.2,  # Ráfagas rápidas cada 200ms
                "injected_burst_count": 6,  # 6 intentos por ráfaga
                "target_host": "10.20.30.200",  # DB interna o gateway corporativo
                "is_synthetic": True,
            }

        return CalibratedScenarioParameters(
            profile_sources=sources,
            protocol_weights=protocol_weights,
            port_weights=port_weights,
            activity_rate_lambda=round(act_lambda, 4),
            think_time_mu=round(tt_mu, 4),
            think_time_sigma=round(tt_sigma, 4),
            min_pause_s=0.5,
            max_pause_s=15.0,
            is_calibrated=True,
            is_anomaly_injected=is_anomaly,
            anomaly_spec=anomaly_spec,
            manual_parameter_justifications=manual_justifications,
            limitations=limitations,
        )
