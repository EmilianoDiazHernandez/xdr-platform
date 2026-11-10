#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
statistical_calibrator.py — Calibrador estadístico offline y generador de perfiles reutilizables.
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 4)

Este componente ingesta flujos de NormalizedEvent y calcula perfiles estadísticos
rigurosos para calibrar el planificador temporal (simpy_planner.py) y el orquestador
(scenario_integrator.py) con base en evidencia real.

Principios metodológicos obligatorios:
  1. Separación estricta entre tráfico benigno y malicioso: jamás mezcla ambos
     para derivar una supuesta línea base legítima.
  2. Procedencia y trazabilidad de cada métrica calculada.
  3. Distinción explícita en tres categorías:
     - Parámetros observados directamente (conteos, distribuciones de frecuencia).
     - Parámetros derivados estadísticamente (tasas lambda, medias, desviaciones con Welford).
     - Parámetros elegidos manualmente por falta de evidencia (con justificación documentada).
  4. Cero invención de datos numéricos o percentiles artificiales.
"""

from __future__ import annotations

import os
import json
import math
from pathlib import Path
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Iterator, Dict, Any, Optional, List, Set, Union
from collections import Counter

from ..adapters.normalized_event import NormalizedEvent, validate_safe_source_path


class IncrementalStats:
    """Acumulador estadístico numérico incremental en streaming (Algoritmo de Welford)."""
    def __init__(self):
        self.count: int = 0
        self.min_val: float = float("inf")
        self.max_val: float = float("-inf")
        self.sum_val: float = 0.0
        self._m2: float = 0.0

    def update(self, val: float):
        if val is None or math.isnan(val) or math.isinf(val):
            return
        self.count += 1
        self.sum_val += val
        if val < self.min_val:
            self.min_val = val
        if val > self.max_val:
            self.max_val = val
        # Algoritmo de Welford para varianza en un solo paso
        delta = val - (self.sum_val / self.count)
        self._m2 += delta * (val - ((self.sum_val - val) / (self.count - 1) if self.count > 1 else val))

    @property
    def mean(self) -> float:
        return round(self.sum_val / self.count, 6) if self.count > 0 else 0.0

    @property
    def variance(self) -> float:
        return round(self._m2 / self.count, 6) if self.count > 1 else 0.0

    @property
    def std_dev(self) -> float:
        return round(math.sqrt(max(0.0, self.variance)), 6) if self.count > 1 else 0.0

    def to_dict(self) -> Dict[str, Any]:
        if self.count == 0:
            return {"count": 0, "min": None, "max": None, "mean": None, "std_dev": None}
        return {
            "count": self.count,
            "min": round(self.min_val, 6),
            "max": round(self.max_val, 6),
            "mean": self.mean,
            "std_dev": self.std_dev,
        }


@dataclass
class CalibrationProfile:
    """Perfil de calibración reutilizable, versionado y documentado."""
    profile_id: str
    schema_version: str = "1.0.0"
    created_at_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source_dataset: str = "unknown"
    source_file: str = "unknown"
    profile_category: str = "network"            # "network", "endpoint", "email"
    filtering_criteria: Dict[str, Any] = field(default_factory=dict)
    data_quality: Dict[str, Any] = field(default_factory=dict)
    directly_observed_parameters: Dict[str, Any] = field(default_factory=dict)
    statistically_derived_parameters: Dict[str, Any] = field(default_factory=dict)
    manually_selected_parameters: Dict[str, Any] = field(default_factory=dict)
    statistical_limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def save_json(self, output_path: Union[str, Path]) -> Path:
        p = Path(output_path).resolve()
        # Verificar que no guarde en rutas protegidas
        validate_safe_source_path(p)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
        return p


class StatisticalCalibrator:
    """Calibrador estadístico que procesa eventos normalizados y emite perfiles."""

    def __init__(
        self,
        profile_id: str,
        source_dataset: str,
        source_file: str,
        profile_category: str = "network",
        label_filter: Optional[str] = None,
        manual_parameters: Optional[Dict[str, Any]] = None,
        sampling_bias_notes: Optional[List[str]] = None,
        schema_version: str = "2.0.0",
        sampling_scope_note: str = "FULL_FILE",
        think_time_usable_for_generation: bool = True,
        activity_rate_usable_for_generation: bool = True,
    ):
        self.profile_id = profile_id
        self.source_dataset = source_dataset
        self.source_file = source_file
        self.profile_category = profile_category
        self.label_filter = label_filter.lower() if label_filter else None
        self.manual_parameters = manual_parameters or {}
        self.sampling_bias_notes = sampling_bias_notes or []
        self.schema_version = schema_version
        self.sampling_scope_note = sampling_scope_note
        self.think_time_usable_for_generation = think_time_usable_for_generation
        self.activity_rate_usable_for_generation = activity_rate_usable_for_generation

        # Contadores de auditoría y calidad
        self.total_processed: int = 0
        self.records_retained: int = 0
        self.records_filtered_out: int = 0

        # Acumuladores de frecuencia
        self.protocol_counts = Counter()
        self.port_counts = Counter()
        self.conn_state_counts = Counter()
        self.event_id_counts = Counter()
        self.action_counts = Counter()
        self.label_counts = Counter()
        self.domain_counts = Counter()

        # Acumuladores numéricos
        self.duration_stats = IncrementalStats()
        self.bytes_stats = IncrementalStats()
        self.think_time_stats = IncrementalStats()

        # Rango temporal y cálculo de tasa lambda
        self.min_timestamp: Optional[float] = None
        self.max_timestamp: Optional[float] = None
        self.timestamps_valid_count: int = 0
        self.last_timestamp: Optional[float] = None

    def process_event(self, evt: NormalizedEvent):
        """Procesa un único evento normalizado."""
        self.total_processed += 1

        # 1. Filtrado riguroso por etiqueta para evitar mezclar benigno con malicioso
        if self.label_filter is not None:
            evt_label = (evt.label or "").lower()
            if evt_label != self.label_filter:
                self.records_filtered_out += 1
                return

        self.records_retained += 1

        # 2. Conteo de procedencia y etiquetas
        if evt.label:
            self.label_counts[evt.label] += 1
        else:
            self.label_counts["unlabeled"] += 1

        # 3. Categoría de red
        if evt.protocol:
            self.protocol_counts[evt.protocol] += 1

        if evt.destination_port is not None:
            self.port_counts[str(evt.destination_port)] += 1

        if evt.event_action:
            self.action_counts[evt.event_action] += 1

        # Estado de conexión si viene en raw_fields (Zeek)
        if "conn_state" in evt.raw_fields:
            state = evt.raw_fields["conn_state"]
            if state and state != "-":
                self.conn_state_counts[state] += 1

        # Duración si viene en raw_fields
        if "duration" in evt.raw_fields:
            raw_dur = evt.raw_fields["duration"]
            try:
                if raw_dur and raw_dur != "-":
                    self.duration_stats.update(float(raw_dur))
            except ValueError:
                pass
        elif "Flow Duration" in evt.raw_fields:
            raw_flow_dur = evt.raw_fields["Flow Duration"]
            try:
                if raw_flow_dur:
                    # En CICFlowMeter la duración está en microsegundos
                    self.duration_stats.update(float(raw_flow_dur) / 1_000_000.0)
            except ValueError:
                pass

        # Bytes transferidos si están disponibles
        if "orig_bytes" in evt.raw_fields and "resp_bytes" in evt.raw_fields:
            try:
                ob = float(evt.raw_fields["orig_bytes"]) if evt.raw_fields["orig_bytes"] != "-" else 0.0
                rb = float(evt.raw_fields["resp_bytes"]) if evt.raw_fields["resp_bytes"] != "-" else 0.0
                self.bytes_stats.update(ob + rb)
            except ValueError:
                pass

        # 4. Categoría de endpoint
        if evt.detailed_label and evt.detailed_label.startswith("EventID_"):
            try:
                eid = int(evt.detailed_label.split("_")[1])
                self.event_id_counts[str(eid)] += 1
            except (IndexError, ValueError):
                pass
        elif "EventID" in evt.raw_fields:
            self.event_id_counts[str(evt.raw_fields["EventID"])] += 1

        # 5. Categoría de correo
        if evt.event_category == "email" and "From" in evt.raw_fields:
            sender = evt.raw_fields.get("From") or ""
            if "@" in sender:
                domain = sender.split("@")[-1].replace(">", "").strip().lower()
                self.domain_counts[domain] += 1

        # 6. Dinámica temporal e inter-llegadas (think time)
        if evt.event_timestamp is not None:
            ts = evt.event_timestamp
            # Descartar fechas malformadas fuera de un rango histórico razonable (1990 a 2030)
            if 631152000.0 <= ts <= 1893456000.0:
                self.timestamps_valid_count += 1

                if self.min_timestamp is None or ts < self.min_timestamp:
                    self.min_timestamp = ts
                if self.max_timestamp is None or ts > self.max_timestamp:
                    self.max_timestamp = ts

                if self.last_timestamp is not None and ts >= self.last_timestamp:
                    inter_arrival = ts - self.last_timestamp
                    # Descartar deltas anómalos o superiores a 1 hora
                    if 0.0 <= inter_arrival <= 3600.0:
                        self.think_time_stats.update(inter_arrival)

                self.last_timestamp = ts

    def feed_events(self, events: Iterator[NormalizedEvent]):
        """Consume un iterador completo de eventos."""
        for evt in events:
            self.process_event(evt)

    def generate_profile(self) -> CalibrationProfile:
        """Calcula las distribuciones finales y retorna el perfil de calibración."""
        # 1. Proporciones de protocolos observadas directamente
        total_proto = sum(self.protocol_counts.values())
        proto_dist = {
            k: round(v / total_proto, 4) for k, v in self.protocol_counts.most_common(10)
        } if total_proto > 0 else {}

        # 2. Proporciones de puertos principales observadas directamente
        total_ports = sum(self.port_counts.values())
        port_dist = {
            k: round(v / total_ports, 4) for k, v in self.port_counts.most_common(10)
        } if total_ports > 0 else {}

        # 3. Proporciones de estados de conexión
        total_states = sum(self.conn_state_counts.values())
        state_dist = {
            k: round(v / total_states, 4) for k, v in self.conn_state_counts.most_common(10)
        } if total_states > 0 else {}

        # 4. Distribución de EventIDs de endpoint
        total_eids = sum(self.event_id_counts.values())
        eid_dist = {
            k: round(v / total_eids, 4) for k, v in self.event_id_counts.most_common(10)
        } if total_eids > 0 else {}

        # 5. Dominios principales de correo
        total_domains = sum(self.domain_counts.values())
        domain_dist = {
            k: round(v / total_domains, 4) for k, v in self.domain_counts.most_common(10)
        } if total_domains > 0 else {}

        # 6. Derivación estadística de tasa lambda
        time_span_s = 0.0
        derived_lambda = 0.0
        if self.min_timestamp is not None and self.max_timestamp is not None:
            time_span_s = max(0.0, self.max_timestamp - self.min_timestamp)
            if time_span_s > 0.0 and self.timestamps_valid_count > 1:
                derived_lambda = round(self.timestamps_valid_count / time_span_s, 6)

        # 7. Compilación de parámetros
        directly_observed = {
            "protocol_distribution": proto_dist,
            "top_ports_distribution": port_dist,
            "connection_state_distribution": state_dist,
            "endpoint_event_id_distribution": eid_dist,
            "email_domain_distribution": domain_dist,
            "label_counts": dict(self.label_counts),
        }

        statistically_derived = {
            "activity_rate_lambda_events_per_sec": derived_lambda,
            "activity_rate_usable_for_generation": self.activity_rate_usable_for_generation,
            "time_span_seconds": round(time_span_s, 3),
            "think_time_distribution": self.think_time_stats.to_dict(),
            "think_time_usable_for_generation": self.think_time_usable_for_generation,
            "duration_seconds_distribution": self.duration_stats.to_dict(),
            "total_bytes_distribution": self.bytes_stats.to_dict(),
        }

        # 8. Limitaciones metodológicas y sesgos
        limitations = list(self.sampling_bias_notes)
        if self.total_processed == 0:
            limitations.append("No se procesaron registros para este perfil.")
        if self.label_filter:
            limitations.append(f"Perfil filtrado estrictamente por etiqueta '{self.label_filter}' para evitar contaminación cruzada.")
        if derived_lambda == 0.0 and self.total_processed > 0:
            limitations.append("No fue posible derivar una tasa lambda continua debido a timestamps discretos idénticos o span nulo.")
        if not self.activity_rate_usable_for_generation:
            limitations.append("La tasa calculada refleja ráfagas de logging o agregación y NO es apta para generación directa de acciones de usuario.")
        if not self.think_time_usable_for_generation:
            limitations.append("Los intervalos temporales provienen de fuentes multi-emisor/dispares y NO representan tiempos de reflexión de un único actor.")

        quality = {
            "total_records_processed": self.total_processed,
            "records_retained": self.records_retained,
            "records_filtered_out": self.records_filtered_out,
            "sampling_scope": self.sampling_scope_note,
            "timestamps_valid_count": self.timestamps_valid_count,
            "min_timestamp_epoch": self.min_timestamp,
            "max_timestamp_epoch": self.max_timestamp,
        }

        return CalibrationProfile(
            profile_id=self.profile_id,
            schema_version=self.schema_version,
            source_dataset=self.source_dataset,
            source_file=self.source_file,
            profile_category=self.profile_category,
            filtering_criteria={"label_filter": self.label_filter},
            data_quality=quality,
            directly_observed_parameters=directly_observed,
            statistically_derived_parameters=statistically_derived,
            manually_selected_parameters=self.manual_parameters,
            statistical_limitations=limitations,
        )
