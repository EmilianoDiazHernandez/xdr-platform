#!/usr/bin/env python3
"""
correlator.py — Motor de correlación independiente y explicable entre Zeek y Sysmon.

Este módulo realiza la correlación offline entre flujos de red de Zeek y eventos
de Sysmon normalizados, cumpliendo con las siguientes garantías:
  1. Separación estricta de procedencia: 'LIVE_ZEEK', 'REFERENCE_SYSMON', 'LIVE_SYSMON'.
  2. Detección y rechazo de eventos no contemporáneos (e.g. 2022 vs 2026).
  3. Correlación explicable basada en 5-tupla, ventana temporal y protocolo.
  4. Gestión de estados inequívocos: 'MATCHED', 'AMBIGUOUS_MATCH', 'UNMATCHED', 'NON_CONTEMPORANEOUS_REJECTED'.
  5. Prohibición de coincidencias forzadas o puntuaciones opacas.
  6. Determinismo e invariancia de orden de entrada.
"""

import os
import sys
import json
import math
import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple


# Etiquetas de procedencia válidas
PROVENANCE_LIVE_ZEEK = "LIVE_ZEEK"
PROVENANCE_REFERENCE_ZEEK = "REFERENCE_ZEEK"
PROVENANCE_REFERENCE_SYSMON = "REFERENCE_SYSMON"
PROVENANCE_LIVE_SYSMON = "LIVE_SYSMON"

# Estados de correlación
STATUS_MATCHED = "MATCHED"
STATUS_AMBIGUOUS_MATCH = "AMBIGUOUS_MATCH"
STATUS_UNMATCHED = "UNMATCHED"
STATUS_NON_CONTEMPORANEOUS_REJECTED = "NON_CONTEMPORANEOUS_REJECTED"

# Categorías de correlación
CATEGORY_LIVE_INCIDENT = "CONTEMPORANEOUS_LIVE_INCIDENT"
CATEGORY_HISTORICAL_REFERENCE = "CONTEMPORANEOUS_HISTORICAL_REFERENCE"
CATEGORY_METHODOLOGICAL_BENCHMARK = "NON_CONTEMPORANEOUS_METHODOLOGICAL_BENCHMARK"
CATEGORY_INCOMPATIBLE = "INCOMPATIBLE_EPOCHS_REJECTED"


class CorrelatorSecurityError(Exception):
    """Excepción para violaciones de aislamiento o rutas prohibidas."""
    pass


class ExplainableCorrelator:
    """Motor de correlación explicable para telemetría de red y endpoint."""

    def __init__(
        self,
        time_window_seconds: float = 2.0,
        allow_methodological_benchmark: bool = False,
        max_epoch_skew_seconds: float = 86400.0  # 1 día de diferencia máxima para contemporaneidad
    ):
        self.time_window_seconds = float(time_window_seconds)
        self.allow_methodological_benchmark = bool(allow_methodological_benchmark)
        self.max_epoch_skew_seconds = float(max_epoch_skew_seconds)

    @staticmethod
    def _safe_float(val: Any) -> Optional[float]:
        """Convierte timestamps a float verificando que no sean NaN ni Inf."""
        if val is None:
            return None
        try:
            f = float(val)
            if math.isnan(f) or math.isinf(f):
                return None
            return f
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _safe_int(val: Any) -> Optional[int]:
        """Convierte valores de puerto o IDs a entero de forma segura."""
        if val is None:
            return None
        try:
            return int(val)
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _normalize_proto(proto: Any) -> Optional[str]:
        """Normaliza el nombre del protocolo a minúsculas."""
        if proto is None:
            return None
        return str(proto).strip().lower()

    def evaluate_temporal_relationship(
        self,
        zeek_ts: Optional[float],
        sysmon_ts: Optional[float],
        zeek_prov: str,
        sysmon_prov: str
    ) -> Tuple[bool, str, Optional[float], List[str]]:
        """
        Evalúa si dos eventos son temporalmente comparables y determina su categoría de procedencia.
        Retorna (is_comparable, category, delta_t, limitations).
        """
        limitations = []

        if zeek_ts is None or sysmon_ts is None:
            return False, "INVALID_TIMESTAMP", None, ["Falta timestamp válido en una o ambas fuentes."]

        delta_t = round(sysmon_ts - zeek_ts, 6)
        abs_delta = abs(delta_t)

        # Caso 1: Mezcla de fuentes no contemporáneas (e.g. Zeek en vivo y Sysmon histórico)
        is_mixed_provenance = (
            (zeek_prov in (PROVENANCE_LIVE_ZEEK,) and sysmon_prov in (PROVENANCE_REFERENCE_SYSMON,)) or
            (abs_delta > self.max_epoch_skew_seconds)
        )

        if is_mixed_provenance:
            if not self.allow_methodological_benchmark:
                return (
                    False,
                    CATEGORY_INCOMPATIBLE,
                    delta_t,
                    [
                        f"Disparidad de épocas incompatible (|delta_t| = {abs_delta} s > {self.max_epoch_skew_seconds} s). "
                        f"No se permite correlacionar {zeek_prov} con {sysmon_prov} como evidencia real."
                    ]
                )
            else:
                limitations.append(
                    "ADVERTENCIA METODOLÓGICA: Esta correlación corresponde a un benchmark de calibración offline. "
                    "Las fuentes pertenecen a periodos temporales distintos y NO constituyen una correlación de incidente real."
                )
                return True, CATEGORY_METHODOLOGICAL_BENCHMARK, delta_t, limitations

        # Caso 2: Fuentes contemporáneas en vivo
        if zeek_prov == PROVENANCE_LIVE_ZEEK and sysmon_prov == PROVENANCE_LIVE_SYSMON:
            return True, CATEGORY_LIVE_INCIDENT, delta_t, limitations

        # Caso 3: Fuentes contemporáneas de referencia
        return True, CATEGORY_HISTORICAL_REFERENCE, delta_t, limitations

    def match_event_pair(
        self,
        zeek_event: Dict[str, Any],
        sysmon_event: Dict[str, Any]
    ) -> Tuple[bool, List[str], List[str]]:
        """
        Compara un registro Zeek con un evento Sysmon según la 5-tupla y protocolo.
        Retorna (is_match, matched_rules, mismatch_reasons).
        """
        matched_rules = []
        mismatch_reasons = []

        # 1. Dirección IP Origen
        z_orig_h = zeek_event.get("id.orig_h")
        s_src_ip = sysmon_event.get("source_ip")
        if not z_orig_h or not s_src_ip:
            mismatch_reasons.append("IP_ORIGEN_AUSENTE")
        elif str(z_orig_h).strip() == str(s_src_ip).strip():
            matched_rules.append("SOURCE_IP_MATCH")
        else:
            mismatch_reasons.append(f"SOURCE_IP_MISMATCH ({z_orig_h} != {s_src_ip})")

        # 2. Puerto Origen
        z_orig_p = self._safe_int(zeek_event.get("id.orig_p"))
        s_src_p = self._safe_int(sysmon_event.get("source_port"))
        if z_orig_p is None or s_src_p is None:
            mismatch_reasons.append("PUERTO_ORIGEN_AUSENTE")
        elif z_orig_p == s_src_p:
            matched_rules.append("SOURCE_PORT_MATCH")
        else:
            mismatch_reasons.append(f"SOURCE_PORT_MISMATCH ({z_orig_p} != {s_src_p})")

        # 3. Dirección IP Destino
        z_resp_h = zeek_event.get("id.resp_h")
        s_dst_ip = sysmon_event.get("destination_ip")
        if not z_resp_h or not s_dst_ip:
            mismatch_reasons.append("IP_DESTINO_AUSENTE")
        elif str(z_resp_h).strip() == str(s_dst_ip).strip():
            matched_rules.append("DESTINATION_IP_MATCH")
        else:
            mismatch_reasons.append(f"DESTINATION_IP_MISMATCH ({z_resp_h} != {s_dst_ip})")

        # 4. Puerto Destino
        z_resp_p = self._safe_int(zeek_event.get("id.resp_p"))
        s_dst_p = self._safe_int(sysmon_event.get("destination_port"))
        if z_resp_p is None or s_dst_p is None:
            mismatch_reasons.append("PUERTO_DESTINO_AUSENTE")
        elif z_resp_p == s_dst_p:
            matched_rules.append("DESTINATION_PORT_MATCH")
        else:
            mismatch_reasons.append(f"DESTINATION_PORT_MISMATCH ({z_resp_p} != {s_dst_p})")

        # 5. Protocolo L4
        z_proto = self._normalize_proto(zeek_event.get("proto"))
        s_proto = self._normalize_proto(sysmon_event.get("protocol"))
        if not z_proto or not s_proto:
            mismatch_reasons.append("PROTOCOLO_AUSENTE")
        elif z_proto == s_proto:
            matched_rules.append("PROTOCOL_MATCH")
        else:
            mismatch_reasons.append(f"PROTOCOL_MISMATCH ({z_proto} != {s_proto})")

        # Todas las 5 reglas deben ser satisfechas sin discrepancias
        is_5tuple_match = len(matched_rules) == 5 and len(mismatch_reasons) == 0
        return is_5tuple_match, matched_rules, mismatch_reasons

    def correlate(
        self,
        zeek_events: List[Dict[str, Any]],
        sysmon_events: List[Dict[str, Any]],
        fixed_execution_timestamp: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Ejecuta la correlación independiente y explicable entre los eventos provistos.
        Es estrictamente determinista e independiente del orden de entrada de las listas.
        """
        # Ordenación canónica para garantizar reproducibilidad e invariancia de orden
        sorted_zeek = sorted(
            zeek_events,
            key=lambda x: (self._safe_float(x.get("ts")) or 0.0, str(x.get("uid", "")))
        )
        sorted_sysmon = sorted(
            sysmon_events,
            key=lambda x: (
                self._safe_float(x.get("time_epoch")) or 0.0,
                self._safe_int(x.get("event_record_id")) or 0
            )
        )

        results = []
        counters = {
            "total_zeek_events": len(sorted_zeek),
            "total_sysmon_events": len(sorted_sysmon),
            "matched": 0,
            "ambiguous_match": 0,
            "unmatched": 0,
            "non_contemporaneous_rejected": 0
        }

        # Filtrar solo eventos Sysmon con potencial de red (EventID 3 o que contengan 5-tupla)
        network_sysmon = [
            s for s in sorted_sysmon
            if s.get("event_id") == 3 or (s.get("source_ip") and s.get("destination_ip"))
        ]

        for z in sorted_zeek:
            z_uid = z.get("uid", "UNKNOWN_UID")
            z_ts = self._safe_float(z.get("ts"))
            z_prov = z.get("provenance", PROVENANCE_LIVE_ZEEK)

            if z_ts is None:
                counters["unmatched"] += 1
                results.append({
                    "zeek_uid": z_uid,
                    "status": STATUS_UNMATCHED,
                    "correlation_category": "NONE",
                    "zeek_provenance": z_prov,
                    "rejection_reasons": ["TIMESTAMP_ZEEK_INVALIDO_O_AUSENTE"],
                    "matched_sysmon_events": [],
                    "limitations": ["El registro Zeek carece de timestamp numérico válido."]
                })
                continue

            candidates = []
            non_contemporaneous_conflicts = []

            for s in network_sysmon:
                s_rec_id = s.get("event_record_id", "UNKNOWN_RECORD_ID")
                s_ts = self._safe_float(s.get("time_epoch"))
                s_prov = s.get("provenance", PROVENANCE_REFERENCE_SYSMON)

                # 1. Evaluación de contemporaneidad temporal
                is_comp, category, delta_t, time_limits = self.evaluate_temporal_relationship(
                    z_ts, s_ts, z_prov, s_prov
                )

                if not is_comp:
                    if category == CATEGORY_INCOMPATIBLE:
                        non_contemporaneous_conflicts.append({
                            "sysmon_record_id": s_rec_id,
                            "reasons": time_limits
                        })
                    continue

                # 2. Evaluación de ventana temporal (|delta_t| <= window)
                if abs(delta_t) > self.time_window_seconds:
                    continue

                # 3. Evaluación de 5-tupla y protocolo
                is_match, matched_rules, mismatch_reasons = self.match_event_pair(z, s)
                if is_match:
                    candidates.append({
                        "sysmon_event": s,
                        "category": category,
                        "delta_t": delta_t,
                        "matched_rules": matched_rules,
                        "limitations": time_limits
                    })

            # Clasificación explicable del flujo Zeek
            if non_contemporaneous_conflicts and not candidates and not self.allow_methodological_benchmark:
                status = STATUS_NON_CONTEMPORANEOUS_REJECTED
                counters["non_contemporaneous_rejected"] += 1
                record_entry = {
                    "zeek_uid": z_uid,
                    "status": status,
                    "correlation_category": CATEGORY_INCOMPATIBLE,
                    "zeek_provenance": z_prov,
                    "rejection_reasons": [
                        f"Rechazado por disparidad de épocas con {len(non_contemporaneous_conflicts)} eventos candidatos."
                    ],
                    "matched_sysmon_events": [],
                    "limitations": [
                        "Los eventos pertenecen a épocas temporales incompatibles y no se permite correlación forzada."
                    ]
                }
            elif len(candidates) == 1:
                status = STATUS_MATCHED
                counters["matched"] += 1
                cand = candidates[0]
                s_ev = cand["sysmon_event"]
                record_entry = {
                    "zeek_uid": z_uid,
                    "status": status,
                    "correlation_category": cand["category"],
                    "zeek_provenance": z_prov,
                    "sysmon_provenance": s_ev.get("provenance"),
                    "matched_rules": cand["matched_rules"] + ["TIME_WINDOW_COMPLIANT"],
                    "time_delta_seconds": cand["delta_t"],
                    "zeek_5tuple": {
                        "orig_h": z.get("id.orig_h"),
                        "orig_p": self._safe_int(z.get("id.orig_p")),
                        "resp_h": z.get("id.resp_h"),
                        "resp_p": self._safe_int(z.get("id.resp_p")),
                        "proto": self._normalize_proto(z.get("proto"))
                    },
                    "sysmon_5tuple": {
                        "src_ip": s_ev.get("source_ip"),
                        "src_port": self._safe_int(s_ev.get("source_port")),
                        "dst_ip": s_ev.get("destination_ip"),
                        "dst_port": self._safe_int(s_ev.get("destination_port")),
                        "protocol": self._normalize_proto(s_ev.get("protocol"))
                    },
                    "sysmon_process_context": {
                        "event_record_id": s_ev.get("event_record_id"),
                        "process_guid": s_ev.get("process_guid"),
                        "process_id": s_ev.get("process_id"),
                        "image": s_ev.get("image"),
                        "command_line": s_ev.get("command_line"),
                        "computer": s_ev.get("computer")
                    },
                    "limitations": cand["limitations"] + [
                        "ProcessGuid y ProcessId provienen exclusivamente de Sysmon; Zeek no posee identificador de proceso nativo.",
                        "La coincidencia de 5-tupla y ventana temporal demuestra compatibilidad de evidencia en la capa de transporte, no prueba de identidad irrefutable del proceso."
                    ]
                }
            elif len(candidates) > 1:
                status = STATUS_AMBIGUOUS_MATCH
                counters["ambiguous_match"] += 1
                sorted_candidate_ids = sorted([
                    c["sysmon_event"].get("event_record_id") for c in candidates
                    if c["sysmon_event"].get("event_record_id") is not None
                ])
                record_entry = {
                    "zeek_uid": z_uid,
                    "status": status,
                    "correlation_category": candidates[0]["category"],
                    "zeek_provenance": z_prov,
                    "candidate_count": len(candidates),
                    "ambiguity_reasons": [
                        f"Se identificaron {len(candidates)} candidatos Sysmon válidos en la ventana temporal "
                        f"(+/- {self.time_window_seconds} s) con idéntica 5-tupla. No se fuerza selección arbitraria."
                    ],
                    "candidate_sysmon_record_ids": sorted_candidate_ids,
                    "limitations": [
                        "Colisión de 5-tupla en ventana corta: requiere enriquecimiento adicional para desambiguar."
                    ]
                }
            else:
                status = STATUS_UNMATCHED
                counters["unmatched"] += 1
                record_entry = {
                    "zeek_uid": z_uid,
                    "status": status,
                    "correlation_category": "NONE",
                    "zeek_provenance": z_prov,
                    "rejection_reasons": [
                        "Ningún evento Sysmon satisfizo simultáneamente la 5-tupla y la ventana temporal."
                    ],
                    "matched_sysmon_events": [],
                    "limitations": [
                        "Ausencia de evidencia en Sysmon para el flujo registrado por Zeek."
                    ]
                }

            results.append(record_entry)

        report = {
            "metadata": {
                "correlator_name": "ExplainableCorrelator",
                "version": "1.0.0",
                "executed_at": fixed_execution_timestamp or datetime.now(timezone.utc).isoformat(),
                "configuration": {
                    "time_window_seconds": self.time_window_seconds,
                    "allow_methodological_benchmark": self.allow_methodological_benchmark,
                    "max_epoch_skew_seconds": self.max_epoch_skew_seconds
                }
            },
            "summary_counters": counters,
            "correlations": results
        }
        return report

    def save_correlation_report(self, report: Dict[str, Any], output_path: str) -> str:
        """Guarda el informe en disco asegurando que permanezca en validation_infrastructure/runs/."""
        out_p = Path(output_path).resolve()
        norm_dir = os.path.normpath(str(out_p.parent)).lower()

        if "validation_infrastructure" not in norm_dir or "runs" not in norm_dir:
            raise CorrelatorSecurityError(
                f"Violación de aislamiento: La ruta de salida '{output_path}' no reside dentro "
                "de 'emulation/validation_infrastructure/runs/'."
            )

        out_p.parent.mkdir(parents=True, exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        return str(out_p)
