#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cicflowmeter_csv_adapter.py — Adaptador de ingesta offline para datasets CICFlowMeter (CSV).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 4)

Soporta:
  1. CIC-DDoS2019 (con 5-tupla, Timestamp y Flow Duration).
  2. CIC-IDS2017 MachineLearningCVE (con 5-tupla anonimizada/removida; campos faltantes mapeados a None).

Características:
  - Lectura incremental mediante streaming (csv.reader línea a línea).
  - Limpieza de espacios en blanco en cabeceras de columnas (ej. ' Destination Port' -> 'Destination Port').
  - Normalización al esquema canónico NormalizedEvent (categoría 'network').
  - Normalización de etiquetas (BENIGN -> 'benign', ataques -> 'malicious' con detailed_label específico).
  - Manejo fiel de ausencia de datos: NO inventa IPs ni timestamps si no existen en el dataset.
"""

from __future__ import annotations

import csv
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Iterator, Dict, Any, Optional, List, Union

from .normalized_event import NormalizedEvent, validate_safe_source_path


class CICFlowMeterCSVAdapter:
    """Adaptador de streaming offline para flujos CSV de CICFlowMeter."""

    def __init__(
        self,
        filepath: Union[str, Path],
        source_dataset: str = "CICFlowMeter-CSV",
        max_records: Optional[int] = None,
    ):
        self.filepath = validate_safe_source_path(filepath)
        self.filename = Path(self.filepath).name
        self.source_dataset = source_dataset
        self.max_records = max_records

        self.columns: List[str] = []
        self.col_index: Dict[str, int] = {}
        self.lines_read: int = 0
        self.records_valid: int = 0
        self.records_malformed: int = 0
        self.errors: List[Dict[str, Any]] = []

    def _clean_header(self, raw_header: List[str]):
        """Normaliza los nombres de columnas eliminando espacios iniciales/finales."""
        self.columns = [col.strip() for col in raw_header]
        self.col_index = {col: idx for idx, col in enumerate(self.columns)}

    def stream_events(self) -> Iterator[NormalizedEvent]:
        """
        Generador streaming de flujos normalizados.
        """
        with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            try:
                raw_header = next(reader)
                self.lines_read += 1
            except StopIteration:
                return

            self._clean_header(raw_header)

            record_index = 0
            for row in reader:
                self.lines_read += 1
                if not row or len(row) < 3:
                    continue

                record_index += 1
                if self.max_records and self.records_valid >= self.max_records:
                    break

                if len(row) != len(self.columns):
                    self.records_malformed += 1
                    self.errors.append({
                        "record_id": record_index,
                        "line": self.lines_read,
                        "reason": f"Discrepancia en columnas ({len(row)} != {len(self.columns)})",
                    })
                    continue

                # Mapeo por clave limpia
                row_dict = {self.columns[i]: row[i].strip() for i in range(len(self.columns))}

                # 1. 5-tupla (disponible en CIC-DDoS2019, ausente en CIC-IDS2017 ML)
                src_ip = row_dict.get("Source IP")
                dst_ip = row_dict.get("Destination IP")

                raw_sp = row_dict.get("Source Port")
                src_port = int(raw_sp) if raw_sp and raw_sp.isdigit() else None

                raw_dp = row_dict.get("Destination Port")
                dst_port = int(raw_dp) if raw_dp and raw_dp.isdigit() else None

                # Protocolo (numérico 6=tcp, 17=udp o cadena)
                raw_proto = row_dict.get("Protocol")
                protocol = None
                if raw_proto:
                    if raw_proto == "6":
                        protocol = "tcp"
                    elif raw_proto == "17":
                        protocol = "udp"
                    elif raw_proto == "0":
                        protocol = "hopopt"
                    else:
                        protocol = raw_proto.lower()

                # 2. Timestamp
                raw_ts = row_dict.get("Timestamp")
                ts_epoch = None
                ts_iso = None
                if raw_ts:
                    # Formato común CICFlowMeter: '2018-12-01 10:51:39.813448' o '01/12/2018 10:51:39'
                    try:
                        if "/" in raw_ts:
                            dt = datetime.strptime(raw_ts.split(".")[0], "%d/%m/%Y %H:%M:%S").replace(tzinfo=timezone.utc)
                        else:
                            clean_ts = raw_ts.split(".")[0]
                            dt = datetime.strptime(clean_ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                        ts_epoch = dt.timestamp()
                        ts_iso = dt.isoformat()
                    except Exception:
                        ts_epoch = None

                # 3. Label
                raw_label = row_dict.get("Label", "unlabeled")
                label = "benign" if raw_label.upper() == "BENIGN" else "malicious"
                detailed_label = raw_label if label == "malicious" else None

                evt = NormalizedEvent(
                    event_id=f"EVT-CIC-{self.filename[:8]}-{record_index:07d}",
                    source_dataset=self.source_dataset,
                    source_file=self.filename,
                    source_record_id=record_index,
                    event_category="network",
                    event_timestamp=ts_epoch,
                    event_timestamp_iso=ts_iso,
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    source_port=src_port,
                    destination_port=dst_port,
                    protocol=protocol,
                    event_action="network_flow",
                    label=label,
                    detailed_label=detailed_label,
                    is_historical=True,
                    raw_fields=row_dict,
                )

                self.records_valid += 1
                yield evt

    def get_quality_report(self) -> Dict[str, Any]:
        """Genera un informe auditable de calidad de ingesta del CSV."""
        has_5tuple = "Source IP" in self.col_index and "Destination IP" in self.col_index
        has_timestamp = "Timestamp" in self.col_index
        return {
            "source_dataset": self.source_dataset,
            "source_file": self.filename,
            "format": "CICFlowMeter-CSV",
            "lines_read": self.lines_read,
            "records_valid": self.records_valid,
            "records_malformed": self.records_malformed,
            "has_5tuple": has_5tuple,
            "has_timestamp": has_timestamp,
            "total_columns": len(self.columns),
            "error_sample": self.errors[:10],
        }
