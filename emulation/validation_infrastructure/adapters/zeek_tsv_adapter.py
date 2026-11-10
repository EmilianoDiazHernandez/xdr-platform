#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
zeek_tsv_adapter.py — Adaptador de ingesta offline para registros Zeek/Bro TSV.
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 4)

Soporta:
  1. Zeek TSV Estándar (ej. CTU-13 conn.log)
  2. Zeek TSV Modificado/Labeled (ej. IoT-23 conn.log.labeled)

Características:
  - Lectura incremental mediante generador (streaming línea a línea).
  - Validación de cabecera (#fields, #types, #separator).
  - Normalización al esquema canónico NormalizedEvent.
  - Conversión estricta de valores ausentes ('-', '(empty)') a None.
  - Registro auditable de líneas malformadas y errores de conversión.
  - Preservación de la procedencia (source_dataset, source_file, source_record_id).
  - Soporte de mapeo opcional de IPs infectadas para etiquetado riguroso de CTU-13.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator, Dict, Any, Optional, List, Set, Union

from .normalized_event import NormalizedEvent, validate_safe_source_path


class ZeekTSVAdapter:
    """Adaptador de streaming offline para logs conn.log de Zeek/Bro."""

    def __init__(
        self,
        filepath: Union[str, Path],
        source_dataset: str = "Zeek-TSV",
        infected_ips: Optional[Set[str]] = None,
        max_records: Optional[int] = None,
    ):
        self.filepath = validate_safe_source_path(filepath)
        self.filename = Path(self.filepath).name
        self.source_dataset = source_dataset
        self.infected_ips = set(infected_ips) if infected_ips else set()
        self.max_records = max_records

        # Estado y métricas de calidad
        self.fields: List[str] = []
        self.types: List[str] = []
        self.separator: str = "\t"
        self.is_labeled_format: bool = False
        self.lines_read: int = 0
        self.records_valid: int = 0
        self.records_malformed: int = 0
        self.errors: List[Dict[str, Any]] = []

    def _parse_header(self, f) -> bool:
        """Lee y valida las directivas de cabecera de Zeek."""
        for line in f:
            self.lines_read += 1
            line_str = line.strip()
            if not line_str.startswith("#"):
                # Fin de cabecera anticipado
                break

            if line_str.startswith("#separator"):
                parts = line_str.split(None, 1)
                if len(parts) > 1:
                    raw_sep = parts[1]
                    if raw_sep == "\\x09":
                        self.separator = "\t"
                    else:
                        self.separator = raw_sep

            elif line_str.startswith("#fields"):
                self.fields = line_str[7:].strip().split()
                if "label" in self.fields:
                    self.is_labeled_format = True

            elif line_str.startswith("#types"):
                self.types = line_str[6:].strip().split()
                # La directiva #types es típicamente la última antes de los datos
                return bool(self.fields)

        return bool(self.fields)

    def stream_events(self) -> Iterator[NormalizedEvent]:
        """
        Generador streaming de eventos normalizados.
        No carga el archivo completo en memoria RAM.
        """
        with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
            if not self._parse_header(f):
                raise ValueError(f"Cabecera Zeek no encontrada o inválida en '{self.filename}'.")

            record_index = 0
            for line in f:
                self.lines_read += 1
                line_str = line.strip()
                if not line_str or line_str.startswith("#"):
                    continue

                record_index += 1
                if self.max_records and self.records_valid >= self.max_records:
                    break

                # Partición de campos
                # En IoT-23 modificado, las columnas 'label' y 'detailed-label' pueden estar separadas por espacios
                raw_parts = line_str.split(self.separator)
                if len(raw_parts) < len(self.fields):
                    # Intentar split por espacios si es labeled
                    parts = line_str.split()
                else:
                    parts = raw_parts

                if len(parts) < len(self.fields):
                    self.records_malformed += 1
                    self.errors.append({
                        "record_id": record_index,
                        "line": self.lines_read,
                        "reason": f"Número insuficiente de campos ({len(parts)} < {len(self.fields)})",
                    })
                    continue

                row_dict = {self.fields[i]: parts[i] for i in range(len(self.fields))}

                # Extracción y limpieza de campos canónicos
                raw_ts = row_dict.get("ts", "-")
                try:
                    ts_float = float(raw_ts) if raw_ts != "-" else None
                except ValueError:
                    ts_float = None

                src_ip = row_dict.get("id.orig_h")
                if src_ip in ("-", "(empty)"):
                    src_ip = None

                dst_ip = row_dict.get("id.resp_h")
                if dst_ip in ("-", "(empty)"):
                    dst_ip = None

                raw_src_p = row_dict.get("id.orig_p", "-")
                src_port = int(raw_src_p) if raw_src_p.isdigit() else None

                raw_dst_p = row_dict.get("id.resp_p", "-")
                dst_port = int(raw_dst_p) if raw_dst_p.isdigit() else None

                protocol = row_dict.get("proto")
                if protocol in ("-", "(empty)"):
                    protocol = None
                elif protocol:
                    protocol = protocol.lower()

                # Inferencia o preservación de etiqueta
                label = None
                detailed_label = None

                if self.is_labeled_format:
                    raw_label = row_dict.get("label", "-")
                    if raw_label not in ("-", "(empty)"):
                        label = raw_label.lower()
                    raw_detailed = row_dict.get("detailed-label", "-")
                    if raw_detailed not in ("-", "(empty)"):
                        detailed_label = raw_detailed
                elif self.infected_ips and src_ip:
                    # En CTU-13 estándar, clasificar por ground truth de host infectado
                    if src_ip in self.infected_ips:
                        label = "malicious"
                        detailed_label = "botnet_infected_host"
                    else:
                        label = "unlabeled"

                # Construcción del evento normalizado
                evt = NormalizedEvent(
                    event_id=f"EVT-ZEEK-{self.filename[:10]}-{record_index:07d}",
                    source_dataset=self.source_dataset,
                    source_file=self.filename,
                    source_record_id=record_index,
                    event_category="network",
                    event_timestamp=ts_float,
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    source_port=src_port,
                    destination_port=dst_port,
                    protocol=protocol,
                    event_action="connection",
                    label=label,
                    detailed_label=detailed_label,
                    is_historical=True,
                    raw_fields=row_dict,
                )

                self.records_valid += 1
                yield evt

    def get_quality_report(self) -> Dict[str, Any]:
        """Genera un resumen auditable de calidad de ingesta."""
        return {
            "source_dataset": self.source_dataset,
            "source_file": self.filename,
            "format": "Zeek-TSV-Labeled" if self.is_labeled_format else "Zeek-TSV-Standard",
            "lines_read": self.lines_read,
            "records_valid": self.records_valid,
            "records_malformed": self.records_malformed,
            "fields_count": len(self.fields),
            "fields": self.fields,
            "error_sample": self.errors[:10],
        }
