#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sysmon_evtx_adapter.py — Adaptador de ingesta offline para eventos Sysmon (Windows EVTX).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 4)

Características:
  - Lectura incremental por streaming registro a registro mediante python-evtx.
  - No vuelca el archivo EVTX binario completo en memoria RAM.
  - Extrae y mapea EventID, SystemTime, Computer, ProcessGuid y 5-tupla de red.
  - Distingue telemetría de endpoint (EventID 1, 7, 10, 11, 12, 13) y conexiones (EventID 3, 22).
  - Manejo robusto de errores de parsing XML sin interrumpir el flujo.
  - Preserva etiquetas y procedencia estricta en NormalizedEvent.
"""

from __future__ import annotations

import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Iterator, Dict, Any, Optional, List, Union

try:
    import Evtx.Evtx as evtx_parser
    import xml.etree.ElementTree as ET
    EVTX_AVAILABLE = True
except ImportError:
    evtx_parser = None
    ET = None
    EVTX_AVAILABLE = False

from .normalized_event import NormalizedEvent, validate_safe_source_path


class SysmonEVTXAdapter:
    """Adaptador de streaming offline para registros Sysmon EVTX binarios."""

    def __init__(
        self,
        filepath: Union[str, Path],
        source_dataset: str = "Sysmon-EVTX",
        default_label: Optional[str] = "benign",
        max_records: Optional[int] = None,
        filter_event_ids: Optional[List[int]] = None,
    ):
        if not EVTX_AVAILABLE:
            raise RuntimeError("python-evtx no está disponible en el entorno para procesar archivos EVTX.")

        self.filepath = validate_safe_source_path(filepath)
        self.filename = Path(self.filepath).name
        self.source_dataset = source_dataset
        self.default_label = default_label
        self.max_records = max_records
        self.filter_event_ids = set(filter_event_ids) if filter_event_ids else None

        # Validación del encabezado binario EVTX (ElfFile\0)
        with open(self.filepath, "rb") as f:
            magic = f.read(8)
            if magic != b"ElfFile\x00":
                raise ValueError(f"Archivo EVTX inválido (Magic header '{magic}' != 'ElfFile\\0') en '{self.filename}'.")

        # Métricas de calidad
        self.records_read: int = 0
        self.records_valid: int = 0
        self.records_malformed: int = 0
        self.records_filtered: int = 0
        self.event_id_distribution: Dict[int, int] = {}
        self.errors: List[Dict[str, Any]] = []

    def stream_events(self) -> Iterator[NormalizedEvent]:
        """
        Generador streaming de eventos Sysmon normalizados.
        """
        with evtx_parser.Evtx(self.filepath) as log:
            for record in log.records():
                self.records_read += 1
                if self.max_records and self.records_valid >= self.max_records:
                    break

                try:
                    xml_str = record.xml()
                    root = ET.fromstring(xml_str)
                except Exception as ex:
                    self.records_malformed += 1
                    self.errors.append({
                        "record_id": self.records_read,
                        "reason": f"Fallo al decodificar/parsear XML: {type(ex).__name__}: {str(ex)[:100]}",
                    })
                    continue

                ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
                system_elem = root.find("e:System", ns)
                if system_elem is None:
                    # Intento sin namespace
                    system_elem = root.find("System")

                if system_elem is None:
                    self.records_malformed += 1
                    continue

                # EventID
                eid_elem = system_elem.find("e:EventID", ns) if ns else system_elem.find("EventID")
                if eid_elem is None or not eid_elem.text or not eid_elem.text.isdigit():
                    self.records_malformed += 1
                    continue

                event_id_int = int(eid_elem.text)
                self.event_id_distribution[event_id_int] = self.event_id_distribution.get(event_id_int, 0) + 1

                # Filtrado por EventID si fue especificado
                if self.filter_event_ids and event_id_int not in self.filter_event_ids:
                    self.records_filtered += 1
                    continue

                # Timestamp
                tc_elem = system_elem.find("e:TimeCreated", ns) if ns else system_elem.find("TimeCreated")
                sys_time_str = tc_elem.attrib.get("SystemTime") if tc_elem is not None else None
                ts_epoch = None
                if sys_time_str:
                    try:
                        clean_time = sys_time_str.split(".")[0]
                        if sys_time_str.endswith("Z"):
                            dt = datetime.strptime(clean_time, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                        else:
                            dt = datetime.fromisoformat(sys_time_str)
                        ts_epoch = dt.timestamp()
                    except Exception:
                        ts_epoch = None

                # EventRecordID
                rec_id_elem = system_elem.find("e:EventRecordID", ns) if ns else system_elem.find("EventRecordID")
                record_id = int(rec_id_elem.text) if rec_id_elem is not None and rec_id_elem.text and rec_id_elem.text.isdigit() else self.records_read

                # Computer
                comp_elem = system_elem.find("e:Computer", ns) if ns else system_elem.find("Computer")
                computer = comp_elem.text if comp_elem is not None else None

                # EventData
                event_data: Dict[str, Any] = {"Computer": computer, "EventID": event_id_int}
                data_parent = root.find("e:EventData", ns) if ns else root.find("EventData")
                if data_parent is not None:
                    for d_elem in data_parent.findall("e:Data", ns) if ns else data_parent.findall("Data"):
                        name = d_elem.attrib.get("Name")
                        val = d_elem.text if d_elem.text is not None else ""
                        if name:
                            event_data[name] = val

                # Extracción canónica según EventID
                src_ip = None
                dst_ip = None
                src_port = None
                dst_port = None
                protocol = None
                action = f"sysmon_event_{event_id_int}"

                if event_id_int == 1:
                    action = "process_create"
                elif event_id_int == 3:
                    action = "network_connect"
                    src_ip = event_data.get("SourceIp")
                    dst_ip = event_data.get("DestinationIp")
                    raw_sp = event_data.get("SourcePort")
                    src_port = int(raw_sp) if raw_sp and str(raw_sp).isdigit() else None
                    raw_dp = event_data.get("DestinationPort")
                    dst_port = int(raw_dp) if raw_dp and str(raw_dp).isdigit() else None
                    raw_proto = event_data.get("Protocol")
                    protocol = raw_proto.lower() if raw_proto else None
                elif event_id_int == 7:
                    action = "image_load"
                elif event_id_int == 10:
                    action = "process_access"
                elif event_id_int == 11:
                    action = "file_create"
                elif event_id_int in (12, 13, 14):
                    action = "registry_event"
                elif event_id_int == 22:
                    action = "dns_query"
                    protocol = "dns"

                evt = NormalizedEvent(
                    event_id=f"EVT-SYSMON-{self.filename[:8]}-{record_id:07d}",
                    source_dataset=self.source_dataset,
                    source_file=self.filename,
                    source_record_id=record_id,
                    event_category="endpoint",
                    event_timestamp=ts_epoch,
                    event_timestamp_iso=sys_time_str,
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    source_port=src_port,
                    destination_port=dst_port,
                    protocol=protocol,
                    event_action=action,
                    label=self.default_label,
                    detailed_label=f"EventID_{event_id_int}",
                    is_historical=True,
                    raw_fields=event_data,
                )

                self.records_valid += 1
                yield evt

    def get_quality_report(self) -> Dict[str, Any]:
        """Genera un informe auditable de calidad del archivo EVTX."""
        return {
            "source_dataset": self.source_dataset,
            "source_file": self.filename,
            "format": "Windows-EVTX-Binary",
            "records_read": self.records_read,
            "records_valid": self.records_valid,
            "records_filtered": self.records_filtered,
            "records_malformed": self.records_malformed,
            "event_id_distribution": self.event_id_distribution,
            "error_sample": self.errors[:10],
        }
