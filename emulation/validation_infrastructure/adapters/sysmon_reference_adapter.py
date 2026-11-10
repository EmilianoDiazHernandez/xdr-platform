#!/usr/bin/env python3
"""
sysmon_reference_adapter.py — Adaptador y extractor offline de eventos Sysmon históricos.

Este módulo realiza la lectura de solo lectura por streaming sobre archivos de registro
de eventos de Windows (.evtx) mediante `python-evtx`, extrayendo eventos de Sysmon y
etiquetándolos estrictamente como `REFERENCE_SYSMON`.

Garantías del diseño:
  - Streaming incremental: no vuelca el archivo EVTX en memoria RAM.
  - Trazabilidad e inmutabilidad: calcula el SHA-256 de la fuente en streaming.
  - Fidelidad de datos: preserva EventID, SystemTime, Computer, ProcessGuid, 5-tupla y CommandLine.
  - Etiquetado de procedencia: 'REFERENCE_SYSMON' mandatorio en cada evento exportado.
  - Aislamiento estricto: rechaza cualquier ruta de salida fuera de validation_infrastructure/runs/.
"""

import os
import sys
import json
import time
import hashlib
import argparse
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

try:
    import Evtx.Evtx as evtx_parser
    import xml.etree.ElementTree as ET
    EVTX_AVAILABLE = True
except ImportError:
    evtx_parser = None
    ET = None
    EVTX_AVAILABLE = False


PROVENANCE_TAG = "REFERENCE_SYSMON"
ADAPTER_VERSION = "1.0.0"

FORBIDDEN_OUTPUT_PATTERNS = [
    "topologias/red-corporativa-15-nodos/zeek_logs",
    "topologias/red-corporativa-base/zeek_logs",
    "collector/logs",
    "backend",
    "frontend",
    "dataset"
]


class AdapterSecurityError(Exception):
    """Excepción para violaciones de seguridad en rutas o parámetros del adaptador."""
    pass


class SysmonReferenceAdapter:
    """Extractor offline de eventos Sysmon históricos desde archivos EVTX binarios."""

    def __init__(self, source_path: str, max_records: int = None, filter_event_ids: list = None):
        self.source_path = str(Path(source_path).resolve())
        self.max_records = max_records
        self.filter_event_ids = [int(eid) for eid in filter_event_ids] if filter_event_ids else None

        if not os.path.isfile(self.source_path):
            raise FileNotFoundError(f"Archivo de origen EVTX no encontrado: {self.source_path}")

        # Comprobar cabecera binaria
        with open(self.source_path, "rb") as f:
            magic = f.read(8)
            if magic != b"ElfFile\x00":
                raise ValueError(
                    f"El archivo '{self.source_path}' no es un archivo EVTX válido (Magic Header: {magic})."
                )

        # Contadores de auditoría
        self.records_read = 0
        self.records_valid = 0
        self.records_invalid = 0
        self.records_filtered = 0
        self.event_id_counts = {}

    @staticmethod
    def validate_output_directory(output_dir: str) -> bool:
        """Verifica que el directorio de salida resida estrictamente en validation_infrastructure/runs/."""
        norm_dir = os.path.normpath(str(Path(output_dir).resolve())).lower()

        if "validation_infrastructure" not in norm_dir or "runs" not in norm_dir:
            raise AdapterSecurityError(
                f"Violación de aislamiento: La ruta de salida '{output_dir}' no reside dentro "
                "de 'emulation/validation_infrastructure/runs/'."
            )

        for forbidden in FORBIDDEN_OUTPUT_PATTERNS:
            norm_forbidden = os.path.normpath(forbidden).lower()
            if norm_forbidden in norm_dir:
                raise AdapterSecurityError(
                    f"Riesgo de contaminación de entorno: La ruta '{output_dir}' coincide con "
                    f"la ruta protegida o de producción '{forbidden}'."
                )

        return True

    @staticmethod
    def compute_file_sha256(filepath: str) -> str:
        """Calcula el hash SHA-256 de un archivo en bloques de 64 KB sin saturar memoria."""
        sha = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha.update(chunk)
        return sha.hexdigest()

    def _parse_event_xml(self, xml_str: str, record_num: int) -> dict:
        """Parsea un registro XML de Windows Event Log y normaliza los campos de Sysmon."""
        ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        root = ET.fromstring(xml_str)

        # Encabezado System
        system_elem = root.find('ns:System', ns)
        if system_elem is None:
            raise ValueError("Elemento System ausente en el evento")

        event_id_elem = system_elem.find('ns:EventID', ns)
        event_id = int(event_id_elem.text) if event_id_elem is not None and event_id_elem.text else None

        time_elem = system_elem.find('ns:TimeCreated', ns)
        system_time = time_elem.attrib.get('SystemTime') if time_elem is not None else None

        computer_elem = system_elem.find('ns:Computer', ns)
        computer = computer_elem.text if computer_elem is not None else None

        provider_elem = system_elem.find('ns:Provider', ns)
        provider_name = provider_elem.attrib.get('Name') if provider_elem is not None else None

        # Convertir system_time a epoch si es posible
        time_epoch = None
        if system_time:
            try:
                dt = datetime.fromisoformat(system_time.replace("Z", "+00:00"))
                time_epoch = dt.timestamp()
            except Exception:
                pass

        # Parsear EventData
        data_map = {}
        event_data_elem = root.find('ns:EventData', ns)
        if event_data_elem is not None:
            for d in event_data_elem.findall('ns:Data', ns):
                name = d.attrib.get('Name')
                if name:
                    data_map[name] = d.text

        # Construcción del evento normalizado con fidelidad completa
        event = {
            "provenance": PROVENANCE_TAG,
            "is_live_telemetry": False,
            "event_record_id": record_num,
            "event_id": event_id,
            "system_time": system_time,
            "time_epoch": round(time_epoch, 6) if time_epoch is not None else None,
            "computer": computer,
            "provider_name": provider_name,
            # Campos de Proceso
            "process_guid": data_map.get("ProcessGuid"),
            "process_id": int(data_map["ProcessId"]) if data_map.get("ProcessId") and data_map["ProcessId"].isdigit() else data_map.get("ProcessId"),
            "image": data_map.get("Image"),
            "command_line": data_map.get("CommandLine"),
            "user": data_map.get("User"),
            "parent_process_guid": data_map.get("ParentProcessGuid"),
            "parent_process_id": int(data_map["ParentProcessId"]) if data_map.get("ParentProcessId") and data_map["ParentProcessId"].isdigit() else data_map.get("ParentProcessId"),
            "parent_image": data_map.get("ParentImage"),
            "parent_command_line": data_map.get("ParentCommandLine"),
            # Campos de Red (EventID 3)
            "source_ip": data_map.get("SourceIp"),
            "source_port": int(data_map["SourcePort"]) if data_map.get("SourcePort") and data_map["SourcePort"].isdigit() else data_map.get("SourcePort"),
            "destination_ip": data_map.get("DestinationIp"),
            "destination_port": int(data_map["DestinationPort"]) if data_map.get("DestinationPort") and data_map["DestinationPort"].isdigit() else data_map.get("DestinationPort"),
            "protocol": data_map.get("Protocol"),
            # Campos de Hash e Integridad
            "hashes": data_map.get("Hashes"),
            # Diccionario completo de datos crudos para preservar campos no mapeados
            "raw_event_data": data_map
        }
        return event

    def stream_events(self):
        """Generador incremental que itera sobre los registros del archivo EVTX."""
        if not EVTX_AVAILABLE or evtx_parser is None:
            raise RuntimeError("Módulo python-evtx no disponible en el entorno.")

        with evtx_parser.Evtx(self.source_path) as log:
            for record in log.records():
                self.records_read += 1
                try:
                    xml_str = record.xml()
                    event = self._parse_event_xml(xml_str, record.record_num())
                except Exception:
                    self.records_invalid += 1
                    continue

                eid = event.get("event_id")
                if eid is not None:
                    self.event_id_counts[str(eid)] = self.event_id_counts.get(str(eid), 0) + 1

                # Filtrado por EventID si fue especificado
                if self.filter_event_ids and eid not in self.filter_event_ids:
                    self.records_filtered += 1
                    continue

                self.records_valid += 1
                yield event

                if self.max_records and self.records_valid >= self.max_records:
                    break

    def export_reference_dataset(self, output_dir: str) -> dict:
        """
        Procesa el archivo EVTX en streaming y exporta los eventos en formato JSON Lines
        junto con el manifiesto de metadatos bajo el directorio de ejecución especificado.
        """
        self.validate_output_directory(output_dir)
        out_p = Path(output_dir).resolve()
        out_p.mkdir(parents=True, exist_ok=True)

        events_file = out_p / "reference_sysmon_events.jsonl"
        metadata_file = out_p / "reference_sysmon_metadata.json"

        t0 = time.time()
        tracemalloc.start()

        # Calcular SHA-256 de la fuente en streaming
        source_sha256 = self.compute_file_sha256(self.source_path)

        # Escritura incremental evento a evento (JSON Lines)
        with open(events_file, "w", encoding="utf-8") as ef:
            for event in self.stream_events():
                ef.write(json.dumps(event) + "\n")

        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        output_sha256 = self.compute_file_sha256(str(events_file)) if events_file.is_file() else None
        exec_duration = round(time.time() - t0, 3)
        peak_kb = round(peak / 1024.0, 2)

        meta = {
            "adapter": {
                "name": "SysmonReferenceAdapter",
                "version": ADAPTER_VERSION,
                "provenance_tag": PROVENANCE_TAG,
                "generated_at": datetime.now(timezone.utc).isoformat()
            },
            "source_evidence": {
                "source_file": os.path.basename(self.source_path),
                "source_path": self.source_path,
                "source_size_bytes": os.path.getsize(self.source_path),
                "source_sha256": source_sha256
            },
            "execution_metrics": {
                "records_read": self.records_read,
                "records_valid": self.records_valid,
                "records_invalid": self.records_invalid,
                "records_filtered": self.records_filtered,
                "event_id_distribution": self.event_id_counts,
                "max_records_limit": self.max_records,
                "execution_time_seconds": exec_duration,
                "peak_memory_kb": peak_kb
            },
            "output_artifacts": {
                "events_file": str(events_file.name),
                "output_sha256": output_sha256
            },
            "methodology_notes": [
                "Los eventos han sido extraídos de un archivo EVTX histórico preexistente de Windows 10.",
                "Cada registro contiene estrictamente 'provenance': 'REFERENCE_SYSMON'.",
                "No representan actividad en vivo ni corresponden temporalmente a la red de contenedores.",
                "Su finalidad es calibrar el formato y lógica del correlacionador de manera desacoplada."
            ]
        }

        with open(metadata_file, "w", encoding="utf-8") as mf:
            json.dump(meta, mf, indent=2)

        return meta


def main():
    parser = argparse.ArgumentParser(
        description="sysmon_reference_adapter.py — Extractor y adaptador de eventos Sysmon históricos."
    )
    parser.add_argument(
        "--source", "-s",
        default="DATASET/evtx-baseline/Microsoft-Windows-Sysmon%4Operational.evtx",
        help="Ruta al archivo .evtx fuente."
    )
    parser.add_argument(
        "--output-dir", "-o", required=True,
        help="Directorio de salida dentro de emulation/validation_infrastructure/runs/."
    )
    parser.add_argument(
        "--max-records", "-m", type=int, default=1000,
        help="Límite máximo de eventos a extraer (por defecto 1000)."
    )
    parser.add_argument(
        "--filter-eids", "-f", nargs="+", type=int, default=None,
        help="Lista opcional de EventIDs a extraer (ej. --filter-eids 1 3)."
    )

    args = parser.parse_args()

    try:
        adapter = SysmonReferenceAdapter(
            source_path=args.source,
            max_records=args.max_records,
            filter_event_ids=args.filter_eids
        )
        print(f"[*] Archivo fuente     : {args.source}")
        print(f"[*] Directorio destino : {args.output_dir}")
        print(f"[*] Límite de registros: {args.max_records}")
        
        meta = adapter.export_reference_dataset(args.output_dir)
        print(f"[+] Extracción completada exitosamente.")
        print(f"[+] Registros leídos   : {meta['execution_metrics']['records_read']}")
        print(f"[+] Registros válidos  : {meta['execution_metrics']['records_valid']}")
        print(f"[+] Registros inválidos: {meta['execution_metrics']['records_invalid']}")
        print(f"[+] Memoria pico       : {meta['execution_metrics']['peak_memory_kb']} KB")
        print(f"[+] Tiempo total       : {meta['execution_metrics']['execution_time_seconds']} s")
        print(f"[+] SHA-256 salida     : {meta['output_artifacts']['output_sha256']}")
    except Exception as e:
        print(f"[-] Error en el adaptador Sysmon: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
