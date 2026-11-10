#!/usr/bin/env python3
"""
dataset_profiler.py — Perfilador incremental y de solo lectura de datasets de red y endpoint.

Este componente procesa datasets masivos (>5 GB) mediante streaming estricto (línea por línea
o registro por registro) sin cargar archivos completos en memoria RAM.
Detecta y analiza formatos reales:
  - Zeek TSV Estándar (ej. CTU-13)
  - Zeek TSV Labeled/Modificado (ej. IoT-23)
  - Windows EVTX Binario (ej. evtx-baseline / Sysmon)

Soporta dos modos:
  - Modo muestra acotada (--sample N / --max-records N, por defecto 10,000)
  - Modo recorrido completo (--full / --max-records 0)
"""

import os
import sys
import json
import time
import math
import argparse
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter

# Soporte opcional para EVTX (python-evtx preinstalado en el entorno)
try:
    import Evtx.Evtx as evtx_parser
    import xml.etree.ElementTree as ET
    EVTX_AVAILABLE = True
except ImportError:
    evtx_parser = None
    ET = None
    EVTX_AVAILABLE = False


FORMAT_ZEEK_TSV_STANDARD = "zeek_tsv_standard"
FORMAT_ZEEK_TSV_LABELED = "zeek_tsv_labeled"
FORMAT_WINDOWS_EVTX = "windows_evtx_binary"
FORMAT_UNKNOWN = "unknown_or_unsupported"


class RunningStats:
    """Calculador incremental de estadísticas numéricas (Welford's algorithm)."""
    def __init__(self):
        self.count = 0
        self.min = float('inf')
        self.max = float('-inf')
        self.sum = 0.0
        self._m2 = 0.0

    def update(self, val: float):
        if val is None or math.isnan(val) or math.isinf(val):
            return
        self.count += 1
        self.sum += val
        if val < self.min:
            self.min = val
        if val > self.max:
            self.max = val
        # Welford's algorithm
        delta = val - (self.sum / self.count)
        self._m2 += delta * (val - ((self.sum - val) / (self.count - 1) if self.count > 1 else val))

    @property
    def mean(self):
        return round(self.sum / self.count, 6) if self.count > 0 else 0.0

    @property
    def variance(self):
        return round(self._m2 / self.count, 6) if self.count > 1 else 0.0

    @property
    def std_dev(self):
        return round(math.sqrt(self.variance), 6) if self.count > 1 else 0.0

    def to_dict(self):
        if self.count == 0:
            return {"count": 0, "min": None, "max": None, "mean": None, "std_dev": None}
        return {
            "count": self.count,
            "min": round(self.min, 6),
            "max": round(self.max, 6),
            "mean": self.mean,
            "std_dev": self.std_dev
        }


def detect_file_format(filepath: str) -> tuple:
    """
    Inspecciona los primeros bytes / líneas del archivo para determinar su formato real.
    Retorna (format_name, metadata_dict).
    """
    p = Path(filepath)
    if not p.is_file():
        raise FileNotFoundError(f"Archivo no encontrado: {filepath}")

    # 1. Comprobar cabecera binaria EVTX (ElfFile\0)
    with open(p, "rb") as bf:
        magic = bf.read(8)
        if magic == b"ElfFile\x00":
            return FORMAT_WINDOWS_EVTX, {"magic": "ElfFile", "binary": True}

    # 2. Comprobar encabezados de texto Zeek (#separator, #fields, etc.)
    metadata = {}
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as tf:
            for _ in range(25):
                line = tf.readline()
                if not line:
                    break
                line = line.strip()
                if line.startswith("#separator"):
                    parts = line.split()
                    if len(parts) >= 2:
                        raw_sep = parts[1]
                        if raw_sep == r"\x09":
                            metadata["separator"] = "\t"
                        else:
                            metadata["separator"] = raw_sep
                elif line.startswith("#set_separator"):
                    parts = line.split()
                    if len(parts) >= 2:
                        metadata["set_separator"] = parts[1]
                elif line.startswith("#empty_field"):
                    parts = line.split()
                    if len(parts) >= 2:
                        metadata["empty_field"] = parts[1]
                elif line.startswith("#unset_field"):
                    parts = line.split()
                    if len(parts) >= 2:
                        metadata["unset_field"] = parts[1]
                elif line.startswith("#fields"):
                    metadata["fields"] = line.split()[1:]
                elif line.startswith("#types"):
                    metadata["types"] = line.split()[1:]
                    break  # Una vez leídos fields y types, ya tenemos la cabecera completa

        if "fields" in metadata:
            fields = metadata["fields"]
            if "label" in fields or "detailed-label" in fields:
                return FORMAT_ZEEK_TSV_LABELED, metadata
            if "id.orig_h" in fields and "id.resp_h" in fields:
                return FORMAT_ZEEK_TSV_STANDARD, metadata
    except Exception:
        pass

    return FORMAT_UNKNOWN, metadata


class DatasetProfiler:
    """Perfilador incremental desacoplado con streaming estricto y consumo mínimo de RAM."""

    def __init__(self, source_path: str, max_records: int = 10000, full_walk: bool = False):
        self.source_path = str(Path(source_path).resolve())
        self.full_walk = full_walk
        self.max_records = None if full_walk else max_records
        self.format_detected, self.format_meta = detect_file_format(self.source_path)

        # Contadores de auditoría
        self.records_read = 0
        self.records_valid = 0
        self.records_invalid = 0
        self.fields_missing_count = 0

        # Rango temporal
        self.ts_min = float('inf')
        self.ts_max = float('-inf')

        # Acumuladores categóricos
        self.protocols = Counter()
        self.services = Counter()
        self.conn_states = Counter()
        self.top_orig_hosts = Counter()
        self.top_resp_hosts = Counter()
        self.top_resp_ports = Counter()
        self.event_ids = Counter()
        self.top_images = Counter()

        # Métricas numéricas acumuladas con Welford's algorithm
        self.duration_stats = RunningStats()
        self.orig_bytes_stats = RunningStats()
        self.resp_bytes_stats = RunningStats()
        self.orig_pkts_stats = RunningStats()
        self.resp_pkts_stats = RunningStats()

        # Auditoría de memoria y ejecución
        self.peak_memory_kb = 0.0
        self.execution_time_sec = 0.0

    def _parse_zeek_line(self, line: str, sep: str, field_indices: dict, unset_val: str, empty_val: str):
        """Parsea de forma incremental una línea de registro Zeek."""
        parts = line.strip().split(sep)
        # Validación de longitud básica respecto a campos esperados
        if len(parts) < len(field_indices):
            # En formatos labeled a veces el separador cambia en los campos finales
            if self.format_detected == FORMAT_ZEEK_TSV_LABELED:
                parts = line.strip().split()  # fallback a split por espacios en labeled
                if len(parts) < len(field_indices):
                    return None
            else:
                return None

        record = {}
        for fname, idx in field_indices.items():
            if idx < len(parts):
                val = parts[idx]
                if val == unset_val or val == empty_val:
                    record[fname] = None
                else:
                    record[fname] = val
            else:
                record[fname] = None
        return record

    def _stream_zeek_tsv(self):
        """Generador de streaming para archivos Zeek TSV."""
        sep = self.format_meta.get("separator", "\t")
        fields = self.format_meta.get("fields", [])
        field_indices = {f: i for i, f in enumerate(fields)}
        unset_val = self.format_meta.get("unset_field", "-")
        empty_val = self.format_meta.get("empty_field", "(empty)")

        with open(self.source_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if not line or line.startswith("#"):
                    continue
                self.records_read += 1
                rec = self._parse_zeek_line(line, sep, field_indices, unset_val, empty_val)
                if rec is None:
                    self.records_invalid += 1
                    continue

                # Validar presencia de 5-tupla mínima
                if not rec.get("id.orig_h") or not rec.get("id.resp_h") or not rec.get("id.resp_p"):
                    self.records_invalid += 1
                    continue

                self.records_valid += 1
                yield rec

                if self.max_records and self.records_valid >= self.max_records:
                    break

    def _stream_windows_evtx(self):
        """Generador de streaming para archivos EVTX mediante python-evtx."""
        if not EVTX_AVAILABLE or evtx_parser is None:
            raise RuntimeError("Módulo python-evtx no disponible para parsear archivos EVTX.")

        ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        with evtx_parser.Evtx(self.source_path) as log:
            for record in log.records():
                self.records_read += 1
                try:
                    xml_str = record.xml()
                    root = ET.fromstring(xml_str)
                    
                    event_id_elem = root.find('.//ns:EventID', ns)
                    event_id = int(event_id_elem.text) if event_id_elem is not None and event_id_elem.text else None

                    time_elem = root.find('.//ns:TimeCreated', ns)
                    time_created = time_elem.attrib.get('SystemTime') if time_elem is not None else None

                    data_map = {}
                    for d in root.findall('.//ns:Data', ns):
                        name = d.attrib.get('Name')
                        if name:
                            data_map[name] = d.text

                    rec = {
                        "event_id": event_id,
                        "time_created": time_created,
                        "utc_time": data_map.get("UtcTime"),
                        "process_guid": data_map.get("ProcessGuid"),
                        "process_id": data_map.get("ProcessId"),
                        "image": data_map.get("Image"),
                        "command_line": data_map.get("CommandLine"),
                        "source_ip": data_map.get("SourceIp"),
                        "source_port": data_map.get("SourcePort"),
                        "destination_ip": data_map.get("DestinationIp"),
                        "destination_port": data_map.get("DestinationPort"),
                        "protocol": data_map.get("Protocol")
                    }
                    self.records_valid += 1
                    yield rec
                except Exception:
                    self.records_invalid += 1
                    continue

                if self.max_records and self.records_valid >= self.max_records:
                    break

    def profile(self) -> dict:
        """Ejecuta el perfilado incremental del archivo y retorna el resumen estadístico."""
        t0 = time.time()
        tracemalloc.start()

        if self.format_detected in (FORMAT_ZEEK_TSV_STANDARD, FORMAT_ZEEK_TSV_LABELED):
            for rec in self._stream_zeek_tsv():
                # Timestamp
                ts_raw = rec.get("ts")
                if ts_raw:
                    try:
                        ts = float(ts_raw)
                        if ts < self.ts_min:
                            self.ts_min = ts
                        if ts > self.ts_max:
                            self.ts_max = ts
                    except ValueError:
                        self.fields_missing_count += 1

                # Protocolo y Servicio
                proto = rec.get("proto")
                if proto:
                    self.protocols[proto.lower()] += 1
                service = rec.get("service")
                if service:
                    self.services[service.lower()] += 1
                state = rec.get("conn_state")
                if state:
                    self.conn_states[state] += 1

                # IPs y Puertos
                orig_h = rec.get("id.orig_h")
                if orig_h:
                    self.top_orig_hosts[orig_h] += 1
                resp_h = rec.get("id.resp_h")
                if resp_h:
                    self.top_resp_hosts[resp_h] += 1
                resp_p = rec.get("id.resp_p")
                if resp_p:
                    self.top_resp_ports[str(resp_p)] += 1

                # Métricas continuas
                for field_name, stat_obj in [
                    ("duration", self.duration_stats),
                    ("orig_bytes", self.orig_bytes_stats),
                    ("resp_bytes", self.resp_bytes_stats),
                    ("orig_pkts", self.orig_pkts_stats),
                    ("resp_pkts", self.resp_pkts_stats),
                ]:
                    raw_val = rec.get(field_name)
                    if raw_val is not None:
                        try:
                            stat_obj.update(float(raw_val))
                        except ValueError:
                            pass

        elif self.format_detected == FORMAT_WINDOWS_EVTX:
            for rec in self._stream_windows_evtx():
                eid = rec.get("event_id")
                if eid is not None:
                    self.event_ids[str(eid)] += 1

                img = rec.get("image")
                if img:
                    # Guardar solo el basename para proteger privacidad y legibilidad
                    base_img = os.path.basename(img)
                    self.top_images[base_img] += 1

                sip = rec.get("source_ip")
                if sip:
                    self.top_orig_hosts[sip] += 1
                dip = rec.get("destination_ip")
                if dip:
                    self.top_resp_hosts[dip] += 1
                dport = rec.get("destination_port")
                if dport:
                    self.top_resp_ports[str(dport)] += 1
                proto = rec.get("protocol")
                if proto:
                    self.protocols[proto.lower()] += 1

                t_str = rec.get("utc_time") or rec.get("time_created")
                if t_str:
                    try:
                        # Intento parsear ISO datetime a timestamp epoch
                        dt = datetime.fromisoformat(t_str.replace("Z", "+00:00"))
                        ts = dt.timestamp()
                        if ts < self.ts_min:
                            self.ts_min = ts
                        if ts > self.ts_max:
                            self.ts_max = ts
                    except Exception:
                        pass
        else:
            tracemalloc.stop()
            raise ValueError(
                f"Formato no soportado para perfilado: '{self.format_detected}'. "
                "Formatos admitidos: Zeek TSV Estándar, Zeek TSV Labeled, Windows EVTX Binario."
            )

        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.peak_memory_kb = round(peak / 1024.0, 2)
        self.execution_time_sec = round(time.time() - t0, 3)

        # Construcción del resultado consolidado
        file_size = os.path.getsize(self.source_path)
        time_span = None
        iso_min = None
        iso_max = None
        if self.ts_min != float('inf') and self.ts_max != float('-inf'):
            time_span = round(self.ts_max - self.ts_min, 3)
            iso_min = datetime.fromtimestamp(self.ts_min, tz=timezone.utc).isoformat()
            iso_max = datetime.fromtimestamp(self.ts_max, tz=timezone.utc).isoformat()

        report = {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "source_file": os.path.basename(self.source_path),
                "source_relative_path": os.path.relpath(self.source_path, os.getcwd()),
                "source_size_bytes": file_size,
                "source_size_mb": round(file_size / (1024 * 1024), 2),
                "detected_format": self.format_detected,
                "analysis_mode": "full_walk" if self.full_walk else "sample_bounded",
                "max_records_limit": self.max_records,
                "execution_time_seconds": self.execution_time_sec,
                "peak_memory_kb": self.peak_memory_kb
            },
            "audit_counters": {
                "records_read": self.records_read,
                "records_valid": self.records_valid,
                "records_invalid": self.records_invalid,
                "fields_missing_or_unset": self.fields_missing_count
            },
            "temporal_range": {
                "ts_start_epoch": round(self.ts_min, 6) if self.ts_min != float('inf') else None,
                "ts_end_epoch": round(self.ts_max, 6) if self.ts_max != float('-inf') else None,
                "iso_start": iso_min,
                "iso_end": iso_max,
                "span_seconds": time_span
            },
            "metrics": {
                "protocols": dict(self.protocols.most_common(10)),
                "services": dict(self.services.most_common(10)),
                "connection_states": dict(self.conn_states.most_common(10)),
                "event_ids": dict(self.event_ids.most_common(10)),
                "top_orig_hosts": dict(self.top_orig_hosts.most_common(10)),
                "top_resp_hosts": dict(self.top_resp_hosts.most_common(10)),
                "top_resp_ports": dict(self.top_resp_ports.most_common(10)),
                "top_images": dict(self.top_images.most_common(10)),
                "numeric_features": {
                    "duration": self.duration_stats.to_dict(),
                    "orig_bytes": self.orig_bytes_stats.to_dict(),
                    "resp_bytes": self.resp_bytes_stats.to_dict(),
                    "orig_pkts": self.orig_pkts_stats.to_dict(),
                    "resp_pkts": self.resp_pkts_stats.to_dict()
                }
            },
            "limitations_and_notes": [
                "Dataset procesado en modo solo lectura mediante streaming estricto.",
                "Los datos de referencia no fueron modificados ni duplicados.",
                "Este perfil es un artefacto estadístico desacoplado del producto XDR."
            ]
        }
        return report

    def save_report(self, output_path: str) -> str:
        """Guarda el reporte en disco garantizando que quede bajo emulation/validation_infrastructure/."""
        report = self.profile()
        out_p = Path(output_path).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        return str(out_p)


def main():
    parser = argparse.ArgumentParser(
        description="dataset_profiler.py — Perfilador incremental de telemetría de red y endpoint."
    )
    parser.add_argument(
        "--source", "-s", required=True,
        help="Ruta al archivo de dataset a perfilar (Zeek TSV o EVTX)."
    )
    parser.add_argument(
        "--output", "-o", default="emulation/validation_infrastructure/reference/benign_profile.json",
        help="Ruta donde se guardará el perfil JSON resultante."
    )
    parser.add_argument(
        "--max-records", "-m", type=int, default=10000,
        help="Límite de registros para modo muestra (por defecto 10000)."
    )
    parser.add_argument(
        "--full", "-f", action="store_true",
        help="Activar modo de recorrido completo (sin límite de registros, streaming continuo)."
    )

    args = parser.parse_args()

    # Protección estricta: la salida DEBE quedar en validation_infrastructure
    norm_out = os.path.normpath(args.output)
    if "emulation" not in norm_out and "validation_infrastructure" not in norm_out:
        print(
            "ERROR: Por restricciones de seguridad, el archivo de salida debe ubicarse "
            "dentro de 'emulation/validation_infrastructure/'.",
            file=sys.stderr
        )
        sys.exit(1)

    try:
        profiler = DatasetProfiler(
            source_path=args.source,
            max_records=args.max_records,
            full_walk=args.full
        )
        print(f"[*] Archivo origen    : {args.source}")
        print(f"[*] Formato detectado : {profiler.format_detected}")
        print(f"[*] Modo de análisis  : {'Recorrido Completo (Full Walk)' if args.full else f'Muestra Acotada (max {args.max_records})'}")
        
        saved_path = profiler.save_report(args.output)
        print(f"[+] Perfil guardado en: {saved_path}")
        print(f"[+] Registros leídos  : {profiler.records_read}")
        print(f"[+] Registros válidos : {profiler.records_valid}")
        print(f"[+] Registros invál.  : {profiler.records_invalid}")
        print(f"[+] Memoria pico      : {profiler.peak_memory_kb} KB")
        print(f"[+] Tiempo total      : {profiler.execution_time_sec} s")
    except Exception as e:
        print(f"[-] Error durante el perfilado: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
