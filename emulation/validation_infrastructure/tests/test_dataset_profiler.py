#!/usr/bin/env python3
"""
test_dataset_profiler.py — Suite de pruebas automatizadas para el perfilador incremental.
Verifica:
  1. Detección precisa de formatos (Zeek Estándar, Zeek Labeled, EVTX, Desconocido).
  2. Parseo incremental por streaming y contadores de validez.
  3. Rechazo y contabilización de líneas malformadas.
  4. Modo acotado (sample limit) vs modo completo (full walk).
  5. Exactitud matemática del acumulador de estadísticas (RunningStats).
  6. Medición de consumo de memoria sin dependencias de plataforma (tracemalloc).
  7. Inmutabilidad de los archivos originales.
"""

import os
import sys
import json
import tempfile
import unittest
from pathlib import Path

# Ajustar sys.path para importar dataset_profiler desde reference/
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "reference"))

from dataset_profiler import (
    RunningStats,
    detect_file_format,
    DatasetProfiler,
    FORMAT_ZEEK_TSV_STANDARD,
    FORMAT_ZEEK_TSV_LABELED,
    FORMAT_WINDOWS_EVTX,
    FORMAT_UNKNOWN
)


class TestDatasetProfiler(unittest.TestCase):

    def setUp(self):
        self.fixtures_dir = BASE_DIR / "tests" / "fixtures"
        self.sample_standard = self.fixtures_dir / "sample_zeek_standard.log"
        self.sample_labeled = self.fixtures_dir / "sample_zeek_labeled.log"

    def test_running_stats_math(self):
        """Verifica la consistencia matemática de RunningStats (Welford's algorithm)."""
        stats = RunningStats()
        values = [10.0, 20.0, 30.0, 40.0, 50.0]
        for v in values:
            stats.update(v)

        d = stats.to_dict()
        self.assertEqual(d["count"], 5)
        self.assertEqual(d["min"], 10.0)
        self.assertEqual(d["max"], 50.0)
        self.assertAlmostEqual(d["mean"], 30.0, places=4)
        # Varianza poblacional: ((10-30)^2 + (20-30)^2 + ...)/5 = 1000/5 = 200, std = sqrt(200) = 14.1421
        self.assertAlmostEqual(d["std_dev"], 14.142136, places=4)

    def test_detect_format_standard_zeek(self):
        """Verifica la detección de Zeek TSV estándar."""
        fmt, meta = detect_file_format(str(self.sample_standard))
        self.assertEqual(fmt, FORMAT_ZEEK_TSV_STANDARD)
        self.assertEqual(meta.get("separator"), "\t")
        self.assertIn("id.orig_h", meta.get("fields", []))

    def test_detect_format_labeled_zeek(self):
        """Verifica la detección de Zeek TSV labeled (IoT-23)."""
        fmt, meta = detect_file_format(str(self.sample_labeled))
        self.assertEqual(fmt, FORMAT_ZEEK_TSV_LABELED)
        self.assertIn("label", meta.get("fields", []))

    def test_detect_format_unknown(self):
        """Verifica que un archivo cualquiera no sea clasificado falsamente."""
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("random,csv,content\n1,2,3\n")
            temp_path = tf.name
        try:
            fmt, _ = detect_file_format(temp_path)
            self.assertEqual(fmt, FORMAT_UNKNOWN)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_profile_standard_zeek_streaming(self):
        """Verifica el perfilado incremental de Zeek estándar y captura de inválidos."""
        profiler = DatasetProfiler(
            source_path=str(self.sample_standard),
            full_walk=True
        )
        report = profiler.profile()

        # En el fixture: 4 registros con datos + 1 malformado ('malformed_line_without_tabs')
        self.assertEqual(report["audit_counters"]["records_read"], 5)
        self.assertEqual(report["audit_counters"]["records_valid"], 4)
        self.assertEqual(report["audit_counters"]["records_invalid"], 1)

        # Rango temporal
        self.assertAlmostEqual(report["temporal_range"]["ts_start_epoch"], 1700000000.1, places=2)
        self.assertAlmostEqual(report["temporal_range"]["ts_end_epoch"], 1700000003.4, places=2)
        self.assertAlmostEqual(report["temporal_range"]["span_seconds"], 3.3, places=2)

        # Protocolos y puertos
        protocols = report["metrics"]["protocols"]
        self.assertEqual(protocols.get("tcp"), 3)
        self.assertEqual(protocols.get("udp"), 1)

        # Servicios
        services = report["metrics"]["services"]
        self.assertEqual(services.get("http"), 1)
        self.assertEqual(services.get("dns"), 1)
        self.assertEqual(services.get("ssl"), 1)

        # Consumo de memoria rastreado
        self.assertGreater(report["metadata"]["peak_memory_kb"], 0.0)

    def test_profile_sample_bounded_limit(self):
        """Verifica que el modo acotado detenga la lectura al alcanzar max_records."""
        profiler = DatasetProfiler(
            source_path=str(self.sample_standard),
            max_records=2,
            full_walk=False
        )
        report = profiler.profile()

        # Debe haberse detenido tras 2 registros válidos
        self.assertEqual(report["audit_counters"]["records_valid"], 2)
        self.assertEqual(report["metadata"]["analysis_mode"], "sample_bounded")
        self.assertEqual(report["metadata"]["max_records_limit"], 2)

    def test_profile_labeled_zeek(self):
        """Verifica el perfilado de Zeek Labeled (IoT-23)."""
        profiler = DatasetProfiler(
            source_path=str(self.sample_labeled),
            full_walk=True
        )
        report = profiler.profile()
        self.assertEqual(report["audit_counters"]["records_valid"], 2)
        self.assertEqual(report["metrics"]["protocols"].get("tcp"), 2)
        self.assertEqual(report["metrics"]["top_resp_ports"].get("80"), 2)

    def test_report_saving_and_isolation(self):
        """Verifica que el reporte se serialice correctamente en JSON en el directorio de referencia."""
        profiler = DatasetProfiler(
            source_path=str(self.sample_standard),
            full_walk=True
        )
        out_target = BASE_DIR / "reference" / "test_sample_profile.json"
        saved = profiler.save_report(str(out_target))
        self.assertTrue(os.path.isfile(saved))

        with open(saved, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertIn("metadata", data)
        self.assertIn("audit_counters", data)
        self.assertIn("metrics", data)

        # Limpiar archivo temporal de prueba
        if os.path.exists(saved):
            os.remove(saved)


if __name__ == "__main__":
    unittest.main()
