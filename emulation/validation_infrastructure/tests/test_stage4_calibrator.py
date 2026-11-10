#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_stage4_calibrator.py — Suite de pruebas para el calibrador estadístico y generación de perfiles (Etapa 4).
Verifica:
  1. Exactitud de RunningStats / IncrementalStats (Algoritmo de Welford).
  2. Separación rigurosa de benigno y malicioso (cero contaminación de la línea base).
  3. Distinción explícita de parámetros observados, derivados y manuales.
  4. Cálculo determinista de tasas de arribo (lambda) e inter-arribos (think time).
  5. Manejo seguro de flujos vacíos o dispersos (sin ZeroDivisionError).
  6. Reproducibilidad determinista del perfil generado.
"""

import os
import sys
import json
import tempfile
import unittest
from pathlib import Path

# Configurar sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR.parent))

from validation_infrastructure.adapters import NormalizedEvent
from validation_infrastructure.profilers import (
    IncrementalStats,
    CalibrationProfile,
    StatisticalCalibrator,
)


class TestStage4Calibrator(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_01_incremental_stats_welford(self):
        """Verifica exactitud de media, desviación estándar, mín y máx con Welford."""
        stats = IncrementalStats()
        values = [10.0, 20.0, 30.0, 40.0, 50.0]
        for v in values:
            stats.update(v)

        d = stats.to_dict()
        self.assertEqual(d["count"], 5)
        self.assertEqual(d["min"], 10.0)
        self.assertEqual(d["max"], 50.0)
        self.assertAlmostEqual(d["mean"], 30.0, places=4)
        # Varianza poblacional: ((10-30)^2 + ... + (50-30)^2)/5 = 200, std = sqrt(200) = 14.142136
        self.assertAlmostEqual(d["std_dev"], 14.142136, places=4)

    def test_02_strict_benign_vs_malicious_separation(self):
        """Demuestra que el filtro descarta eventos maliciosos al calibrar línea base legítima."""
        calibrator = StatisticalCalibrator(
            profile_id="TEST-BENIGN-01",
            source_dataset="Mixed-Test",
            source_file="test.log",
            profile_category="network",
            label_filter="benign"
        )

        # Generar 5 benignos y 5 maliciosos
        events = []
        for i in range(5):
            events.append(NormalizedEvent(
                event_id=f"EVT-B-{i}",
                source_dataset="Test",
                source_file="test.log",
                source_record_id=i,
                event_category="network",
                event_timestamp=1600000000.0 + i,
                destination_port=80,
                protocol="tcp",
                label="benign"
            ))
        for i in range(5):
            events.append(NormalizedEvent(
                event_id=f"EVT-M-{i}",
                source_dataset="Test",
                source_file="test.log",
                source_record_id=10 + i,
                event_category="network",
                event_timestamp=1600000010.0 + i,
                destination_port=23,
                protocol="tcp",
                label="malicious"
            ))

        calibrator.feed_events(events)
        prof = calibrator.generate_profile()

        # Debe retener 5 benignos y filtrar 5 maliciosos
        self.assertEqual(prof.data_quality["total_records_processed"], 10)
        self.assertEqual(prof.data_quality["records_retained"], 5)
        self.assertEqual(prof.data_quality["records_filtered_out"], 5)

        # En puertos observados directamente solo debe aparecer el puerto 80 (benigno), NO el 23 (malicioso)
        top_ports = prof.directly_observed_parameters["top_ports_distribution"]
        self.assertIn("80", top_ports)
        self.assertNotIn("23", top_ports)
        self.assertEqual(top_ports["80"], 1.0)

    def test_03_observed_vs_derived_vs_manual_distinction(self):
        """Verifica la separación explícita de los tres niveles de parámetros en el perfil."""
        manual_params = {
            "workstation_think_time_mu": {
                "value": 1.0,
                "justification": "Tiempo de reflexión medio de operador humano en horario laboral"
            }
        }
        calibrator = StatisticalCalibrator(
            profile_id="TEST-METHO-01",
            source_dataset="Synthetic",
            source_file="synthetic.log",
            manual_parameters=manual_params
        )
        evt = NormalizedEvent(
            event_id="EVT-01",
            source_dataset="Synthetic",
            source_file="synthetic.log",
            source_record_id=1,
            event_category="network",
            event_timestamp=1600000000.0,
            destination_port=443,
            protocol="tcp",
            label="benign",
            raw_fields={"duration": "0.25", "conn_state": "SF"}
        )
        calibrator.process_event(evt)
        prof = calibrator.generate_profile()

        # 1. Directamente observados
        self.assertIn("protocol_distribution", prof.directly_observed_parameters)
        self.assertEqual(prof.directly_observed_parameters["protocol_distribution"], {"tcp": 1.0})

        # 2. Derivados estadísticamente
        self.assertIn("duration_seconds_distribution", prof.statistically_derived_parameters)
        dur = prof.statistically_derived_parameters["duration_seconds_distribution"]
        self.assertEqual(dur["count"], 1)
        self.assertEqual(dur["mean"], 0.25)

        # 3. Manuales con justificación
        self.assertIn("workstation_think_time_mu", prof.manually_selected_parameters)
        self.assertEqual(
            prof.manually_selected_parameters["workstation_think_time_mu"]["value"], 1.0
        )
        self.assertTrue(
            len(prof.manually_selected_parameters["workstation_think_time_mu"]["justification"]) > 10
        )

    def test_04_think_time_and_arrival_rate_derivation(self):
        """Verifica el cálculo de tasa de eventos lambda y distribución de think time."""
        calibrator = StatisticalCalibrator(
            profile_id="TEST-LAMBDA-01",
            source_dataset="Synthetic",
            source_file="synthetic.log"
        )
        # Eventos a intervalos regulares de 2.0 segundos: t = 1000, 1002, 1004, 1006, 1008
        base_t = 1600000000.0
        for i in range(5):
            evt = NormalizedEvent(
                event_id=f"EVT-{i}",
                source_dataset="Synthetic",
                source_file="synthetic.log",
                source_record_id=i,
                event_category="network",
                event_timestamp=base_t + (i * 2.0),
                destination_port=80,
                protocol="tcp"
            )
            calibrator.process_event(evt)

        prof = calibrator.generate_profile()
        derived = prof.statistically_derived_parameters

        # Span = 8.0 segundos, 5 eventos -> lambda = 5 / 8 = 0.625
        self.assertEqual(derived["time_span_seconds"], 8.0)
        self.assertEqual(derived["activity_rate_lambda_events_per_sec"], 0.625)

        # Think times: deltas son 2.0, 2.0, 2.0, 2.0 (4 deltas)
        tt = derived["think_time_distribution"]
        self.assertEqual(tt["count"], 4)
        self.assertEqual(tt["mean"], 2.0)
        self.assertEqual(tt["std_dev"], 0.0)

    def test_05_profile_reproducibility(self):
        """Verifica que procesar el mismo conjunto de eventos produzca exactamente el mismo perfil."""
        events = [
            NormalizedEvent(
                event_id=f"EVT-{i}",
                source_dataset="Repro",
                source_file="repro.log",
                source_record_id=i,
                event_category="network",
                event_timestamp=1600000000.0 + (i * 1.5),
                destination_port=80 if i % 2 == 0 else 443,
                protocol="tcp" if i % 2 == 0 else "udp"
            )
            for i in range(10)
        ]

        cal1 = StatisticalCalibrator("PROF-REPRO", "Repro", "repro.log")
        cal1.feed_events(events)
        p1 = cal1.generate_profile()

        cal2 = StatisticalCalibrator("PROF-REPRO", "Repro", "repro.log")
        cal2.feed_events(events)
        p2 = cal2.generate_profile()

        self.assertEqual(p1.directly_observed_parameters, p2.directly_observed_parameters)
        self.assertEqual(p1.statistically_derived_parameters, p2.statistically_derived_parameters)

    def test_06_sparse_or_empty_stream(self):
        """Verifica que un flujo sin registros no lance excepciones y registre limitaciones."""
        calibrator = StatisticalCalibrator("PROF-EMPTY", "Empty", "empty.log")
        prof = calibrator.generate_profile()

        self.assertEqual(prof.data_quality["total_records_processed"], 0)
        self.assertEqual(prof.statistically_derived_parameters["activity_rate_lambda_events_per_sec"], 0.0)
        self.assertIn("No se procesaron registros para este perfil.", prof.statistical_limitations)


if __name__ == "__main__":
    unittest.main()
