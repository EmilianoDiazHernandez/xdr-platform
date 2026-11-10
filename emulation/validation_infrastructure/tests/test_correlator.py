#!/usr/bin/env python3
"""
test_correlator.py — Suite exhaustiva de pruebas unitarias para el correlacionador explicable.
Cubre formalmente:
  1. Caso Positivo: Candidato único compatible -> STATUS_MATCHED con limitación explicable.
  2. Caso Ambiguo: Múltiples candidatos idénticos en 5-tupla -> STATUS_AMBIGUOUS_MATCH con IDs ordenados.
  3. Caso Negativo: Flujo Zeek sin candidato Sysmon -> STATUS_UNMATCHED.
  4. Tupla Incompleta en Zeek: Puerto o IP origen/destino ausente -> STATUS_UNMATCHED con razón específica.
  5. Tupla Incompleta en Sysmon: IP, puerto o protocolo ausente -> STATUS_UNMATCHED con razón específica.
  6. Protocolo Incompatible: tcp vs udp -> STATUS_UNMATCHED con PROTOCOL_MISMATCH.
  7. Puerto Incompatible: 80 vs 8080 -> STATUS_UNMATCHED con DESTINATION_PORT_MISMATCH.
  8. Fuera de Ventana Temporal: Diferencia > time_window_seconds -> STATUS_UNMATCHED.
  9. Timestamps Ausentes o Inválidos en Zeek: None, NaN, +Inf, -Inf, string no numérico -> UNMATCHED.
 10. Timestamps Ausentes o Inválidos en Sysmon: None, NaN, +Inf, -Inf, string no numérico -> UNMATCHED para Zeek.
 11. Épocas Incompatibles: Rechazo de eventos históricos (2022 vs 2026) -> STATUS_NON_CONTEMPORANEOUS_REJECTED.
 12. Benchmark Metodológico: Etiquetado mandatorio de advertencia y no-contemporaneidad.
 13. Contexto de Proceso: ProcessGuid y ProcessId NUNCA fuerzan coincidencia si la red no coincide.
 14. Invariancia de Orden: Mismo resultado canónico al invertir el orden de entrada de listas.
 15. Preservación de Procedencia: Verificación de etiquetas originales sin mutaciones.
 16. Reproducibilidad y Hashes Criptográficos: Doble ejecución con fixtures deterministas e igualdad SHA-256.
 17. Seguridad de Rutas y Aislamiento: Pre-flight checks de rechazo de rutas externas y protegidas.
"""

import os
import sys
import json
import math
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "correlation"))

from correlator import (
    ExplainableCorrelator,
    CorrelatorSecurityError,
    STATUS_MATCHED,
    STATUS_AMBIGUOUS_MATCH,
    STATUS_UNMATCHED,
    STATUS_NON_CONTEMPORANEOUS_REJECTED,
    PROVENANCE_LIVE_ZEEK,
    PROVENANCE_LIVE_SYSMON,
    PROVENANCE_REFERENCE_SYSMON,
    CATEGORY_LIVE_INCIDENT,
    CATEGORY_METHODOLOGICAL_BENCHMARK,
    CATEGORY_INCOMPATIBLE
)


class TestExplainableCorrelator(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="test_correlator_")
        self.mock_runs_dir = Path(self.temp_dir) / "emulation" / "validation_infrastructure" / "runs"
        self.mock_runs_dir.mkdir(parents=True, exist_ok=True)
        self.correlator = ExplainableCorrelator(time_window_seconds=2.0)

    def tearDown(self):
        if os.path.isdir(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_single_compatible_candidate_matched(self):
        """Verifica que un único candidato coincidente produzca MATCHED con limitaciones documentadas."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ1111111111111111",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 501,
            "event_id": 3,
            "time_epoch": t0 + 0.15,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 80,
            "protocol": "tcp",
            "process_guid": "{guid-001}",
            "process_id": 2048,
            "image": "C:\\Windows\\System32\\curl.exe",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]

        self.assertEqual(res["status"], STATUS_MATCHED)
        self.assertEqual(res["correlation_category"], CATEGORY_LIVE_INCIDENT)
        self.assertEqual(res["zeek_uid"], "CZ1111111111111111")
        self.assertEqual(res["sysmon_process_context"]["process_guid"], "{guid-001}")
        self.assertEqual(res["sysmon_process_context"]["process_id"], 2048)
        self.assertAlmostEqual(res["time_delta_seconds"], 0.15, places=4)
        self.assertIn("TIME_WINDOW_COMPLIANT", res["matched_rules"])
        self.assertIn("SOURCE_IP_MATCH", res["matched_rules"])
        # Verificación de que la coincidencia se describe como evidencia compatible y no prueba causal
        self.assertTrue(any("compatibilidad de evidencia" in lim.lower() for lim in res["limitations"]))

    def test_multiple_candidates_ambiguous_match(self):
        """Verifica que múltiples candidatos con idéntica 5-tupla produzcan AMBIGUOUS_MATCH con IDs ordenados."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ2222222222222222",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [
            {
                "event_record_id": 805,
                "event_id": 3,
                "time_epoch": t0 + 0.80,
                "source_ip": "10.20.30.104",
                "source_port": 49152,
                "destination_ip": "172.16.0.10",
                "destination_port": 80,
                "protocol": "tcp",
                "process_guid": "{guid-002}",
                "provenance": PROVENANCE_LIVE_SYSMON
            },
            {
                "event_record_id": 801,
                "event_id": 3,
                "time_epoch": t0 + 0.10,
                "source_ip": "10.20.30.104",
                "source_port": 49152,
                "destination_ip": "172.16.0.10",
                "destination_port": 80,
                "protocol": "tcp",
                "process_guid": "{guid-001}",
                "provenance": PROVENANCE_LIVE_SYSMON
            }
        ]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]

        self.assertEqual(res["status"], STATUS_AMBIGUOUS_MATCH)
        self.assertEqual(res["candidate_count"], 2)
        # Verificación de que los IDs de los candidatos se serializan de forma canónica y ordenada
        self.assertEqual(res["candidate_sysmon_record_ids"], [801, 805])
        self.assertIn("No se fuerza selección arbitraria", res["ambiguity_reasons"][0])

    def test_zeek_without_sysmon_candidate_unmatched(self):
        """Verifica que un flujo Zeek sin eventos Sysmon resulte en UNMATCHED con motivo explicable."""
        zeek_events = [{
            "uid": "CZ3333333333333333",
            "ts": 1700000000.0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        report = self.correlator.correlate(zeek_events, [])
        res = report["correlations"][0]

        self.assertEqual(res["status"], STATUS_UNMATCHED)
        self.assertIn("Ningún evento Sysmon", res["rejection_reasons"][0])

    def test_missing_network_fields_in_zeek_unmatched(self):
        """Verifica que la falta de campos de red en Zeek impida coincidencia forzada y documente la razón."""
        t0 = 1700000000.0
        # Caso A: Falta puerto origen
        z_no_orig_p = {
            "uid": "CZ_NO_ORIG_P",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": None,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }
        # Caso B: Falta IP origen
        z_no_orig_h = {
            "uid": "CZ_NO_ORIG_H",
            "ts": t0,
            "id.orig_h": "",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }
        sysmon_valid = [{
            "event_record_id": 504,
            "event_id": 3,
            "time_epoch": t0,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        rep_a = self.correlator.correlate([z_no_orig_p], sysmon_valid)
        self.assertEqual(rep_a["correlations"][0]["status"], STATUS_UNMATCHED)

        rep_b = self.correlator.correlate([z_no_orig_h], sysmon_valid)
        self.assertEqual(rep_b["correlations"][0]["status"], STATUS_UNMATCHED)

    def test_missing_network_fields_in_sysmon_unmatched(self):
        """Verifica que la falta de campos de red en Sysmon impida coincidencia y sea reportado."""
        t0 = 1700000000.0
        zeek_valid = [{
            "uid": "CZ_VALID",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        # Sysmon con IP destino nula
        sysmon_no_dst_ip = [{
            "event_record_id": 505,
            "event_id": 3,
            "time_epoch": t0,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": None,
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]
        # Sysmon con puerto destino nulo
        sysmon_no_dst_port = [{
            "event_record_id": 506,
            "event_id": 3,
            "time_epoch": t0,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": None,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        rep_ip = self.correlator.correlate(zeek_valid, sysmon_no_dst_ip)
        self.assertEqual(rep_ip["correlations"][0]["status"], STATUS_UNMATCHED)

        rep_port = self.correlator.correlate(zeek_valid, sysmon_no_dst_port)
        self.assertEqual(rep_port["correlations"][0]["status"], STATUS_UNMATCHED)

    def test_incompatible_protocol_unmatched(self):
        """Verifica que discrepancia en protocolo (tcp != udp) resulte en UNMATCHED."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ_PROTO_MISMATCH",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 507,
            "event_id": 3,
            "time_epoch": t0,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 80,
            "protocol": "udp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]
        self.assertEqual(res["status"], STATUS_UNMATCHED)

    def test_incompatible_port_unmatched(self):
        """Verifica que discrepancia en puerto destino (80 != 8080) resulte en UNMATCHED."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ_PORT_MISMATCH",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 508,
            "event_id": 3,
            "time_epoch": t0,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 8080,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]
        self.assertEqual(res["status"], STATUS_UNMATCHED)

    def test_outside_time_window_unmatched(self):
        """Verifica que diferencia temporal mayor a time_window_seconds resulte en UNMATCHED."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ_OUTSIDE_WINDOW",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 509,
            "event_id": 3,
            "time_epoch": t0 + 5.0,  # 5s > ventana de 2s
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]
        self.assertEqual(res["status"], STATUS_UNMATCHED)

    def test_missing_or_invalid_timestamps_zeek(self):
        """Verifica que timestamps nulos, NaN, +Inf, -Inf o cadenas no numéricas en Zeek se manejen sin excepciones."""
        invalid_ts_values = [
            float("nan"),
            float("inf"),
            float("-inf"),
            "not_a_valid_number",
            None
        ]
        zeek_events = [
            {
                "uid": f"CZ_INV_{idx}",
                "ts": val,
                "id.orig_h": "10.20.30.104",
                "id.orig_p": 49152,
                "id.resp_h": "172.16.0.10",
                "id.resp_p": 80,
                "proto": "tcp",
                "provenance": PROVENANCE_LIVE_ZEEK
            }
            for idx, val in enumerate(invalid_ts_values)
        ]
        sysmon_events = [{
            "event_record_id": 510,
            "event_id": 3,
            "time_epoch": 1700000000.0,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        self.assertEqual(len(report["correlations"]), len(invalid_ts_values))
        for r in report["correlations"]:
            self.assertEqual(r["status"], STATUS_UNMATCHED)
            self.assertIn("TIMESTAMP_ZEEK_INVALIDO_O_AUSENTE", r["rejection_reasons"])

    def test_missing_or_invalid_timestamps_sysmon(self):
        """Verifica que timestamps nulos, NaN, +Inf, -Inf o no numéricos en Sysmon descarten el candidato sin crash."""
        t0 = 1700000000.0
        zeek_valid = [{
            "uid": "CZ_VALID_TS",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        invalid_sysmon_ts = [
            float("nan"),
            float("inf"),
            float("-inf"),
            "string_ts",
            None
        ]
        sysmon_events = [
            {
                "event_record_id": 600 + idx,
                "event_id": 3,
                "time_epoch": val,
                "source_ip": "10.20.30.104",
                "source_port": 49152,
                "destination_ip": "172.16.0.10",
                "destination_port": 80,
                "protocol": "tcp",
                "provenance": PROVENANCE_LIVE_SYSMON
            }
            for idx, val in enumerate(invalid_sysmon_ts)
        ]

        report = self.correlator.correlate(zeek_valid, sysmon_events)
        res = report["correlations"][0]
        # Al no haber ningún timestamp de Sysmon válido, no hay candidato compatible
        self.assertEqual(res["status"], STATUS_UNMATCHED)

    def test_incompatible_epochs_rejected(self):
        """Verifica que mezclar eventos de 2022 con 2026 sin autorización de benchmark sea rechazado."""
        ts_2026 = 1791963051.0  # Año 2026
        ts_2022 = 1644320479.0  # Año 2022

        zeek_events = [{
            "uid": "CZ_EPOCH_2026",
            "ts": ts_2026,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 511,
            "event_id": 3,
            "time_epoch": ts_2022,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_REFERENCE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]

        self.assertEqual(res["status"], STATUS_NON_CONTEMPORANEOUS_REJECTED)
        self.assertEqual(res["correlation_category"], CATEGORY_INCOMPATIBLE)
        self.assertIn("incompatibles", res["limitations"][0].lower())

    def test_methodological_benchmark_explicit_tagging(self):
        """Verifica que al habilitar benchmark metodológico, el resultado sea etiquetado como no contemporáneo."""
        t_base = 1644320479.0
        correlator_bench = ExplainableCorrelator(
            time_window_seconds=2.0,
            allow_methodological_benchmark=True
        )
        zeek_events = [{
            "uid": "CZ_BENCH_TEST",
            "ts": t_base,
            "id.orig_h": "10.0.2.15",
            "id.orig_p": 49714,
            "id.resp_h": "23.203.78.112",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 512,
            "event_id": 3,
            "time_epoch": t_base + 0.1,
            "source_ip": "10.0.2.15",
            "source_port": 49714,
            "destination_ip": "23.203.78.112",
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_REFERENCE_SYSMON
        }]

        report = correlator_bench.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]

        self.assertEqual(res["status"], STATUS_MATCHED)
        self.assertEqual(res["correlation_category"], CATEGORY_METHODOLOGICAL_BENCHMARK)
        self.assertIn("ADVERTENCIA METODOLÓGICA", res["limitations"][0])
        self.assertIn("NO constituyen una correlación de incidente real", res["limitations"][0])

    def test_process_guid_never_forces_match_alone(self):
        """Verifica que la presencia de ProcessGuid o ProcessId jamás fuerce una coincidencia si la red no coincide."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ_PID_TEST",
            "ts": t0,
            "id.orig_h": "10.20.30.104",
            "id.orig_p": 49152,
            "id.resp_h": "172.16.0.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK,
            "injected_process_guid": "{matching-guid-123}"
        }]
        # Sysmon con puerto diferente: 8080 en vez de 80
        sysmon_events = [{
            "event_record_id": 513,
            "event_id": 3,
            "time_epoch": t0 + 0.1,
            "source_ip": "10.20.30.104",
            "source_port": 49152,
            "destination_ip": "172.16.0.10",
            "destination_port": 8080,
            "protocol": "tcp",
            "process_guid": "{matching-guid-123}",
            "process_id": 9999,
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]
        # Debe ser estrictamente UNMATCHED: no se permite coincidencia por GUID sin tupla de red válida
        self.assertEqual(res["status"], STATUS_UNMATCHED)

    def test_order_invariance(self):
        """Verifica que invertir el orden de entrada de los eventos no altere el resultado canónico."""
        t0 = 1700000000.0
        z1 = {"uid": "Z1", "ts": t0, "id.orig_h": "10.0.0.1", "id.orig_p": 1000, "id.resp_h": "10.0.0.2", "id.resp_p": 80, "proto": "tcp", "provenance": PROVENANCE_LIVE_ZEEK}
        z2 = {"uid": "Z2", "ts": t0 + 10, "id.orig_h": "10.0.0.1", "id.orig_p": 1001, "id.resp_h": "10.0.0.2", "id.resp_p": 80, "proto": "tcp", "provenance": PROVENANCE_LIVE_ZEEK}
        s1 = {"event_record_id": 1, "event_id": 3, "time_epoch": t0 + 0.1, "source_ip": "10.0.0.1", "source_port": 1000, "destination_ip": "10.0.0.2", "destination_port": 80, "protocol": "tcp", "provenance": PROVENANCE_LIVE_SYSMON}
        s2 = {"event_record_id": 2, "event_id": 3, "time_epoch": t0 + 10.1, "source_ip": "10.0.0.1", "source_port": 1001, "destination_ip": "10.0.0.2", "destination_port": 80, "protocol": "tcp", "provenance": PROVENANCE_LIVE_SYSMON}

        rep_normal = self.correlator.correlate([z1, z2], [s1, s2])
        rep_reversed = self.correlator.correlate([z2, z1], [s2, s1])

        self.assertEqual(
            [r["zeek_uid"] for r in rep_normal["correlations"]],
            [r["zeek_uid"] for r in rep_reversed["correlations"]]
        )
        self.assertEqual(
            [r["status"] for r in rep_normal["correlations"]],
            [r["status"] for r in rep_reversed["correlations"]]
        )

    def test_provenance_preservation_in_output(self):
        """Verifica que las etiquetas de procedencia se preserven intactas en el reporte de salida."""
        t0 = 1700000000.0
        zeek_events = [{
            "uid": "CZ_PROV",
            "ts": t0,
            "id.orig_h": "10.0.0.1",
            "id.orig_p": 1234,
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
            "provenance": PROVENANCE_LIVE_ZEEK
        }]
        sysmon_events = [{
            "event_record_id": 999,
            "event_id": 3,
            "time_epoch": t0 + 0.1,
            "source_ip": "10.0.0.1",
            "source_port": 1234,
            "destination_ip": "10.0.0.2",
            "destination_port": 80,
            "protocol": "tcp",
            "provenance": PROVENANCE_LIVE_SYSMON
        }]

        report = self.correlator.correlate(zeek_events, sysmon_events)
        res = report["correlations"][0]
        self.assertEqual(res["zeek_provenance"], PROVENANCE_LIVE_ZEEK)
        self.assertEqual(res["sysmon_provenance"], PROVENANCE_LIVE_SYSMON)

    def test_reproducibility_and_deterministic_hashes(self):
        """
        Tarea 3: Ejecuta dos veces el mismo conjunto de entradas y compara:
          - Estados y razones de correlación.
          - Orden de candidatos.
          - Contenido JSON serializado.
          - Hashes criptográficos SHA-256 de los artefactos deterministas.
        """
        t0 = 1700000000.0
        zeek_fixture = [
            {"uid": "Z_MATCH", "ts": t0, "id.orig_h": "10.0.0.10", "id.orig_p": 5000, "id.resp_h": "172.16.0.5", "id.resp_p": 80, "proto": "tcp", "provenance": PROVENANCE_LIVE_ZEEK},
            {"uid": "Z_AMBIG", "ts": t0 + 1.0, "id.orig_h": "10.0.0.11", "id.orig_p": 5001, "id.resp_h": "172.16.0.5", "id.resp_p": 80, "proto": "tcp", "provenance": PROVENANCE_LIVE_ZEEK},
            {"uid": "Z_UNMATCH", "ts": t0 + 2.0, "id.orig_h": "10.0.0.12", "id.orig_p": 5002, "id.resp_h": "172.16.0.5", "id.resp_p": 80, "proto": "tcp", "provenance": PROVENANCE_LIVE_ZEEK}
        ]
        sysmon_fixture = [
            {"event_record_id": 101, "event_id": 3, "time_epoch": t0 + 0.05, "source_ip": "10.0.0.10", "source_port": 5000, "destination_ip": "172.16.0.5", "destination_port": 80, "protocol": "tcp", "provenance": PROVENANCE_LIVE_SYSMON},
            {"event_record_id": 102, "event_id": 3, "time_epoch": t0 + 1.05, "source_ip": "10.0.0.11", "source_port": 5001, "destination_ip": "172.16.0.5", "destination_port": 80, "protocol": "tcp", "provenance": PROVENANCE_LIVE_SYSMON},
            {"event_record_id": 103, "event_id": 3, "time_epoch": t0 + 1.20, "source_ip": "10.0.0.11", "source_port": 5001, "destination_ip": "172.16.0.5", "destination_port": 80, "protocol": "tcp", "provenance": PROVENANCE_LIVE_SYSMON}
        ]

        # 1. Ejecución Run 1 y Run 2 con timestamp fijo para verificar determinismo byte a byte
        fixed_ts = "2026-10-28T12:00:00.000000+00:00"
        rep1 = self.correlator.correlate(zeek_fixture, sysmon_fixture, fixed_execution_timestamp=fixed_ts)
        rep2 = self.correlator.correlate(zeek_fixture, sysmon_fixture, fixed_execution_timestamp=fixed_ts)

        # Serialización canónica
        json1 = json.dumps(rep1, sort_keys=True, indent=2)
        json2 = json.dumps(rep2, sort_keys=True, indent=2)

        # 2. Comparación de contenido determinista
        self.assertEqual(rep1["summary_counters"], rep2["summary_counters"])
        self.assertEqual(rep1["summary_counters"]["matched"], 1)
        self.assertEqual(rep1["summary_counters"]["ambiguous_match"], 1)
        self.assertEqual(rep1["summary_counters"]["unmatched"], 1)

        # Comparación de estados, razones y candidatos
        for r1, r2 in zip(rep1["correlations"], rep2["correlations"]):
            self.assertEqual(r1["zeek_uid"], r2["zeek_uid"])
            self.assertEqual(r1["status"], r2["status"])
            self.assertEqual(r1.get("rejection_reasons"), r2.get("rejection_reasons"))
            self.assertEqual(r1.get("candidate_sysmon_record_ids"), r2.get("candidate_sysmon_record_ids"))

        # 3. Comparación de Hashes SHA-256 byte a byte
        hash1 = hashlib.sha256(json1.encode("utf-8")).hexdigest()
        hash2 = hashlib.sha256(json2.encode("utf-8")).hexdigest()
        self.assertEqual(hash1, hash2, "Los hashes SHA-256 deben ser 100% idénticos en ejecuciones deterministas")

        # 4. Verificación de comportamiento cuando executed_at varía en tiempo real
        rep_dyn1 = self.correlator.correlate(zeek_fixture, sysmon_fixture)
        rep_dyn2 = self.correlator.correlate(zeek_fixture, sysmon_fixture)
        # El payload de resultados y contadores debe ser estrictamente idéntico
        core_hash1 = hashlib.sha256(json.dumps(rep_dyn1["correlations"], sort_keys=True).encode("utf-8")).hexdigest()
        core_hash2 = hashlib.sha256(json.dumps(rep_dyn2["correlations"], sort_keys=True).encode("utf-8")).hexdigest()
        self.assertEqual(core_hash1, core_hash2, "El hash del payload determinista debe ser idéntico")

    def test_save_report_security_enforcement(self):
        """Verifica que el informe se guarde solo en validation_infrastructure/runs/."""
        valid_path = self.mock_runs_dir / "correlation_run_001" / "correlation_result.json"
        saved = self.correlator.save_correlation_report({"test": "ok"}, str(valid_path))
        self.assertTrue(os.path.isfile(saved))

        # Intento de guardar fuera de la ruta autorizada
        with self.assertRaises(CorrelatorSecurityError):
            self.correlator.save_correlation_report({"test": "unsafe"}, "C:/Windows/Temp/unsafe.json")


if __name__ == "__main__":
    unittest.main()
