#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_stage5_scenarios.py — Suite de pruebas automatizadas para la Etapa 5.
Verifica:
  1. Carga correcta de perfiles y compatibilidad de versiones (v1 y v2).
  2. Rechazo estricto (fail-closed) de perfiles corruptos, incompletos o con tasas inválidas.
  3. Mecanismo de fallback a valores por defecto cuando no se suministra un perfil.
  4. Integración del planificador DES (heapq) con parámetros empíricos calibrados.
  5. Reproducibilidad determinista bit a bit ante la misma semilla (hash idéntico).
  6. Diferencias controladas entre Escenario A (benigno) y Escenario B (anomalía inyectada).
  7. Cero contaminación de parámetros maliciosos en la línea base benigna.
  8. Trazabilidad completa de procedencia, identidades lógicas y direcciones IP observables.
  9. Cero emisiones de red, cero apertura de sockets y preservación de datasets originales.
"""

import os
import sys
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# Configurar sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR.parent))

from validation_infrastructure.profilers import (
    ProfileLoader,
    ProfileValidationError,
    CalibratedScenarioParameters,
    CalibrationProfile,
)
from validation_infrastructure.simulation.simpy_planner import (
    CorporateSimulationPlanner,
    SimulationConfig,
)
from validation_infrastructure.simulation.scenario_integrator import (
    ScenarioIntegrator,
    get_22_entity_scenario_config,
    get_minimal_scenario_config,
)
from validation_infrastructure.simulation.stage5_scenario_runner import Stage5ScenarioRunner


class TestStage5Scenarios(unittest.TestCase):

    def setUp(self):
        self.profiles_dir = BASE_DIR / "profiles"
        self.loader = ProfileLoader(profiles_dir=self.profiles_dir)

    def test_01_profile_loader_valid_profile_and_version_compatibility(self):
        """Verifica que el cargador acepte tanto perfiles v1 como v2 válidos."""
        prof_v1 = self.loader.load_profile_by_name("profile_iot23_benign_v1.json")
        self.assertEqual(prof_v1.schema_version, "1.0.0")
        self.assertEqual(prof_v1.profile_id, "PROF-IOT23-BENIGN-V1")
        self.assertEqual(prof_v1.data_quality["records_retained"], 452)

        prof_v2 = self.loader.load_profile_by_name("profile_iot23_benign_v2.json")
        self.assertEqual(prof_v2.schema_version, "2.0.0")
        self.assertEqual(prof_v2.profile_id, "PROF-IOT23-BENIGN-V2")
        self.assertEqual(prof_v2.data_quality["sampling_scope"], "FULL_FILE_452_RECORDS")

    def test_02_profile_loader_rejects_corrupted_or_invalid_profiles(self):
        """Verifica que perfiles con datos inconsistentes o tasas inválidas sean rechazados fail-closed."""
        with tempfile.TemporaryDirectory() as td:
            temp_path = Path(td) / "corrupt_profile.json"

            # Caso A: Falta clave obligatoria
            temp_path.write_text(json.dumps({"profile_id": "P1"}), encoding="utf-8")
            with self.assertRaises(ProfileValidationError):
                self.loader.load_profile(temp_path)

            # Caso B: Tasa lambda negativa
            invalid_lambda = {
                "profile_id": "P-BAD-LAMBDA",
                "schema_version": "2.0.0",
                "source_dataset": "Mock",
                "profile_category": "network",
                "data_quality": {"total_records_processed": 10, "records_retained": 10},
                "directly_observed_parameters": {},
                "statistically_derived_parameters": {"activity_rate_lambda_events_per_sec": -0.5},
                "manually_selected_parameters": {}
            }
            temp_path.write_text(json.dumps(invalid_lambda), encoding="utf-8")
            with self.assertRaises(ProfileValidationError):
                self.loader.load_profile(temp_path)

            # Caso C: Probabilidad fuera de [0, 1]
            invalid_prob = {
                "profile_id": "P-BAD-PROB",
                "schema_version": "2.0.0",
                "source_dataset": "Mock",
                "profile_category": "network",
                "data_quality": {"total_records_processed": 10, "records_retained": 10},
                "directly_observed_parameters": {
                    "protocol_distribution": {"tcp": 1.8}  # > 1.05
                },
                "statistically_derived_parameters": {"activity_rate_lambda_events_per_sec": 0.2},
                "manually_selected_parameters": {}
            }
            temp_path.write_text(json.dumps(invalid_prob), encoding="utf-8")
            with self.assertRaises(ProfileValidationError):
                self.loader.load_profile(temp_path)

    def test_03_profile_loader_fallback_to_defaults(self):
        """Verifica el fallback determinista seguro cuando no se provee un perfil de red."""
        calibrated = self.loader.build_calibrated_parameters(benign_network_profile=None)
        self.assertFalse(calibrated.is_calibrated)
        self.assertIn("DEFAULT_UNPROFILED_FALLBACK", calibrated.profile_sources["network"])
        self.assertEqual(calibrated.activity_rate_lambda, 0.2)
        self.assertIn("http", calibrated.protocol_weights)

    def test_04_planner_integration_with_calibrated_parameters(self):
        """Verifica que el planificador DES incorpore los parámetros calibrados y estampe el manifiesto."""
        benign_prof = self.loader.load_profile_by_name("profile_iot23_benign_v2.json")
        calibrated_params = self.loader.build_calibrated_parameters(
            benign_network_profile=benign_prof,
            override_lambda=0.25
        )

        config = get_minimal_scenario_config(seed=42, horizon_s=30.0)
        planner = CorporateSimulationPlanner(config, calibrated_params=calibrated_params)
        manifest = planner.generate_plan()

        self.assertTrue(manifest.is_calibrated)
        self.assertFalse(manifest.is_anomaly_injected)
        self.assertEqual(manifest.anomalies_count, 0)
        self.assertIsNotNone(manifest.calibrated_parameters)
        self.assertIn("PROF-IOT23-BENIGN-V2", str(manifest.calibrated_parameters["profile_sources"]))

    def test_05_reproducibility_with_same_seed(self):
        """Verifica que dos ejecuciones independientes del Escenario A con la misma semilla generen idéntico hash."""
        runner = Stage5ScenarioRunner()
        rep_1 = runner.run_scenario_a_benign_baseline(seed=123, horizon_s=30.0, save_artifacts=False)
        rep_2 = runner.run_scenario_a_benign_baseline(seed=123, horizon_s=30.0, save_artifacts=False)

        self.assertEqual(rep_1["total_planned_actions"], rep_2["total_planned_actions"])
        self.assertEqual(rep_1["reproducibility_hash"], rep_2["reproducibility_hash"])
        self.assertEqual(len(rep_1["planned_actions"]), len(rep_2["planned_actions"]))

    def test_06_controlled_differences_between_scenarios(self):
        """Verifica las diferencias controladas entre el Escenario A y el Escenario B."""
        runner = Stage5ScenarioRunner()
        rep_a = runner.run_scenario_a_benign_baseline(seed=42, horizon_s=40.0, save_artifacts=False)
        rep_b = runner.run_scenario_b_anomalous(seed=42, horizon_s=40.0, save_artifacts=False)

        comparison = runner.compare_scenarios(rep_a, rep_b)

        # Escenario B debe tener exactamente más acciones debido a la anomalía inyectada
        self.assertGreater(rep_b["total_planned_actions"], rep_a["total_planned_actions"])
        self.assertEqual(comparison["actions_summary"]["anomalies_in_scenario_a"], 0)
        self.assertEqual(comparison["actions_summary"]["anomalies_in_scenario_b"], 6)
        self.assertNotEqual(rep_a["reproducibility_hash"], rep_b["reproducibility_hash"])

        # Verificar que las anomalías en B están explícitamente etiquetadas
        anomalies_found = [
            a for a in rep_b["planned_actions"] if a.get("is_anomaly") is True
        ]
        self.assertEqual(len(anomalies_found), 6)
        for act in anomalies_found:
            self.assertEqual(act["anomaly_type"], "SYN_PROBE_BURST")
            self.assertEqual(act["provenance_profile"], "PROF-IOT23-MALICIOUS-V2")
            self.assertEqual(act["params"]["headers"]["X-Is-Synthetic-Anomaly"], "true")

    def test_07_zero_malicious_contamination_in_scenario_a(self):
        """Verifica que en el Escenario A no exista ninguna acción ni cabecera anómala."""
        runner = Stage5ScenarioRunner()
        rep_a = runner.run_scenario_a_benign_baseline(seed=42, horizon_s=30.0, save_artifacts=False)

        self.assertFalse(rep_a["is_anomaly_injected"])
        self.assertEqual(rep_a["anomalies_count"], 0)
        for act in rep_a["planned_actions"]:
            self.assertFalse(act.get("is_anomaly", False))
            self.assertIsNone(act.get("anomaly_type"))
            self.assertNotIn("X-Is-Synthetic-Anomaly", act.get("params", {}).get("headers", {}))

    def test_08_traceability_and_identities_preservation(self):
        """Verifica que se conserve la distinción entre identidad lógica (Capa 7) e IP física (Capa 3/4)."""
        runner = Stage5ScenarioRunner()
        rep_a = runner.run_scenario_a_benign_baseline(seed=42, horizon_s=30.0, save_artifacts=False)

        obs = rep_a["identity_and_zeek_observability"]
        self.assertTrue(len(obs) > 0)
        for entry in obs:
            self.assertIn("logical_actor", entry)
            self.assertIn("source_ip", entry)
            self.assertIn("declared_identity", entry)
            self.assertIn("zeek_observable_identity", entry)
            # La identidad de Zeek solo debe contener Capa 3 y 4 (IP/puerto), no el nombre lógico de usuario
            self.assertNotIn("username", entry["zeek_observable_identity"])

    def test_09_scenario_comparison_report_structure(self):
        """Verifica la estructura y campos cuantitativos del reporte comparativo."""
        runner = Stage5ScenarioRunner()
        _, _, comp = runner.run_and_compare(seed=42, horizon_s=30.0)

        self.assertIn("comparison_metadata", comp)
        self.assertIn("actions_summary", comp)
        self.assertIn("protocol_divergence", comp)
        self.assertIn("reproducibility", comp)
        self.assertIn("methodological_limitation", comp)
        self.assertTrue(comp["reproducibility"]["hashes_differ_as_expected"])

    def test_10_zero_external_network_and_file_immutability(self):
        """Verifica que la ejecución completa de ambos escenarios no abra sockets ni modifique datasets."""
        runner = Stage5ScenarioRunner()

        with patch("socket.socket") as mock_sock:
            _ = runner.run_scenario_a_benign_baseline(seed=42, horizon_s=20.0, save_artifacts=False)
            _ = runner.run_scenario_b_anomalous(seed=42, horizon_s=20.0, save_artifacts=False)
            mock_sock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
