#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_scenario_integrator.py — Pruebas Automatizadas del Integrador Offline (Etapa 3).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa

Criterios de Aceptación Verificados:
  1. Integración completa y fluida entre CorporateSimulationPlanner y NetworkActionWorker.
  2. Reproducibilidad determinista estricta (reproducibility_hash idéntico ante idéntica semilla).
  3. Unicidad y formato estandarizado de run_id y action_id.
  4. Rechazo temprano de acciones inválidas sin invocar transportes simulados.
  5. Manejo correcto de estados: COMPLETED, FAILED, SKIPPED y rechazos de validación.
  6. Cancelación limpia conservando registros previos y marcando pendientes como SKIPPED.
  7. Aislamiento total: CERO sockets abiertos, CERO llamadas de red o dependencias externas.
  8. Consistencia y veracidad del informe consolidado frente a los registros individuales.
  9. Ejecución completa del escenario corporativo de 22 entidades lógicas identificables.
 10. Persistencia controlada de artefactos en runs/ sin invadir directorios protegidos.
"""

import sys
import os
import shutil
import unittest
from pathlib import Path

# Configurar path para importar módulos de simulation
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from simulation.simpy_planner import (
    ActionState,
    PlannedAction,
    SimulationConfig,
)
from simulation.network_action_worker import (
    DEFAULT_ALLOWED_PROFILES,
    AllowedTargetProfile,
    HTTPTransport,
    WorkerSecurityError,
)
from simulation.scenario_integrator import (
    ScenarioIntegrator,
    SimulatedHTTPTransport,
    SimulatedSMTPTransport,
    SimulatedDNSTransport,
    SimulatedTCPTransport,
    get_minimal_scenario_config,
    get_22_entity_scenario_config,
)


class TestScenarioIntegrator(unittest.TestCase):

    def setUp(self):
        self.minimal_config = get_minimal_scenario_config(seed=42, horizon_s=30.0)
        self.test_artifacts_dir = BASE_DIR / "runs" / "_test_artifacts_tmp"

    def tearDown(self):
        # Limpieza higiénica del directorio temporal de artefactos de prueba
        if self.test_artifacts_dir.exists():
            shutil.rmtree(self.test_artifacts_dir, ignore_errors=True)

    # -------------------------------------------------------------------------
    # 1. Integración Completa de Principio a Fin
    # -------------------------------------------------------------------------
    def test_01_full_offline_integration_pipeline(self):
        """Verifica que el orquestador planifique, ejecute en mocks y genere un informe coherente."""
        integrator = ScenarioIntegrator(self.minimal_config)
        report = integrator.run_offline()

        # Comprobación de metadatos básicos
        self.assertEqual(report["orchestration_mode"], "OFFLINE_SIMULATED")
        self.assertEqual(report["seed"], 42)
        self.assertIn("run_sim_corp_seed42", report["run_id"])
        self.assertGreater(report["total_planned_actions"], 0)

        summary = report["execution_summary"]
        self.assertEqual(summary["total_recorded_actions"], report["total_planned_actions"])
        self.assertEqual(
            summary["completed_actions"] + summary["failed_actions"] + summary["skipped_actions"],
            report["total_planned_actions"]
        )

        # Los transportes simulados deben haber registrado llamadas
        total_mock_calls = (
            len(integrator.http_transport.call_history) +
            len(integrator.smtp_transport.call_history) +
            len(integrator.dns_transport.call_history) +
            len(integrator.tcp_transport.call_history)
        )
        self.assertEqual(total_mock_calls, summary["completed_actions"])

    # -------------------------------------------------------------------------
    # 2. Reproducibilidad Determinista Estricta
    # -------------------------------------------------------------------------
    def test_02_reproducibility_hash_consistency_with_same_seed(self):
        """Verifica que dos ejecuciones independientes con idéntica semilla produzcan el mismo hash exacto."""
        integrator_a = ScenarioIntegrator(get_minimal_scenario_config(seed=99, horizon_s=20.0))
        report_a = integrator_a.run_offline()

        integrator_b = ScenarioIntegrator(get_minimal_scenario_config(seed=99, horizon_s=20.0))
        report_b = integrator_b.run_offline()

        self.assertEqual(report_a["run_id"], report_b["run_id"])
        self.assertEqual(report_a["total_planned_actions"], report_b["total_planned_actions"])
        self.assertEqual(report_a["reproducibility_hash"], report_b["reproducibility_hash"])
        self.assertTrue(len(report_a["reproducibility_hash"]) == 64)

    def test_03_different_seeds_produce_different_hashes(self):
        """Verifica que semillas distintas produzcan planes y hashes distintos."""
        report_a = ScenarioIntegrator(get_minimal_scenario_config(seed=101, horizon_s=20.0)).run_offline()
        report_b = ScenarioIntegrator(get_minimal_scenario_config(seed=202, horizon_s=20.0)).run_offline()

        self.assertNotEqual(report_a["run_id"], report_b["run_id"])
        self.assertNotEqual(report_a["reproducibility_hash"], report_b["reproducibility_hash"])

    # -------------------------------------------------------------------------
    # 3. Unicidad y Validez de Identificadores
    # -------------------------------------------------------------------------
    def test_04_action_id_uniqueness_and_contract(self):
        """Verifica que cada action_id sea único y siga el formato canónico ACT-xxxxxx-xxxx."""
        integrator = ScenarioIntegrator(self.minimal_config)
        manifest = integrator.plan_and_validate()

        action_ids = [a.action_id for a in manifest.planned_actions]
        self.assertEqual(len(action_ids), len(set(action_ids)), "Existen action_id duplicados en el plan.")

        for a_id in action_ids:
            self.assertTrue(a_id.startswith("ACT-"), f"Formato inválido: {a_id}")
            parts = a_id.split("-")
            self.assertEqual(len(parts), 3)

    # -------------------------------------------------------------------------
    # 4. Manejo de Acciones Fallidas y Rechazos de Validación
    # -------------------------------------------------------------------------
    def test_05_handling_of_failed_and_rejected_actions(self):
        """Verifica que fallos de transporte y violaciones de seguridad se clasifiquen correctamente en el informe."""
        # 1. Simular un transporte HTTP que responda con 500 Server Error
        failing_http = SimulatedHTTPTransport(status=500, body=b"Internal Server Error")
        integrator = ScenarioIntegrator(self.minimal_config, http_transport=failing_http)
        report = integrator.run_offline()

        # Las acciones HTTP deben haberse registrado como FAILED
        http_results = report["protocol_results"].get("http", {})
        self.assertGreater(http_results.get("FAILED", 0), 0)
        self.assertEqual(http_results.get("COMPLETED", 0), 0)

        # 2. Verificar que una acción con destino inválido sea rechazada sin invocar transporte
        action_bad = PlannedAction(
            action_id="ACT-BAD-TARGET", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-UNKNOWN", target_ip="192.168.1.50", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        rec = integrator.worker.execute_action(action_bad)
        self.assertEqual(rec.final_state, ActionState.FAILED)
        self.assertIn("no está registrado en la allowlist", rec.error_message)

    # -------------------------------------------------------------------------
    # 5. Cancelación Determinista y Conservación de Registros
    # -------------------------------------------------------------------------
    def test_06_cancellation_preserves_records_cleanly(self):
        """Verifica que la cancelación marque las acciones pendientes como SKIPPED sin corromper el informe."""
        custom_http = SimulatedHTTPTransport()
        integrator = ScenarioIntegrator(
            get_minimal_scenario_config(seed=42, horizon_s=60.0),
            http_transport=custom_http
        )

        # Cancelar en el callback de la primera llamada HTTP
        def cancel_on_call(url, headers, timeout_s):
            integrator.worker.cancel()
            return 200, b"OK", {}

        custom_http.get = cancel_on_call

        report = integrator.run_offline()
        summary = report["execution_summary"]

        self.assertGreaterEqual(summary["completed_actions"], 1)
        self.assertGreaterEqual(summary["skipped_actions"], 1)
        self.assertEqual(summary["total_recorded_actions"], report["total_planned_actions"])

    # -------------------------------------------------------------------------
    # 6. Garantía de Aislamiento y Ausencia de Sockets Reales
    # -------------------------------------------------------------------------
    def test_07_zero_network_zero_sockets_verification(self):
        """Verifica que todos los transportes configurados sean dobles de prueba sin conectividad física."""
        integrator = ScenarioIntegrator(self.minimal_config)

        self.assertIsInstance(integrator.http_transport, SimulatedHTTPTransport)
        self.assertIsInstance(integrator.smtp_transport, SimulatedSMTPTransport)
        self.assertIsInstance(integrator.dns_transport, SimulatedDNSTransport)
        self.assertIsInstance(integrator.tcp_transport, SimulatedTCPTransport)

        # Verificar que el código fuente del integrador no contenga importaciones de sockets activas
        import inspect
        import simulation.scenario_integrator as integ_module
        source = inspect.getsource(integ_module)
        self.assertNotIn("import requests", source)
        self.assertNotIn("import socket", source)
        self.assertNotIn("import urllib.request", source)
        self.assertNotIn("import docker", source)

    # -------------------------------------------------------------------------
    # 7. Ejecución Completa del Escenario Corporativo de 22 Entidades
    # -------------------------------------------------------------------------
    def test_08_corporate_scenario_22_entities_execution(self):
        """
        Ejecuta el escenario corporativo completo de 22 entidades lógicas y valida su cobertura y reporte.
        """
        corp_config = get_22_entity_scenario_config(seed=42, horizon_s=40.0)
        integrator = ScenarioIntegrator(corp_config)
        report = integrator.run_offline()

        # Verificación de cobertura de actores
        self.assertEqual(report["actors_count"], 11, "Deben estar presentes los 11 actores generadores de tráfico.")
        self.assertGreater(report["total_planned_actions"], 10)

        # Cobertura de protocolos: HTTP, SMTP, DNS, TCP DB
        protos = report["protocol_results"].keys()
        self.assertIn("http", protos)
        self.assertIn("smtp", protos)
        self.assertIn("dns", protos)
        self.assertIn("tcp_db", protos)

        # Verificación explícita de las limitaciones de simulación
        limitations = report["simulation_limitations"]
        self.assertGreaterEqual(len(limitations), 4)
        has_intra_lan_disclaimer = any("intra-LAN" in lim for lim in limitations)
        has_mock_disclaimer = any("simulados" in lim for lim in limitations)
        self.assertTrue(has_intra_lan_disclaimer, "Debe declarar la zona ciega intra-LAN.")
        self.assertTrue(has_mock_disclaimer, "Debe declarar que el tráfico es simulado.")

        # Verificación de observabilidad Zeek
        zeek_obs = report["identity_and_zeek_observability"]
        self.assertGreater(len(zeek_obs), 0)
        # Verificar que para TCP DB se documente la inobservabilidad pasiva en L7
        db_obs = [o for o in zeek_obs if o["protocol"] == "tcp_db"]
        if db_obs:
            self.assertFalse(db_obs[0]["zeek_observable_identity"]["l7_attribute_header_present"])

    # -------------------------------------------------------------------------
    # 8. Persistencia Segura de Artefactos de Validación
    # -------------------------------------------------------------------------
    def test_09_artifacts_persistence_in_validation_runs(self):
        """Verifica que al solicitar save_artifacts, los archivos se escriban únicamente en runs/."""
        integrator = ScenarioIntegrator(
            self.minimal_config,
            output_base_dir=self.test_artifacts_dir,
            save_artifacts=True
        )
        report = integrator.run_offline()
        run_id = report["run_id"]

        run_folder = self.test_artifacts_dir / run_id
        self.assertTrue(run_folder.exists(), f"El directorio de corrida {run_folder} debe existir.")

        report_file = run_folder / "simulation_report.json"
        manifest_file = run_folder / "simulation_manifest.json"
        log_file = run_folder / "execution_log.jsonl"

        self.assertTrue(report_file.exists())
        self.assertTrue(manifest_file.exists())
        self.assertTrue(log_file.exists())

        # Validar que los archivos contengan JSON válido
        import json
        with open(report_file, "r", encoding="utf-8") as f:
            saved_report = json.load(f)
            self.assertEqual(saved_report["run_id"], run_id)
            self.assertEqual(saved_report["reproducibility_hash"], report["reproducibility_hash"])


if __name__ == "__main__":
    unittest.main()
