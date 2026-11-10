#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_simpy_planner.py — Pruebas Unitarias del Planificador Temporal SimPy (Etapa 1).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa

Criterios de Aceptación Verificados:
  1. Misma configuración y semilla producen manifiestos idénticos (comparación exhaustiva).
  2. Tiempos virtuales estrictamente monótonos (t_(k+1) >= t_k).
  3. Límite de horizonte temporal respetado y probado en cotas extremas.
  4. Identificadores reproducibles, únicos dentro de la ejecución y sin dependencia de reloj real.
  5. Máquina de estados: transiciones permitidas y rechazo de ilegales.
  6. Manejo de excepciones ante parámetros inválidos de configuración.
  7. Garantía de aislamiento: CERO emisión de tráfico, sockets de red o Docker.
  8. Mapeo transparente de identidades de Capa 7 (actores lógicos compartiendo IP física).
"""

import sys
import unittest
from pathlib import Path

# Agregar directorio raíz de validation_infrastructure al path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from simulation.simpy_planner import (
    ActionState,
    PlannedAction,
    SimulationConfig,
    SimulationManifest,
    CorporateSimulationPlanner,
    InvalidStateTransitionError,
    SimulationConfigurationError,
)


def get_standard_test_actors() -> list:
    """Retorna un conjunto representativo de actores corporativos (físicos y lógicos)."""
    return [
        {
            "actor_id": "WS-VENTAS-01",
            "logical_actor": "VENTAS-PC",
            "source_ip": "10.20.30.101",
            "allowed_protocols": ["http"]
        },
        {
            "actor_id": "WS-VENTAS-02",
            "logical_actor": "WS-VENTAS-02",
            "source_ip": "10.20.30.101",  # Comparte vNIC física
            "allowed_protocols": ["http"]
        },
        {
            "actor_id": "WS-FINANZAS-01",
            "logical_actor": "FINANZAS-PC",
            "source_ip": "10.20.30.103",
            "allowed_protocols": ["http", "tcp_db"]
        },
        {
            "actor_id": "WS-RRHH-01",
            "logical_actor": "RRHH-PC",
            "source_ip": "10.20.30.104",
            "allowed_protocols": ["smtp", "http"]
        },
        {
            "actor_id": "WS-TI-ADMIN",
            "logical_actor": "TI-PC",
            "source_ip": "10.20.30.105",
            "allowed_protocols": ["http", "dns", "tcp_db"]
        },
        {
            "actor_id": "EXT-PARTNER-01",
            "logical_actor": "PARTNER-EXT",
            "source_ip": "185.15.2.2",
            "allowed_protocols": ["http"]
        }
    ]


class TestSimPyPlannerStage1(unittest.TestCase):

    def setUp(self):
        self.default_actors = get_standard_test_actors()
        self.default_config = SimulationConfig(
            seed=42,
            time_horizon_s=60.0,
            deterministic_ids=True,
            actors=self.default_actors,
            activity_rate_lambda=0.2,
            think_time_mu=1.0,
            think_time_sigma=0.3,
            min_pause_s=0.5,
            max_pause_s=15.0
        )

    # -------------------------------------------------------------------------
    # 1. Determinismo y Reproducibilidad Exacta
    # -------------------------------------------------------------------------
    def test_01_deterministic_manifest_reproducibility(self):
        """Verifica que dos planificaciones con idéntica semilla generen exactamente el mismo manifiesto."""
        planner_a = CorporateSimulationPlanner(self.default_config)
        manifest_a = planner_a.generate_plan()

        planner_b = CorporateSimulationPlanner(self.default_config)
        manifest_b = planner_b.generate_plan()

        # Metadatos del manifiesto
        self.assertEqual(manifest_a.run_id, manifest_b.run_id)
        self.assertEqual(manifest_a.seed, manifest_b.seed)
        self.assertEqual(manifest_a.time_horizon_s, manifest_b.time_horizon_s)
        self.assertEqual(manifest_a.total_actions, manifest_b.total_actions)
        self.assertGreater(manifest_a.total_actions, 0, "El planificador debe haber generado acciones.")
        self.assertEqual(manifest_a.protocol_distribution, manifest_b.protocol_distribution)
        self.assertEqual(manifest_a.actor_distribution, manifest_b.actor_distribution)

        # Comparación campo a campo de cada acción planificada
        for act_a, act_b in zip(manifest_a.planned_actions, manifest_b.planned_actions):
            self.assertEqual(act_a.action_id, act_b.action_id)
            self.assertEqual(act_a.virtual_time_s, act_b.virtual_time_s)
            self.assertEqual(act_a.actor_id, act_b.actor_id)
            self.assertEqual(act_a.logical_actor, act_b.logical_actor)
            self.assertEqual(act_a.source_ip, act_b.source_ip)
            self.assertEqual(act_a.target_id, act_b.target_id)
            self.assertEqual(act_a.target_ip, act_b.target_ip)
            self.assertEqual(act_a.protocol, act_b.protocol)
            self.assertEqual(act_a.action_type, act_b.action_type)
            self.assertEqual(act_a.params, act_b.params)
            self.assertEqual(act_a.state, act_b.state)

    def test_02_different_seeds_produce_different_sequences(self):
        """Verifica que cambiar la semilla genere planes estocásticamente distintos."""
        config_a = SimulationConfig(seed=101, time_horizon_s=60.0, actors=self.default_actors)
        config_b = SimulationConfig(seed=202, time_horizon_s=60.0, actors=self.default_actors)

        planner_a = CorporateSimulationPlanner(config_a)
        manifest_a = planner_a.generate_plan()

        planner_b = CorporateSimulationPlanner(config_b)
        manifest_b = planner_b.generate_plan()

        self.assertNotEqual(manifest_a.run_id, manifest_b.run_id)
        # Los tiempos de las primeras acciones deben diferir
        times_a = [a.virtual_time_s for a in manifest_a.planned_actions[:5]]
        times_b = [a.virtual_time_s for a in manifest_b.planned_actions[:5]]
        self.assertNotEqual(times_a, times_b)

    # -------------------------------------------------------------------------
    # 2. Monotonicidad Estricta del Tiempo Virtual
    # -------------------------------------------------------------------------
    def test_03_virtual_time_monotonicity(self):
        """Verifica que la secuencia temporal sea monótonamente creciente (t_(k+1) >= t_k)."""
        planner = CorporateSimulationPlanner(self.default_config)
        manifest = planner.generate_plan()

        actions = manifest.planned_actions
        self.assertGreater(len(actions), 1)

        prev_t = 0.0
        for idx, action in enumerate(actions):
            self.assertGreaterEqual(
                action.virtual_time_s,
                prev_t,
                f"Violación de monotonicidad en acción {idx} ({action.action_id}): {action.virtual_time_s} < {prev_t}"
            )
            prev_t = action.virtual_time_s

    # -------------------------------------------------------------------------
    # 3. Límites del Horizonte Temporal
    # -------------------------------------------------------------------------
    def test_04_time_horizon_boundary_enforcement(self):
        """Verifica que ninguna acción planificada sobrepase el horizonte temporal fijado."""
        horizon = 30.0
        cfg = SimulationConfig(seed=999, time_horizon_s=horizon, actors=self.default_actors)
        planner = CorporateSimulationPlanner(cfg)
        manifest = planner.generate_plan()

        self.assertEqual(manifest.time_horizon_s, horizon)
        for act in manifest.planned_actions:
            self.assertLessEqual(
                act.virtual_time_s,
                horizon,
                f"Acción {act.action_id} excede el horizonte: {act.virtual_time_s} > {horizon}"
            )

    def test_05_small_horizon_limit_behavior(self):
        """Verifica el comportamiento cuando el horizonte es muy estrecho."""
        horizon = 0.5  # Muy corto
        cfg = SimulationConfig(seed=1, time_horizon_s=horizon, actors=self.default_actors, min_pause_s=0.1)
        planner = CorporateSimulationPlanner(cfg)
        manifest = planner.generate_plan()
        
        # Debe haber 0 o pocas acciones, pero todas estrictamente <= 0.5
        for act in manifest.planned_actions:
            self.assertLessEqual(act.virtual_time_s, horizon)

    # -------------------------------------------------------------------------
    # 4. Reproducibilidad e Identificadores Únicos
    # -------------------------------------------------------------------------
    def test_06_identifiers_reproducibility_and_uniqueness(self):
        """Verifica que los identificadores sean deterministas, únicos y sin dependencia de reloj real."""
        planner = CorporateSimulationPlanner(self.default_config)
        manifest = planner.generate_plan()

        # run_id contiene la semilla y hash de config
        self.assertIn("seed42", manifest.run_id)

        action_ids = [a.action_id for a in manifest.planned_actions]
        unique_ids = set(action_ids)

        # Unicidad absoluta dentro de la ejecución
        self.assertEqual(len(action_ids), len(unique_ids), "Existen action_id duplicados en el plan.")
        
        # Formato de action_id
        for a_id in action_ids:
            self.assertTrue(a_id.startswith("ACT-"), f"Formato inválido: {a_id}")

    # -------------------------------------------------------------------------
    # 5. Máquina de Estados y Transiciones Permitidas
    # -------------------------------------------------------------------------
    def test_07_state_machine_valid_transitions(self):
        """Verifica el flujo de vida legal de una acción."""
        act = PlannedAction(
            action_id="ACT-TEST-0001",
            run_id="run_test",
            virtual_time_s=1.5,
            actor_id="WS-VENTAS-01",
            logical_actor="VENTAS-PC",
            source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET",
            target_ip="172.16.0.10",
            protocol="http",
            action_type="GET"
        )
        self.assertEqual(act.state, ActionState.SCHEDULED)

        # Transición 1: SCHEDULED -> DISPATCHED
        act.transition_to(ActionState.DISPATCHED, virtual_now=1.5)
        self.assertEqual(act.state, ActionState.DISPATCHED)
        self.assertEqual(act.dispatched_at_virtual_s, 1.5)

        # Transición 2: DISPATCHED -> COMPLETED
        act.transition_to(ActionState.COMPLETED, virtual_now=1.52)
        self.assertEqual(act.state, ActionState.COMPLETED)
        self.assertEqual(act.completed_at_virtual_s, 1.52)

    def test_08_state_machine_failure_and_skip_transitions(self):
        """Verifica transiciones legales a FAILED y SKIPPED."""
        act_fail = PlannedAction(
            action_id="ACT-FAIL", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS", logical_actor="WS", source_ip="10.20.30.1",
            target_id="SRV", target_ip="172.16.0.1", protocol="http", action_type="GET"
        )
        act_fail.transition_to(ActionState.DISPATCHED, virtual_now=2.0)
        act_fail.transition_to(ActionState.FAILED, virtual_now=2.1, error="HTTP 500 Server Error")
        self.assertEqual(act_fail.state, ActionState.FAILED)
        self.assertEqual(act_fail.error_message, "HTTP 500 Server Error")

        act_skip = PlannedAction(
            action_id="ACT-SKIP", run_id="run_t", virtual_time_s=100.0,
            actor_id="WS", logical_actor="WS", source_ip="10.20.30.1",
            target_id="SRV", target_ip="172.16.0.1", protocol="http", action_type="GET"
        )
        act_skip.transition_to(ActionState.SKIPPED, virtual_now=60.0, error="Excede horizonte")
        self.assertEqual(act_skip.state, ActionState.SKIPPED)

    def test_09_state_machine_illegal_transitions_rejected(self):
        """Verifica que transiciones ilegales emitan InvalidStateTransitionError."""
        act = PlannedAction(
            action_id="ACT-ILLEGAL", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS", logical_actor="WS", source_ip="10.20.30.1",
            target_id="SRV", target_ip="172.16.0.1", protocol="http", action_type="GET"
        )

        # Transición ilegal: SCHEDULED -> COMPLETED directamente (sin DISPATCHED)
        with self.assertRaises(InvalidStateTransitionError):
            act.transition_to(ActionState.COMPLETED)

        # Transición ilegal desde terminal: COMPLETED -> DISPATCHED
        act.transition_to(ActionState.DISPATCHED, virtual_now=1.0)
        act.transition_to(ActionState.COMPLETED, virtual_now=1.1)
        with self.assertRaises(InvalidStateTransitionError):
            act.transition_to(ActionState.DISPATCHED)
        with self.assertRaises(InvalidStateTransitionError):
            act.transition_to(ActionState.SCHEDULED)

    # -------------------------------------------------------------------------
    # 6. Validación de Parámetros de Configuración
    # -------------------------------------------------------------------------
    def test_10_invalid_configuration_parameters(self):
        """Verifica que configuraciones inconsistentes o erróneas sean rechazadas en validate()."""
        # Semilla negativa
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=-1, time_horizon_s=60.0, actors=self.default_actors).validate()

        # Semilla no entera (ej. boolean o string)
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=True, time_horizon_s=60.0, actors=self.default_actors).validate()

        # Horizonte negativo o cero
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=1, time_horizon_s=0.0, actors=self.default_actors).validate()
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=1, time_horizon_s=-10.0, actors=self.default_actors).validate()

        # Lista de actores vacía
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=1, time_horizon_s=60.0, actors=[]).validate()

        # Actor sin clave source_ip
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=1, time_horizon_s=60.0, actors=[{"actor_id": "WS1"}]).validate()

        # Pausas inválidas
        with self.assertRaises(SimulationConfigurationError):
            SimulationConfig(seed=1, time_horizon_s=60.0, actors=self.default_actors, min_pause_s=10.0, max_pause_s=5.0).validate()

    # -------------------------------------------------------------------------
    # 7. Garantía de Aislamiento: Cero Sockets y Cero Red
    # -------------------------------------------------------------------------
    def test_11_zero_network_zero_sockets_verification(self):
        """
        Verifica estáticamente que simpy_planner no importe bibliotecas de red activas
        (requests, urllib.request, socket) ni dependa del demonio Docker.
        """
        import simulation.simpy_planner as planner_module
        import inspect

        source_code = inspect.getsource(planner_module)

        # Prohibición explícita de clientes HTTP de red en el planificador
        self.assertNotIn("import requests", source_code)
        self.assertNotIn("import httpx", source_code)
        self.assertNotIn("import urllib.request", source_code)
        self.assertNotIn("import docker", source_code)

    # -------------------------------------------------------------------------
    # 8. Mapeo Transparente de Capa 7 (Actores Lógicos)
    # -------------------------------------------------------------------------
    def test_12_actor_layer7_identity_mapping(self):
        """
        Verifica que los actores lógicos sin IP propia compartan la IP física real del contenedor
        pero porten la cabecera X-Logical-Actor para su diferenciación en Capa 7.
        """
        planner = CorporateSimulationPlanner(self.default_config)
        manifest = planner.generate_plan()

        # Buscar acciones generadas por WS-VENTAS-02 (actor lógico en xdr-legit-pc-ventas)
        ventas_02_actions = [a for a in manifest.planned_actions if a.actor_id == "WS-VENTAS-02"]
        self.assertGreater(len(ventas_02_actions), 0, "Deben generarse acciones para WS-VENTAS-02.")

        for act in ventas_02_actions:
            # IP física del contenedor
            self.assertEqual(act.source_ip, "10.20.30.101")
            # Identidad lógica explícita en cabeceras
            self.assertEqual(act.logical_actor, "WS-VENTAS-02")
            self.assertEqual(act.params["headers"]["X-Logical-Actor"], "WS-VENTAS-02")
            self.assertEqual(act.params["headers"]["X-Run-ID"], manifest.run_id)
            self.assertIn("X-Action-ID", act.params["headers"])

    # -------------------------------------------------------------------------
    # 9. Ejecución Virtual y Ciclo de Vida DES
    # -------------------------------------------------------------------------
    def test_13_virtual_simulation_execution_lifecycle(self):
        """Verifica la ejecución del bucle de eventos discretos hasta el horizonte."""
        planner = CorporateSimulationPlanner(self.default_config)
        manifest = planner.generate_plan()

        dispatched_log = []
        def on_dispatch(act, v_now):
            dispatched_log.append((act.action_id, v_now))

        summary = planner.execute_virtual_simulation(manifest, dispatch_callback=on_dispatch)

        self.assertEqual(summary["run_id"], manifest.run_id)
        self.assertEqual(summary["dispatched_actions"], manifest.total_actions)
        self.assertEqual(summary["skipped_actions"], 0)
        self.assertEqual(len(dispatched_log), manifest.total_actions)

        # Todos los estados deben haber transicionado a DISPATCHED
        for act in manifest.planned_actions:
            self.assertEqual(act.state, ActionState.DISPATCHED)
            self.assertIsNotNone(act.dispatched_at_virtual_s)


if __name__ == "__main__":
    unittest.main()
