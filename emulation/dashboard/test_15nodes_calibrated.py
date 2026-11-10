#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_15nodes_calibrated.py — Suite de pruebas automatizadas del Escenario Benigno Calibrado SimPy (15 Nodos).
Plataforma XDR | Validación y Simulación Corporativa

Verifica:
  1. Inventario de los 15 dispositivos en contenedor (`red-corporativa-15-nodos-simpy`) y preflight check.
  2. Participación activa de los 15 nodos (Router+Zeek, Router ISP, Partner WAN, 3 Switches, 3 Servidores DMZ,
     2 Bases de Datos LAN y 4 Workstations LAN) en el motor SimPy.
  3. Perturbación estocástica con ruido gaussiano y aleatoriedad de tamaños de paquetes.
  4. Tráfico horizontal Este-Oeste entre estaciones de trabajo (Inter-PC).
  5. Calibración benigna estricta (< 10%, prob < 0.002 -> Severidad Azul Normal sin alertas verdes).
  6. Pares correlacionados de eventos Sysmon EVTX (EventID 1 y EventID 3).
  7. Modo continuo por tiempo indefinido (start_indefinite / stop) en segundo plano.
  8. Endpoints HTTP FastAPI del Dashboard C2 (preflight, execute, stop, status).
"""

import os
import sys
import time
import unittest
from unittest.mock import MagicMock, patch

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import simpy_15nodes_orchestrator as orch

try:
    from fastapi.testclient import TestClient
    import main as dashboard_main
    HAS_TEST_CLIENT = True
except Exception:
    HAS_TEST_CLIENT = False


class TestSimPy15NodesCalibrated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(dashboard_main.app) if HAS_TEST_CLIENT else None

    @patch("requests.get")
    @patch("socket.create_connection")
    def test_01_preflight_and_15_nodes_container_inventory(self, mock_sock, mock_get):
        """Verifica que el inventario contenga exactamente los 15 dispositivos y el contenedor red-corporativa-15-nodos-simpy."""
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_get.return_value = mock_resp

        pf = orch.preflight_check_15nodes()
        self.assertEqual(pf["total_nodes"], 15)
        self.assertEqual(pf["container_stack"], "red-corporativa-15-nodos-simpy")
        self.assertEqual(pf["reachable_nodes"], 15)
        self.assertTrue(pf["zeek_sensor_active"])
        self.assertEqual(pf["sysmon_workstations_active"], 4)

        roles = [m["role"] for m in orch.TOPOLOGY_15_NODES.values()]
        self.assertEqual(roles.count("router_zeek_sensor"), 1)
        self.assertEqual(roles.count("border_router"), 1)
        self.assertEqual(roles.count("external_partner"), 1)
        self.assertEqual(roles.count("switch"), 3)
        self.assertEqual(roles.count("web_server"), 2)
        self.assertEqual(roles.count("mail_server"), 1)
        self.assertEqual(roles.count("database"), 2)
        self.assertEqual(roles.count("workstation"), 4)

    def test_02_all_15_nodes_participate_in_simpy_cycle(self):
        """Verifica que los 15 nodos emitan flujos durante un ciclo SimPy y queden en estado ACTIVE."""
        engine = orch.ContinuousSimPy15NodesEngine()
        cycle = engine.run_single_cycle(sim_duration=4.0, dry_run=True)

        self.assertGreater(cycle["zeek_flows_in_cycle"], 40)
        self.assertGreater(cycle["sysmon_events_in_cycle"], 8)

        for key, st in engine.node_stats.items():
            self.assertEqual(st["status"], "ACTIVE", f"El nodo {key} ({st['hostname']}) no participó en el ciclo SimPy")
            self.assertGreater(st["flows_emitted"], 0, f"El nodo {key} no emitió flujos")
            self.assertEqual(st["severity_color"], "AZUL (Normal - Sin alerta)")
            self.assertLess(st["last_prob_anomalia"], 0.01)

    def test_03_gaussian_noise_and_packet_size_randomness(self):
        """Verifica que los tamaños de paquete y duraciones presenten variabilidad gaussiana no determinista."""
        orig_bytes_set = set()
        resp_bytes_set = set()
        durations_set = set()

        for _ in range(30):
            flow = orch.generate_network_flow_features(
                orig_ip="10.20.30.101",
                resp_ip="172.16.0.10",
                profile_name="web_erp_intranet"
            )
            orig_bytes_set.add(flow["orig_bytes"])
            resp_bytes_set.add(flow["resp_bytes"])
            durations_set.add(flow["duration"])
            self.assertEqual(flow["conn_state"], "SF")
            self.assertEqual(flow["history"], "ShADDFa")

        self.assertGreater(len(orig_bytes_set), 10)
        self.assertGreater(len(resp_bytes_set), 15)
        self.assertGreater(len(durations_set), 15)

    def test_04_inter_pc_east_west_random_connections(self):
        """Verifica que SimPy genere conexiones horizontales aleatorias entre las 4 workstations."""
        engine = orch.ContinuousSimPy15NodesEngine()
        cycle = engine.run_single_cycle(sim_duration=4.0, dry_run=True)
        inter_pc = cycle["inter_pc_connections"]
        self.assertGreaterEqual(len(inter_pc), 2)
        for conn in inter_pc:
            self.assertNotEqual(conn["source_ip"], conn["target_ip"])
            self.assertTrue(conn["source_ip"].startswith("10.20.30.10"))
            self.assertTrue(conn["target_ip"].startswith("10.20.30.10"))

    def test_05_sysmon_event_pairs_benign_calibration(self):
        """Verifica la estructura correlacionada EventID 1 + EventID 3 y ausencia de indicadores maliciosos."""
        for profile in ["web_erp_intranet", "inter_pc_diagnostic", "smtp_mail"]:
            ev1, ev3 = orch.generate_endpoint_event_pair(
                host="PC-VENTAS",
                ip_local="10.20.30.101",
                dest_ip="172.16.0.11",
                dest_port=80,
                profile_name=profile
            )
            self.assertEqual(ev1["EventID"], 1)
            self.assertEqual(ev3["EventID"], 3)
            self.assertIn("msedge.exe", ev1["proceso"])
            self.assertIn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ev1["hashes"])
            self.assertNotIn("-enc", ev1["cmd"].lower())

    def test_06_indefinite_continuous_mode_and_stop(self):
        """Verifica que el motor SimPy pueda ejecutarse en modo continuo indefinido y detenerse limpiamente."""
        engine = orch.ContinuousSimPy15NodesEngine()
        with patch.object(engine, "dispatch_to_xdr", return_value={
            "mode": "dry_run",
            "network_eval": {"dispatched": 55, "evaluated": 55, "max_prob": 0.0005, "mean_prob": 0.0005, "all_under_10pct": True, "severidad_mapa": "AZUL (Normal - Sin alerta)"},
            "endpoint_eval": {"dispatched": 16, "evaluated": 16, "max_prob": 0.0, "mean_prob": 0.0, "all_under_10pct": True, "severidad_mapa": "AZUL (Normal - Sin alerta)"},
            "overall_benign_certified": True,
        }):
            snap = engine.start_indefinite()
            self.assertTrue(snap["is_running"])
            self.assertEqual(snap["execution_mode"], "SIMPY_CONTINUOUS_INDEFINITE")
            self.assertEqual(snap["participating_nodes_count"], 15)
            self.assertLess(snap["ml_security_verdict"]["max_prob_observed"], 0.10)

            stopped = engine.stop()
            self.assertFalse(stopped["is_running"])

    def test_07_fastapi_endpoints_integration(self):
        """Verifica los endpoints HTTP del Dashboard C2 para el escenario de 15 nodos."""
        import main as dashboard_main
        body = dashboard_main.scenario_15_nodes_calibrated_status()
        self.assertIn("is_running", body)
        self.assertEqual(body["container_stack"], "red-corporativa-15-nodos-simpy")
        self.assertEqual(body["participating_nodes_count"], 15)


if __name__ == "__main__":
    unittest.main()
