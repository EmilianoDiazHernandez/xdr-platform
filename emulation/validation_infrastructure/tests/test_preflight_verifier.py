#!/usr/bin/env python3
"""
test_preflight_verifier.py — Pruebas unitarias para SubnetPreflightVerifier.

Valida:
  1. Detección de colisiones en redes Docker.
  2. Detección de colisiones en direcciones IPv4 del host.
  3. Detección de colisiones en rutas del host y VPN (excluyendo default 0.0.0.0/0).
  4. Política Fail-Closed ante datos faltantes, incompletos o corruptos.
  5. Veredicto READY_SUBRED_LIBRE exclusivamente cuando las tres fuentes son válidas y libres.
"""

import sys
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "capture"))

from preflight_subnet_verifier import SubnetPreflightVerifier


class TestSubnetPreflightVerifier(unittest.TestCase):

    def setUp(self):
        self.verifier = SubnetPreflightVerifier("172.30.0.0/24")

    def test_invalid_target_subnet_raises_error(self):
        """Verifica que una subred objetivo malformada lance ValueError."""
        with self.assertRaises(ValueError):
            SubnetPreflightVerifier("not_an_ip/99")

    # --- 1. Pruebas de Redes Docker ---
    def test_docker_networks_clean(self):
        """Redes Docker sin solapamiento deben ser aprobadas."""
        data = [
            {"Name": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}},
            {"Name": "corp_lan", "IPAM": {"Config": [{"Subnet": "10.20.30.0/24"}]}},
            {"Name": "corp_dmz", "IPAM": {"Config": [{"Subnet": "172.16.0.0/24"}]}}
        ]
        ok, errs = self.verifier.verify_docker_networks_data(data)
        self.assertTrue(ok)
        self.assertEqual(len(errs), 0)

    def test_docker_networks_collision_exact(self):
        """Red Docker con la misma subred debe ser detectada como colisión."""
        data = [
            {"Name": "xdr-val-net", "IPAM": {"Config": [{"Subnet": "172.30.0.0/24"}]}}
        ]
        ok, errs = self.verifier.verify_docker_networks_data(data)
        self.assertFalse(ok)
        self.assertEqual(len(errs), 1)
        self.assertIn("colisiona con la subred objetivo", errs[0])

    def test_docker_networks_collision_supernet(self):
        """Red Docker con superred que engloba 172.30.0.0/24 debe colisionar."""
        data = [
            {"Name": "broad_net", "IPAM": {"Config": [{"Subnet": "172.30.0.0/16"}]}}
        ]
        ok, errs = self.verifier.verify_docker_networks_data(data)
        self.assertFalse(ok)
        self.assertIn("colisiona", errs[0])

    def test_docker_networks_malformed_subnet(self):
        """Subred Docker malformada debe registrar error (fail-closed)."""
        data = [
            {"Name": "bad_net", "IPAM": {"Config": [{"Subnet": "999.999.0.0/24"}]}}
        ]
        ok, errs = self.verifier.verify_docker_networks_data(data)
        self.assertFalse(ok)
        self.assertIn("ininteligible", errs[0])

    # --- 2. Pruebas de IPs de Host ---
    def test_host_ips_clean(self):
        """Direcciones IP de host sin colisión deben ser aprobadas."""
        data = [
            {"InterfaceAlias": "Ethernet", "IPAddress": "192.168.1.105", "PrefixLength": 24},
            {"InterfaceAlias": "Loopback", "IPAddress": "127.0.0.1", "PrefixLength": 8},
            {"InterfaceAlias": "vEthernet", "IPAddress": "172.28.0.1", "PrefixLength": 16}
        ]
        ok, errs = self.verifier.verify_host_ips_data(data)
        self.assertTrue(ok)
        self.assertEqual(len(errs), 0)

    def test_host_ips_collision(self):
        """Dirección IP en la subred 172.30.0.0/24 debe colisionar."""
        data = [
            {"InterfaceAlias": "VPN Corp", "IPAddress": "172.30.0.1", "PrefixLength": 24}
        ]
        ok, errs = self.verifier.verify_host_ips_data(data)
        self.assertFalse(ok)
        self.assertIn("colisiona con 172.30.0.0/24", errs[0])

    def test_host_ips_empty_fail_closed(self):
        """Consulta vacía de IPs de host debe fallar (fail-closed)."""
        ok, errs = self.verifier.verify_host_ips_data([])
        self.assertFalse(ok)
        self.assertIn("información incompleta", errs[0])

    def test_host_ips_null_fields_fail_closed(self):
        """Campos nulos en IPs de host deben registrar error."""
        data = [{"InterfaceAlias": "NullNet", "IPAddress": None, "PrefixLength": 24}]
        ok, errs = self.verifier.verify_host_ips_data(data)
        self.assertFalse(ok)
        self.assertIn("campos de dirección o longitud de prefijo nulos", errs[0])

    # --- 3. Pruebas de Rutas de Host y VPN ---
    def test_host_routes_clean_with_default_gateway(self):
        """Rutas limpias incluyendo default route 0.0.0.0/0 deben ser aprobadas sin falso positivo."""
        data = [
            {"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.168.1.1", "InterfaceAlias": "Ethernet"},
            {"DestinationPrefix": "192.168.1.0/24", "NextHop": "0.0.0.0", "InterfaceAlias": "Ethernet"},
            {"DestinationPrefix": "10.0.0.0/8", "NextHop": "10.20.30.1", "InterfaceAlias": "Corp-VPN"}
        ]
        ok, errs = self.verifier.verify_host_routes_data(data)
        self.assertTrue(ok)
        self.assertEqual(len(errs), 0)

    def test_host_routes_collision_vpn_split_tunnel(self):
        """Ruta VPN específica hacia 172.16.0.0/12 (que abarca 172.30.0.0/24) debe colisionar."""
        data = [
            {"DestinationPrefix": "172.16.0.0/12", "NextHop": "10.8.0.1", "InterfaceAlias": "OpenVPN-Client"}
        ]
        ok, errs = self.verifier.verify_host_routes_data(data)
        self.assertFalse(ok)
        self.assertIn("colisiona con 172.30.0.0/24", errs[0])

    def test_host_routes_collision_exact_subnet(self):
        """Ruta hacia 172.30.0.0/24 debe ser detectada como colisión."""
        data = [
            {"DestinationPrefix": "172.30.0.0/24", "NextHop": "172.30.0.1", "InterfaceAlias": "vSwitch"}
        ]
        ok, errs = self.verifier.verify_host_routes_data(data)
        self.assertFalse(ok)
        self.assertIn("colisiona con 172.30.0.0/24", errs[0])

    def test_host_routes_unparseable_fail_closed(self):
        """Prefijo de ruta ininteligible debe registrar error (fail-closed)."""
        data = [
            {"DestinationPrefix": "invalid_prefix/abc", "NextHop": "0.0.0.0", "InterfaceAlias": "Bad-Nic"}
        ]
        ok, errs = self.verifier.verify_host_routes_data(data)
        self.assertFalse(ok)
        self.assertIn("ininteligible", errs[0])

    def test_host_routes_empty_fail_closed(self):
        """Consulta vacía de rutas debe registrar error (fail-closed)."""
        ok, errs = self.verifier.verify_host_routes_data([])
        self.assertFalse(ok)
        self.assertIn("información incompleta", errs[0])

    # --- 4. Pruebas de Evaluación Integral ---
    def test_evaluate_all_clean_ready(self):
        """Cuando las tres fuentes son válidas y sin colisiones, devuelve READY_SUBRED_LIBRE."""
        docker_data = [{"Name": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}}]
        ips_data = [{"InterfaceAlias": "Eth", "IPAddress": "192.168.1.10", "PrefixLength": 24}]
        routes_data = [{"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.168.1.1", "InterfaceAlias": "Eth"}]

        res = self.verifier.evaluate(docker_data, ips_data, routes_data)
        self.assertEqual(res["status"], "READY_SUBRED_LIBRE")
        self.assertEqual(len(res["errors"]), 0)
        self.assertTrue(all(res["checks_completed"].values()))

    def test_evaluate_missing_source_blocked(self):
        """Si falta cualquiera de las tres fuentes (e.g. None), el resultado es BLOCKED."""
        docker_data = [{"Name": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}}]
        ips_data = [{"InterfaceAlias": "Eth", "IPAddress": "192.168.1.10", "PrefixLength": 24}]

        # Falta host_routes (None)
        res = self.verifier.evaluate(docker_data, ips_data, None)
        self.assertEqual(res["status"], "BLOCKED")
        self.assertFalse(res["checks_completed"]["host_routes_checked"])
        self.assertIn("No se proporcionaron datos de rutas", res["errors"][0])


if __name__ == "__main__":
    unittest.main()
