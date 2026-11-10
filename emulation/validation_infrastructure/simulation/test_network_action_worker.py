#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_network_action_worker.py — Pruebas Unitarias del Worker de Red (Etapa 2).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa

Criterios de Aceptación Verificados:
  1. Aislamiento estricto: 100% mediante mocks, CERO conexiones de red o sockets reales.
  2. Allowlist positiva: copia inmutable, validación de MappingProxyType y rechazo ante allowlist vacía.
  3. Demostración de que el transporte NUNCA se invoca si la validación previa falla.
  4. HTTP: solo GET a '/' y '/health'. Rechazo de POST y redirecciones (3xx).
  5. SMTP: validación de dominio @corp.local, rechazo de CR/LF y prevención de retransmisión externa.
  6. DNS: limitación a tipo 'A', validación de FQDN y etiquetas RFC 1035 sin resolver del host.
  7. TCP: sondeo básico sin payload ni campos fuera del esquema; cero SQL.
  8. Prevención de ejecuciones concurrentes y re-ejecución de acciones terminales.
  9. Cancelación limpia conservando el registro histórico parcial (determinista, sin time.sleep).
 10. Desacoplamiento explícito entre identidad declarada e identidad observable en Zeek.
"""

import sys
import unittest
from types import MappingProxyType
from pathlib import Path

# Configurar path para importar módulos de simulation y validation_infrastructure
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from simulation.simpy_planner import (
    ActionState,
    PlannedAction,
    SimulationConfig,
    CorporateSimulationPlanner,
)
from simulation.network_action_worker import (
    NetworkActionWorker,
    AllowedTargetProfile,
    DEFAULT_ALLOWED_PROFILES,
    ExecutionRecord,
    HTTPTransport,
    SMTPTransport,
    DNSTransport,
    TCPTransport,
    UnauthorizedTargetError,
    UnauthorizedMethodError,
    UnauthorizedRouteError,
    UnauthorizedRecipientError,
    RedirectRejectedError,
    ConcurrencyLockError,
    TerminalActionError,
    WorkerSecurityError,
)


# =============================================================================
# DOBLES DE PRUEBA (MOCKS DE TRANSPORTE)
# =============================================================================

class MockHTTPTransport(HTTPTransport):
    def __init__(self, status=200, body=b"OK", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {"Content-Type": "text/html"}
        self.calls = []

    def get(self, url: str, headers: dict, timeout_s: float):
        self.calls.append({"url": url, "headers": headers, "timeout_s": timeout_s})
        return self.status, self.body, self.headers


class MockSMTPTransport(SMTPTransport):
    def __init__(self, code=250, response="OK 2.0.0 Message accepted"):
        self.code = code
        self.response = response
        self.calls = []

    def send_mail(self, host: str, port: int, sender: str, recipient: str, headers: dict, body: str, timeout_s: float):
        self.calls.append({
            "host": host, "port": port, "sender": sender,
            "recipient": recipient, "headers": headers, "body": body, "timeout_s": timeout_s
        })
        return self.code, self.response


class MockDNSTransport(DNSTransport):
    def __init__(self, rcode=0, payload=b"\x00\x01\x00\x01"):
        self.rcode = rcode
        self.payload = payload
        self.calls = []

    def query_a(self, server_ip: str, port: int, query_name: str, timeout_s: float):
        self.calls.append({"server_ip": server_ip, "port": port, "query_name": query_name, "timeout_s": timeout_s})
        return self.rcode, self.payload


class MockTCPTransport(TCPTransport):
    def __init__(self, connected=True, banner=b"N"):
        self.connected = connected
        self.banner = banner
        self.calls = []

    def probe_connection(self, host: str, port: int, timeout_s: float):
        self.calls.append({"host": host, "port": port, "timeout_s": timeout_s})
        return self.connected, self.banner


# =============================================================================
# SUITE DE PRUEBAS UNITARIAS
# =============================================================================

class TestNetworkActionWorker(unittest.TestCase):

    def setUp(self):
        self.http_mock = MockHTTPTransport()
        self.smtp_mock = MockSMTPTransport()
        self.dns_mock = MockDNSTransport()
        self.tcp_mock = MockTCPTransport()

        self.worker = NetworkActionWorker(
            http_transport=self.http_mock,
            smtp_transport=self.smtp_mock,
            dns_transport=self.dns_mock,
            tcp_transport=self.tcp_mock,
            default_timeout_s=1.0
        )

    # -------------------------------------------------------------------------
    # 0. Allowlist: Copia defensiva, Inmutabilidad y Manejo de None vs {}
    # -------------------------------------------------------------------------
    def test_00_allowlist_copy_immutability_and_empty_mapping(self):
        """Verifica que allowed_profiles={} permanezca vacío, sea inmutable y no revierta a defaults."""
        # 1. allowed_profiles={} explícito no debe revertir a DEFAULT_ALLOWED_PROFILES
        empty_worker = NetworkActionWorker(allowed_profiles={})
        self.assertEqual(len(empty_worker._allowed_profiles), 0)

        # Cualquier acción debe ser rechazada por allowlist vacía
        action = PlannedAction(
            action_id="ACT-EMPTY", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        rec = empty_worker.execute_action(action)
        self.assertEqual(rec.final_state, ActionState.FAILED)
        self.assertIn("no está registrado en la allowlist", rec.error_message)

        # 2. allowed_profiles=None sí debe usar DEFAULT_ALLOWED_PROFILES
        default_worker = NetworkActionWorker(allowed_profiles=None)
        self.assertEqual(len(default_worker._allowed_profiles), len(DEFAULT_ALLOWED_PROFILES))

        # 3. Intentar mutar externamente el diccionario de entrada no debe alterar la allowlist interna
        custom_dict = {
            "SRV-TEST": AllowedTargetProfile("SRV-TEST", "10.0.0.1", 80, "http", ("GET",), ("/",))
        }
        worker_with_custom = NetworkActionWorker(allowed_profiles=custom_dict)
        custom_dict["SRV-MALICIOUS"] = AllowedTargetProfile("SRV-MALICIOUS", "10.0.0.2", 80, "http", ("GET",), ("/",))
        self.assertNotIn("SRV-MALICIOUS", worker_with_custom._allowed_profiles)

        # 4. Intentar mutar la allowlist interna directamente debe elevar TypeError (MappingProxyType)
        with self.assertRaises(TypeError):
            worker_with_custom._allowed_profiles["ATTACK"] = None

    # -------------------------------------------------------------------------
    # 1. Pruebas HTTP (GET exclusivo, rutas autorizadas y cabeceras)
    # -------------------------------------------------------------------------
    def test_01_http_get_success(self):
        """Verifica que peticiones GET autorizadas a '/' y '/health' se completen con cabeceras correctas."""
        action = PlannedAction(
            action_id="ACT-0001", run_id="run_test", virtual_time_s=1.0,
            actor_id="WS-VENTAS-01", logical_actor="VENTAS-PC", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/health", "port": 80}
        )

        record = self.worker.execute_action(action)

        self.assertEqual(record.final_state, ActionState.COMPLETED)
        self.assertEqual(record.status_code, 200)
        self.assertEqual(len(self.http_mock.calls), 1)
        call = self.http_mock.calls[0]
        self.assertEqual(call["url"], "http://172.16.0.10:80/health")
        self.assertEqual(call["headers"]["X-Logical-Actor"], "VENTAS-PC")
        self.assertEqual(call["headers"]["X-Run-ID"], "run_test")
        self.assertEqual(call["headers"]["X-Action-ID"], "ACT-0001")

    def test_02_http_rejected_methods(self):
        """Demuestra que métodos distintos de GET (POST, PUT, DELETE) son rechazados sin invocar transporte."""
        for disallowed_method in ("POST", "PUT", "DELETE"):
            action = PlannedAction(
                action_id=f"ACT-POST-{disallowed_method}", run_id="run_t", virtual_time_s=1.0,
                actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
                target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
                action_type=disallowed_method, params={"uri": "/health", "port": 80}
            )

            record = self.worker.execute_action(action)

            self.assertEqual(record.final_state, ActionState.FAILED)
            self.assertIn("Solo GET está permitido", record.error_message)
            self.assertEqual(len(self.http_mock.calls), 0)

    def test_03_http_rejected_routes(self):
        """Demuestra que rutas no autorizadas (ej. /api/vulnerable-exec o /admin) son rechazadas."""
        action = PlannedAction(
            action_id="ACT-VULN", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/api/vulnerable-exec", "port": 80}
        )

        record = self.worker.execute_action(action)

        self.assertEqual(record.final_state, ActionState.FAILED)
        self.assertIn("Ruta HTTP no autorizada", record.error_message)
        self.assertEqual(len(self.http_mock.calls), 0)

    def test_04_http_redirect_rejected(self):
        """Verifica que cualquier respuesta de redirección 3xx sea abortada como riesgo SSRF."""
        redirect_mock = MockHTTPTransport(status=302, headers={"Location": "http://127.0.0.1:8000/"})
        worker = NetworkActionWorker(http_transport=redirect_mock)

        action = PlannedAction(
            action_id="ACT-REDIR", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )

        record = worker.execute_action(action)

        self.assertEqual(record.final_state, ActionState.FAILED)
        self.assertIn("Redirección HTTP 302", record.error_message)

    # -------------------------------------------------------------------------
    # 2. Seguridad de Destino y Allowlist Positiva
    # -------------------------------------------------------------------------
    def test_05_target_security_hostname_rejected(self):
        """Demuestra que usar nombres de host en vez de IPs literales es rechazado sin invocar transporte."""
        action = PlannedAction(
            action_id="ACT-HOST", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="srv-web-intranet.corp.local", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )

        record = self.worker.execute_action(action)

        self.assertEqual(record.final_state, ActionState.FAILED)
        self.assertIn("Se requieren direcciones IPv4 literales", record.error_message)
        self.assertEqual(len(self.http_mock.calls), 0)

    def test_06_target_security_unauthorized_ip_and_ports(self):
        """Demuestra que IPs fuera de la allowlist o puertos no autorizados son rechazados."""
        # IP desconocida / externa
        act_ip = PlannedAction(
            action_id="ACT-EXT-IP", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="8.8.8.8", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        rec_ip = self.worker.execute_action(act_ip)
        self.assertEqual(rec_ip.final_state, ActionState.FAILED)
        self.assertIn("Inconsistencia de IP", rec_ip.error_message)
        self.assertEqual(len(self.http_mock.calls), 0)

        # Puerto prohibido (8000 colector)
        act_port = PlannedAction(
            action_id="ACT-PROD-PORT", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/", "port": 8000}
        )
        rec_port = self.worker.execute_action(act_port)
        self.assertEqual(rec_port.final_state, ActionState.FAILED)
        self.assertIn("lista de exclusión dura", rec_port.error_message)
        self.assertEqual(len(self.http_mock.calls), 0)

    def test_07_target_security_loopback_and_production_subnets_rejected(self):
        """Demuestra que loopback y subredes protegidas de producción (172.19.0.0/16) son bloqueadas."""
        # Loopback
        act_loop = PlannedAction(
            action_id="ACT-LOOP", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="127.0.0.1", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        rec_loop = self.worker.execute_action(act_loop)
        self.assertEqual(rec_loop.final_state, ActionState.FAILED)
        self.assertIn("loopback no autorizada", rec_loop.error_message)

        # Subred producción XDR (172.19.0.5)
        act_prod = PlannedAction(
            action_id="ACT-PROD-SUBNET", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.19.0.5", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        rec_prod = self.worker.execute_action(act_prod)
        self.assertEqual(rec_prod.final_state, ActionState.FAILED)
        self.assertIn("subred protegida", rec_prod.error_message)

    # -------------------------------------------------------------------------
    # 3. Pruebas SMTP (RFC 5321, Formato Estricto y Anti-CRLF)
    # -------------------------------------------------------------------------
    def test_08_smtp_success(self):
        """Verifica que envíos SMTP legítimos al dominio @corp.local se completen correctamente."""
        action = PlannedAction(
            action_id="ACT-MAIL-01", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-RRHH-01", logical_actor="RRHH-PC", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={
                "port": 25,
                "sender": "rrhh@corp.local",
                "recipient": "direccion@corp.local",
                "subject": "Resumen semanal"
            }
        )

        record = self.worker.execute_action(action)

        self.assertEqual(record.final_state, ActionState.COMPLETED)
        self.assertEqual(record.status_code, 250)
        self.assertEqual(len(self.smtp_mock.calls), 1)
        call = self.smtp_mock.calls[0]
        self.assertEqual(call["host"], "172.16.0.20")
        self.assertEqual(call["port"], 25)
        self.assertEqual(call["sender"], "rrhh@corp.local")
        self.assertEqual(call["recipient"], "direccion@corp.local")
        self.assertIn("X-Logical-Actor: RRHH-PC", call["body"])

    def test_09a_smtp_external_relay_rejected(self):
        """Demuestra que remitentes o destinatarios fuera de @corp.local son rechazados sin invocar transporte."""
        # Destinatario externo
        act_ext_rcpt = PlannedAction(
            action_id="ACT-RELAY", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-RRHH-01", logical_actor="RRHH-PC", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={"port": 25, "sender": "rrhh@corp.local", "recipient": "exfiltrate@gmail.com"}
        )
        rec_rcpt = self.worker.execute_action(act_ext_rcpt)
        self.assertEqual(rec_rcpt.final_state, ActionState.FAILED)
        self.assertIn("Destinatario SMTP no autorizado", rec_rcpt.error_message)

        # Remitente spoofed externo
        act_ext_from = PlannedAction(
            action_id="ACT-SPOOF", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-RRHH-01", logical_actor="RRHH-PC", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={"port": 25, "sender": "attacker@evil.com", "recipient": "rrhh@corp.local"}
        )
        rec_from = self.worker.execute_action(act_ext_from)
        self.assertEqual(rec_from.final_state, ActionState.FAILED)
        self.assertIn("Remitente SMTP no autorizado", rec_from.error_message)

        self.assertEqual(len(self.smtp_mock.calls), 0)

    def test_09b_smtp_crlf_and_malformed_formats(self):
        """Demuestra rechazo ante saltos de línea (CR/LF), percent hack y formatos maliciosos."""
        # CRLF en remitente
        act_crlf_sender = PlannedAction(
            action_id="ACT-CRLF-1", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={"port": 25, "sender": "rrhh@corp.local\r\nBcc: evil@corp.local", "recipient": "user@corp.local"}
        )
        rec1 = self.worker.execute_action(act_crlf_sender)
        self.assertEqual(rec1.final_state, ActionState.FAILED)
        self.assertIn("CR/LF", rec1.error_message)

        # CRLF en destinatario
        act_crlf_rcpt = PlannedAction(
            action_id="ACT-CRLF-2", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={"port": 25, "sender": "rrhh@corp.local", "recipient": "user@corp.local\nRCPT TO: evil@external.com"}
        )
        rec2 = self.worker.execute_action(act_crlf_rcpt)
        self.assertEqual(rec2.final_state, ActionState.FAILED)
        self.assertIn("CR/LF", rec2.error_message)

        # Percent hack (enrutamiento de correo no corporativo)
        act_percent = PlannedAction(
            action_id="ACT-PCT", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={"port": 25, "sender": "rrhh@corp.local", "recipient": "user%external.com@corp.local"}
        )
        rec3 = self.worker.execute_action(act_percent)
        self.assertEqual(rec3.final_state, ActionState.FAILED)
        self.assertIn("no autorizado o inválido", rec3.error_message)

        # CRLF en asunto
        act_crlf_sub = PlannedAction(
            action_id="ACT-CRLF-3", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.104",
            target_id="SRV-MAIL-CORP", target_ip="172.16.0.20", protocol="smtp",
            action_type="SEND_MAIL", params={"port": 25, "sender": "rrhh@corp.local", "recipient": "user@corp.local", "subject": "Test\r\nSubject"}
        )
        rec4 = self.worker.execute_action(act_crlf_sub)
        self.assertEqual(rec4.final_state, ActionState.FAILED)
        self.assertIn("CR/LF", rec4.error_message)

        self.assertEqual(len(self.smtp_mock.calls), 0)

    # -------------------------------------------------------------------------
    # 4. Pruebas DNS (Tipo 'A' estricto y sintaxis RFC 1035)
    # -------------------------------------------------------------------------
    def test_10a_dns_query_success_and_domain_validation(self):
        """Verifica la construcción de consultas DNS tipo A para dominios corporativos válidos."""
        action_ok = PlannedAction(
            action_id="ACT-DNS-01", run_id="run_t", virtual_time_s=3.0,
            actor_id="WS-TI-ADMIN", logical_actor="TI-PC", source_ip="10.20.30.105",
            target_id="SRV-DNS-LOCAL", target_ip="172.16.0.53", protocol="dns",
            action_type="DNS_QUERY", params={"port": 53, "query_name": "intranet.corp.local", "qtype": "A"}
        )
        rec_ok = self.worker.execute_action(action_ok)
        self.assertEqual(rec_ok.final_state, ActionState.COMPLETED)
        self.assertEqual(len(self.dns_mock.calls), 1)
        self.assertEqual(self.dns_mock.calls[0]["query_name"], "intranet.corp.local")

    def test_10b_dns_malformed_inputs_and_invalid_types(self):
        """Demuestra rechazo de tipos no permitidos (TXT, ANY) y nombres DNS malformados según RFC 1035."""
        # 1. Tipo no permitido ('TXT')
        act_txt = PlannedAction(
            action_id="ACT-DNS-TXT", run_id="run_t", virtual_time_s=3.0,
            actor_id="WS-TI", logical_actor="TI", source_ip="10.20.30.105",
            target_id="SRV-DNS-LOCAL", target_ip="172.16.0.53", protocol="dns",
            action_type="DNS_QUERY", params={"port": 53, "query_name": "intranet.corp.local", "qtype": "TXT"}
        )
        rec_txt = self.worker.execute_action(act_txt)
        self.assertEqual(rec_txt.final_state, ActionState.FAILED)
        self.assertIn("Solo el tipo 'A' está autorizado", rec_txt.error_message)

        # 2. Caracteres ilegales en etiqueta (espacios, guion bajo, etc.)
        act_illegal_chars = PlannedAction(
            action_id="ACT-DNS-CHAR", run_id="run_t", virtual_time_s=3.0,
            actor_id="WS-TI", logical_actor="TI", source_ip="10.20.30.105",
            target_id="SRV-DNS-LOCAL", target_ip="172.16.0.53", protocol="dns",
            action_type="DNS_QUERY", params={"port": 53, "query_name": "bad_label.corp.local", "qtype": "A"}
        )
        rec_char = self.worker.execute_action(act_illegal_chars)
        self.assertEqual(rec_char.final_state, ActionState.FAILED)
        self.assertIn("caracteres inválidos", rec_char.error_message)

        # 3. Guion al inicio o fin de etiqueta
        act_hyphen = PlannedAction(
            action_id="ACT-DNS-HYPHEN", run_id="run_t", virtual_time_s=3.0,
            actor_id="WS-TI", logical_actor="TI", source_ip="10.20.30.105",
            target_id="SRV-DNS-LOCAL", target_ip="172.16.0.53", protocol="dns",
            action_type="DNS_QUERY", params={"port": 53, "query_name": "-bad.corp.local", "qtype": "A"}
        )
        rec_hyphen = self.worker.execute_action(act_hyphen)
        self.assertEqual(rec_hyphen.final_state, ActionState.FAILED)
        self.assertIn("guiones en extremos", rec_hyphen.error_message)

        # 4. Longitud de etiqueta superior a 63 caracteres
        too_long_label = "a" * 64 + ".corp.local"
        act_len = PlannedAction(
            action_id="ACT-DNS-LEN", run_id="run_t", virtual_time_s=3.0,
            actor_id="WS-TI", logical_actor="TI", source_ip="10.20.30.105",
            target_id="SRV-DNS-LOCAL", target_ip="172.16.0.53", protocol="dns",
            action_type="DNS_QUERY", params={"port": 53, "query_name": too_long_label, "qtype": "A"}
        )
        rec_len = self.worker.execute_action(act_len)
        self.assertEqual(rec_len.final_state, ActionState.FAILED)
        self.assertIn("Longitud de etiqueta DNS fuera de norma", rec_len.error_message)

        # Ninguna de las llamadas inválidas invocó el transporte
        self.assertEqual(len(self.dns_mock.calls), 0)

    # -------------------------------------------------------------------------
    # 5. Pruebas TCP DB (Esquema estricto de parámetros y Cero SQL)
    # -------------------------------------------------------------------------
    def test_11a_tcp_probe_success(self):
        """Verifica que un sondeo TCP con esquema legítimo se ejecute correctamente."""
        action_ok = PlannedAction(
            action_id="ACT-DB-01", run_id="run_t", virtual_time_s=4.0,
            actor_id="WS-FINANZAS-01", logical_actor="FINANZAS-PC", source_ip="10.20.30.103",
            target_id="SRV-DB-PROD", target_ip="10.20.30.50", protocol="tcp_db",
            action_type="DB_QUERY", params={"port": 5432}
        )
        rec_ok = self.worker.execute_action(action_ok)
        self.assertEqual(rec_ok.final_state, ActionState.COMPLETED)
        self.assertEqual(len(self.tcp_mock.calls), 1)

    def test_11b_tcp_unauthorized_schema_keys_rejected(self):
        """Demuestra que campos de carga útil o consultas fuera del esquema son rechazados sin invocar transporte."""
        forbidden_payload_params = [
            {"port": 5432, "payload": "ping"},
            {"port": 5432, "query": "status"},
            {"port": 5432, "sql": "SELECT 1"},
            {"port": 5432, "data": b"1234"},
            {"port": 5432, "payload_len": 48},
        ]

        for idx, p in enumerate(forbidden_payload_params):
            action = PlannedAction(
                action_id=f"ACT-DB-REJECT-{idx}", run_id="run_t", virtual_time_s=4.0,
                actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.103",
                target_id="SRV-DB-PROD", target_ip="10.20.30.50", protocol="tcp_db",
                action_type="DB_QUERY", params=p
            )
            rec = self.worker.execute_action(action)
            self.assertEqual(rec.final_state, ActionState.FAILED)
            self.assertIn("Parámetro no autorizado para sondeo TCP", rec.error_message)

        # El transporte TCP no fue llamado en ninguno de los intentos con campos no autorizados
        self.assertEqual(len(self.tcp_mock.calls), 0)

    # -------------------------------------------------------------------------
    # 6. Ciclo de Vida, Concurrencia y Cancelación (Deterministas)
    # -------------------------------------------------------------------------
    def test_12_terminal_action_reexecution_prevented(self):
        """Verifica que acciones en estado terminal (COMPLETED o FAILED) no puedan volver a ejecutarse."""
        # 1. Intento de re-ejecutar acción COMPLETED
        action_ok = PlannedAction(
            action_id="ACT-TERM-01", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        self.worker.execute_action(action_ok)
        self.assertEqual(action_ok.state, ActionState.COMPLETED)

        with self.assertRaises(TerminalActionError):
            self.worker.execute_action(action_ok)

        # 2. Intento de re-ejecutar acción FAILED
        action_fail = PlannedAction(
            action_id="ACT-TERM-02", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="8.8.8.8", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        self.worker.execute_action(action_fail)
        self.assertEqual(action_fail.state, ActionState.FAILED)

        with self.assertRaises(TerminalActionError):
            self.worker.execute_action(action_fail)

    def test_13_concurrency_lock_prevents_simultaneous_runs(self):
        """Verifica que el mutex impida dos ejecuciones simultáneas sin usar temporizaciones frágiles."""
        self.worker._is_running = True
        self.worker._execution_lock.acquire()

        planner = CorporateSimulationPlanner(SimulationConfig(
            seed=42, time_horizon_s=5.0, actors=[{"actor_id": "WS-1", "source_ip": "10.20.30.101"}]
        ))
        manifest = planner.generate_plan()

        with self.assertRaises(ConcurrencyLockError):
            self.worker.execute_plan(manifest)

        self.worker._execution_lock.release()
        self.worker._is_running = False

    def test_14_cancellation_skips_pending_actions_and_preserves_records(self):
        """Verifica que la cancelación marque acciones pendientes como SKIPPED conservando registros previos."""
        planner = CorporateSimulationPlanner(SimulationConfig(
            seed=42, time_horizon_s=60.0, activity_rate_lambda=0.5, actors=[
                {"actor_id": "WS-VENTAS-01", "source_ip": "10.20.30.101", "allowed_protocols": ["http"]}
            ]
        ))
        manifest = planner.generate_plan()
        self.assertGreaterEqual(len(manifest.planned_actions), 2)

        custom_http = MockHTTPTransport()
        worker = NetworkActionWorker(http_transport=custom_http)

        # Cancelar sincrónicamente dentro del callback de la primera llamada
        def cancel_after_first(url, headers, timeout_s):
            worker.cancel()
            return 200, b"OK", {}

        custom_http.get = cancel_after_first

        records = worker.execute_plan(manifest)

        completed = [r for r in records if r.final_state == ActionState.COMPLETED]
        skipped = [r for r in records if r.final_state == ActionState.SKIPPED]

        self.assertGreaterEqual(len(completed), 1)
        self.assertGreaterEqual(len(skipped), 1)
        self.assertEqual(len(records), len(manifest.planned_actions))

    # -------------------------------------------------------------------------
    # 7. Resiliencia de Transporte (Timeouts y Errores de Conexión)
    # -------------------------------------------------------------------------
    def test_15_transport_timeout_and_connection_failure_handled(self):
        """Verifica que excepciones de transporte (TimeoutError, ConnectionRefusedError) no rompan el proceso."""
        class FailingHTTPTransport(HTTPTransport):
            def get(self, url: str, headers: dict, timeout_s: float):
                raise TimeoutError("Conexión agotada tras 1.0s")

        failing_worker = NetworkActionWorker(http_transport=FailingHTTPTransport())
        action = PlannedAction(
            action_id="ACT-TIMEOUT", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-1", logical_actor="WS-1", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )

        record = failing_worker.execute_action(action)
        self.assertEqual(record.final_state, ActionState.FAILED)
        self.assertIn("TimeoutError", record.error_message)

    # -------------------------------------------------------------------------
    # 8. Desacoplamiento de Identidad (Declarada vs Zeek)
    # -------------------------------------------------------------------------
    def test_16_declared_vs_zeek_observable_identity_distinction(self):
        """Verifica la diferenciación explícita entre identidad declarada e identidad visible en Zeek."""
        # 1. Caso HTTP: Actor lógico distinguible por cabecera
        action_http = PlannedAction(
            action_id="ACT-ID-HTTP", run_id="run_t", virtual_time_s=1.0,
            actor_id="WS-VENTAS-02", logical_actor="VENTAS-PC-02", source_ip="10.20.30.101",
            target_id="SRV-WEB-INTRANET", target_ip="172.16.0.10", protocol="http",
            action_type="GET", params={"uri": "/", "port": 80}
        )
        rec_http = self.worker.execute_action(action_http)
        self.assertTrue(rec_http.zeek_observable_identity["l7_attribute_header_present"])
        self.assertEqual(rec_http.zeek_observable_identity["l7_actor_attribution"], "VENTAS-PC-02")
        self.assertEqual(rec_http.zeek_observable_identity["zeek_log_expected"], "http.log")

        # 2. Caso TCP DB: Actor lógico INOBSERVABLE en red
        action_db = PlannedAction(
            action_id="ACT-ID-DB", run_id="run_t", virtual_time_s=2.0,
            actor_id="WS-FINANZAS-01", logical_actor="FINANZAS-PC", source_ip="10.20.30.103",
            target_id="SRV-DB-PROD", target_ip="10.20.30.50", protocol="tcp_db",
            action_type="DB_QUERY", params={"port": 5432}
        )
        rec_db = self.worker.execute_action(action_db)
        self.assertFalse(rec_db.zeek_observable_identity["l7_attribute_header_present"])
        self.assertIsNone(rec_db.zeek_observable_identity["l7_actor_attribution"])
        self.assertEqual(rec_db.zeek_observable_identity["zeek_log_expected"], "conn.log")
        self.assertIn("INOBERSEVABLE", rec_db.zeek_observable_identity["notes"])

    # -------------------------------------------------------------------------
    # 9. Consistencia de Registros de Ejecución con el Manifiesto
    # -------------------------------------------------------------------------
    def test_17_record_consistency_with_planned_manifest(self):
        """Verifica que el registro de ejecución conserve íntegramente los identificadores y tiempos."""
        action = PlannedAction(
            action_id="ACT-CONSIST-01", run_id="run_sim_corp_seed42_a1b2c3d4", virtual_time_s=12.345678,
            actor_id="WS-TI-ADMIN", logical_actor="TI-ADMIN-PC", source_ip="10.20.30.105",
            target_id="SRV-WEB-ERP", target_ip="172.16.0.11", protocol="http",
            action_type="GET", params={"uri": "/health", "port": 80}
        )
        record = self.worker.execute_action(action)

        self.assertEqual(record.run_id, action.run_id)
        self.assertEqual(record.action_id, action.action_id)
        self.assertEqual(record.actor_id, action.actor_id)
        self.assertEqual(record.logical_actor, action.logical_actor)
        self.assertEqual(record.source_ip, action.source_ip)
        self.assertEqual(record.target_id, action.target_id)
        self.assertEqual(record.target_ip, action.target_ip)
        self.assertEqual(record.virtual_time_s, action.virtual_time_s)
        self.assertGreaterEqual(record.wall_end_epoch, record.wall_start_epoch)
        self.assertGreaterEqual(record.latency_ms, 0.0)


if __name__ == "__main__":
    unittest.main()
