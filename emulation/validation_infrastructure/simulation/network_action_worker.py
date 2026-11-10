#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
network_action_worker.py — Worker de Ejecución y Validación de Acciones de Red.
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 2)

Este módulo implementa el despachador de acciones de red bajo aislamiento estricto:
  - Allowlist positiva inmutable de destinos (IP literal, puerto, protocolo, método, ruta).
  - Interfaces de transporte inyectables para HTTP, SMTP, DNS y TCP DB.
  - Desacoplamiento formal entre identidad declarada (manifiesto) e identidad observable (Zeek).
  - Máquina de estados rigurosa: prevención de re-ejecución de acciones terminales.
  - Mutex de concurrencia para evitar ejecuciones simultáneas.
  - Cancelación limpia conservando el registro histórico parcial.
  - Cero emisión de paquetes reales en modo de prueba y cero ejecución de comandos SQL.
"""

from __future__ import annotations

import time
import ipaddress
import re
import threading
from types import MappingProxyType
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Any, Optional, Tuple, Set, Mapping

try:
    from .simpy_planner import (
        ActionState,
        PlannedAction,
        SimulationManifest,
        InvalidStateTransitionError,
    )
except ImportError:
    from simulation.simpy_planner import (
        ActionState,
        PlannedAction,
        SimulationManifest,
        InvalidStateTransitionError,
    )


# =============================================================================
# EXCEPCIONES DE SEGURIDAD Y CONTROL DE FLUJO
# =============================================================================

class WorkerSecurityError(Exception):
    """Excepción base para cualquier violación de las políticas de seguridad del worker."""
    pass


class UnauthorizedTargetError(WorkerSecurityError):
    """Destino no presente en la allowlist positiva o perteneciente a subred prohibida."""
    pass


class UnauthorizedMethodError(WorkerSecurityError):
    """Método HTTP no permitido (solo GET está autorizado)."""
    pass


class UnauthorizedRouteError(WorkerSecurityError):
    """Ruta HTTP no permitida (solo '/' y '/health' están autorizadas)."""
    pass


class UnauthorizedRecipientError(WorkerSecurityError):
    """Remitente o destinatario SMTP inválido o fuera del dominio @corp.local."""
    pass


class RedirectRejectedError(WorkerSecurityError):
    """Redirección HTTP detectada y rechazada para prevenir SSRF."""
    pass


class ConcurrencyLockError(Exception):
    """Intento de ejecutar concurrentemente sobre una instancia de worker en uso."""
    pass


class TerminalActionError(Exception):
    """Intento de transicionar o re-ejecutar una acción que ya alcanzó un estado terminal."""
    pass


# =============================================================================
# DEFINICIÓN DE POLÍTICAS DE ALLOWLIST Y DESTINOS AUTORIZADOS
# =============================================================================

@dataclass(frozen=True)
class AllowedTargetProfile:
    """Perfil inmutable de un destino de red autorizado."""
    target_id: str
    ip: str
    port: int
    protocol: str
    allowed_methods: Tuple[str, ...] = ()
    allowed_routes: Tuple[str, ...] = ()


# Allowlist positiva estricta de la infraestructura de simulación
_RAW_DEFAULT_PROFILES: Dict[str, AllowedTargetProfile] = {
    "SRV-WEB-INTRANET": AllowedTargetProfile(
        target_id="SRV-WEB-INTRANET",
        ip="172.16.0.10",
        port=80,
        protocol="http",
        allowed_methods=("GET",),
        allowed_routes=("/", "/health")
    ),
    "SRV-WEB-ERP": AllowedTargetProfile(
        target_id="SRV-WEB-ERP",
        ip="172.16.0.11",
        port=80,
        protocol="http",
        allowed_methods=("GET",),
        allowed_routes=("/", "/health")
    ),
    "SRV-MAIL-CORP": AllowedTargetProfile(
        target_id="SRV-MAIL-CORP",
        ip="172.16.0.20",
        port=25,
        protocol="smtp"
    ),
    "SRV-DNS-LOCAL": AllowedTargetProfile(
        target_id="SRV-DNS-LOCAL",
        ip="172.16.0.53",
        port=53,
        protocol="dns"
    ),
    "SRV-DB-PROD": AllowedTargetProfile(
        target_id="SRV-DB-PROD",
        ip="10.20.30.50",
        port=5432,
        protocol="tcp_db"
    ),
    "SRV-DB-ANALYTICS": AllowedTargetProfile(
        target_id="SRV-DB-ANALYTICS",
        ip="10.20.30.51",
        port=5432,
        protocol="tcp_db"
    ),
}

# MappingProxyType inmutable global para prevenir mutaciones externas
DEFAULT_ALLOWED_PROFILES: MappingProxyType[str, AllowedTargetProfile] = MappingProxyType(_RAW_DEFAULT_PROFILES)

# Subredes de producción explícitamente protegidas contra cualquier acceso
PROHIBITED_PRODUCTION_SUBNETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("172.19.0.0/16"),  # backend y API XDR live
    ipaddress.ip_network("172.22.0.0/16"),  # red de producción base
    ipaddress.ip_network("127.0.0.0/8"),    # host loopback
)

# Puertos de servicios de producción expresamente vedados
PROHIBITED_PORTS: Set[int] = {
    8000,  # Colector principal / API XDR
    8001,  # Ingesta secundaria / Reportes
    6379,  # Redis producción
}

# Dominios y patrones autorizados para SMTP
AUTHORIZED_EMAIL_DOMAIN = "@corp.local"
STRICT_EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@corp\.local$")

# Sintaxis de etiquetas y FQDN para DNS RFC 1035
DNS_LABEL_REGEX = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$")

# Esquema estricto de parámetros permitidos para sondeo TCP (sin campos de carga/queries)
ALLOWED_TCP_DB_PARAMS: Set[str] = {"port", "headers"}


# =============================================================================
# INTERFACES DE TRANSPORTE INYECTABLES (DEPENDENCY INJECTION)
# =============================================================================

class HTTPTransport(ABC):
    """
    Interfaz abstracta para el cliente de transporte HTTP.

    CONTRATO OBLIGATORIO DE IMPLEMENTACIÓN:
      Cualquier adaptador de red real implementado en etapas posteriores DEBE
      deshabilitar explícitamente el seguimiento automático de redirecciones
      (ej. 'allow_redirects=False' en requests, o un RedirectHandler que retenga
      el código 3xx en urllib).
      El worker requiere recibir directamente el código 3xx sin seguirlo para
      elevar RedirectRejectedError y abortar la acción de inmediato, previniendo
      ataques SSRF o escapes hacia otros hosts.
    """
    @abstractmethod
    def get(self, url: str, headers: Dict[str, str], timeout_s: float) -> Tuple[int, bytes, Dict[str, str]]:
        """
        Ejecuta un GET HTTP estricto sin seguir redirecciones.
        Retorna: (status_code, response_body, response_headers).
        Debe elevar RedirectRejectedError si detecta status en rango 3xx.
        """
        pass


class SMTPTransport(ABC):
    """Interfaz abstracta para el cliente de transporte SMTP."""
    @abstractmethod
    def send_mail(
        self,
        host: str,
        port: int,
        sender: str,
        recipient: str,
        headers: Dict[str, str],
        body: str,
        timeout_s: float
    ) -> Tuple[int, str]:
        """
        Ejecuta una transacción SMTP benigna RFC 5321.
        Retorna: (status_code, response_message).
        """
        pass


class DNSTransport(ABC):
    """Interfaz abstracta para el cliente de transporte DNS."""
    @abstractmethod
    def query_a(self, server_ip: str, port: int, query_name: str, timeout_s: float) -> Tuple[int, bytes]:
        """
        Construye y envía una consulta DNS tipo A (RFC 1035).
        Retorna: (rcode, raw_payload).
        """
        pass


class TCPTransport(ABC):
    """Interfaz abstracta para el sondeo de conectividad TCP."""
    @abstractmethod
    def probe_connection(self, host: str, port: int, timeout_s: float) -> Tuple[bool, Optional[bytes]]:
        """
        Realiza una verificación de conectividad TCP pura (handshake y lectura de banner).
        NO ejecuta comandos SQL bajo ninguna circunstancia.
        Retorna: (connected, banner_bytes).
        """
        pass


# =============================================================================
# ESTRUCTURAS DE REGISTRO Y TELEMETRÍA
# =============================================================================

@dataclass
class ExecutionRecord:
    """Registro inmutable del ciclo de vida y resultado de una acción ejecutada."""
    run_id: str
    action_id: str
    actor_id: str
    logical_actor: str
    source_ip: str
    target_id: str
    target_ip: str
    protocol: str
    action_type: str
    virtual_time_s: float
    wall_start_epoch: float
    wall_end_epoch: float
    latency_ms: float
    final_state: ActionState
    status_code: Optional[int] = None
    error_message: Optional[str] = None
    telemetry_metadata: Dict[str, Any] = field(default_factory=dict)
    declared_identity: Dict[str, Any] = field(default_factory=dict)
    zeek_observable_identity: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["final_state"] = self.final_state.value
        return d


# =============================================================================
# WORKER PRINCIPAL DE ACCIONES DE RED
# =============================================================================

class NetworkActionWorker:
    """
    Despachador y validador de acciones de red de la simulación corporativa.
    Aplica allowlist positiva inmutable, desacopla identidades y garantiza
    que el transporte real nunca se invoque ante destinos o parámetros ilegales.
    """
    def __init__(
        self,
        allowed_profiles: Optional[Mapping[str, AllowedTargetProfile]] = None,
        http_transport: Optional[HTTPTransport] = None,
        smtp_transport: Optional[SMTPTransport] = None,
        dns_transport: Optional[DNSTransport] = None,
        tcp_transport: Optional[TCPTransport] = None,
        default_timeout_s: float = 2.0
    ):
        # Manejo explícito de allowed_profiles=None frente a mapping vacío {}
        if allowed_profiles is None:
            self._allowed_profiles = DEFAULT_ALLOWED_PROFILES
        else:
            if not isinstance(allowed_profiles, (dict, MappingProxyType)):
                raise TypeError(
                    f"allowed_profiles debe ser un diccionario o MappingProxyType, recibido: {type(allowed_profiles)}"
                )
            # Copia defensiva y validación elemento a elemento
            copied_profiles: Dict[str, AllowedTargetProfile] = {}
            for k, v in allowed_profiles.items():
                if not isinstance(k, str):
                    raise TypeError(f"La clave del perfil debe ser str, recibido: {type(k)}")
                if not isinstance(v, AllowedTargetProfile):
                    raise TypeError(f"El valor para '{k}' debe ser AllowedTargetProfile, recibido: {type(v)}")
                copied_profiles[k] = v
            # Envolver en MappingProxyType inmutable
            self._allowed_profiles = MappingProxyType(copied_profiles)

        self._http = http_transport
        self._smtp = smtp_transport
        self._dns = dns_transport
        self._tcp = tcp_transport
        self.default_timeout_s = default_timeout_s

        # Control de concurrencia y bloqueo de estado
        self._execution_lock = threading.Lock()
        self._is_running = False
        self._abort_requested = threading.Event()
        self._records: List[ExecutionRecord] = []
        self._executed_action_ids: Set[str] = set()

    @property
    def is_running(self) -> bool:
        return self._is_running

    @property
    def records(self) -> List[ExecutionRecord]:
        return list(self._records)

    def cancel(self) -> None:
        """Solicita la cancelación limpia del worker para abortar acciones pendientes."""
        self._abort_requested.set()

    def reset_cancellation(self) -> None:
        """Restablece la bandera de cancelación."""
        self._abort_requested.clear()

    # -------------------------------------------------------------------------
    # 1. Validación de Destino y Allowlist Positiva
    # -------------------------------------------------------------------------
    def _validate_target_security(self, action: PlannedAction) -> AllowedTargetProfile:
        """
        Valida que el destino de la acción satisfaga todos los criterios de seguridad:
          1. La IP debe ser una dirección IPv4 literal válida (no nombres de host ni loopback).
          2. No pertenecer a subredes prohibidas de producción ni usar puertos prohibidos.
          3. Coincidir con un perfil explícito en la allowlist positiva.
        """
        raw_ip = action.target_ip.strip()

        # Rechazo estricto de nombres de host: debe parsear como IPv4 literal
        try:
            ip_obj = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            raise UnauthorizedTargetError(
                f"Destino inválido: '{raw_ip}'. Se requieren direcciones IPv4 literales; "
                f"los nombres de host están estrictamente prohibidos."
            )

        # Rechazo de direcciones loopback
        if ip_obj.is_loopback:
            raise UnauthorizedTargetError(
                f"Acceso denegado: La IP '{raw_ip}' es una dirección loopback no autorizada."
            )

        # Rechazo de subredes protegidas de producción
        for subnet in PROHIBITED_PRODUCTION_SUBNETS:
            if ip_obj in subnet:
                raise UnauthorizedTargetError(
                    f"Acceso denegado: La IP '{raw_ip}' pertenece a la subred protegida '{subnet}'."
                )

        # Validación del perfil en la allowlist positiva
        target_profile = self._allowed_profiles.get(action.target_id)
        if not target_profile:
            raise UnauthorizedTargetError(
                f"Destino no autorizado: '{action.target_id}' no está registrado en la allowlist."
            )

        # Coincidencia cruzada de IP, puerto y protocolo declarados
        if target_profile.ip != raw_ip:
            raise UnauthorizedTargetError(
                f"Inconsistencia de IP para '{action.target_id}': declarada '{raw_ip}', "
                f"esperada en allowlist '{target_profile.ip}'."
            )

        target_port = action.params.get("port", target_profile.port)
        if target_port in PROHIBITED_PORTS:
            raise UnauthorizedTargetError(
                f"Puerto prohibido: El puerto {target_port} está en la lista de exclusión dura."
            )

        if target_port != target_profile.port:
            raise UnauthorizedTargetError(
                f"Puerto no autorizado para '{action.target_id}': recibido {target_port}, "
                f"esperado {target_profile.port}."
            )

        if action.protocol != target_profile.protocol:
            raise UnauthorizedTargetError(
                f"Protocolo no autorizado para '{action.target_id}': recibido '{action.protocol}', "
                f"esperado '{target_profile.protocol}'."
            )

        return target_profile

    # -------------------------------------------------------------------------
    # 2. Desacoplamiento Formal de Identidades (Declarada vs Zeek)
    # -------------------------------------------------------------------------
    def _build_identity_split(self, action: PlannedAction) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Diferencia explícitamente entre la identidad declarada en el manifiesto
        y la identidad que realmente puede ser observada por Zeek a nivel de red.
        """
        declared = {
            "actor_id": action.actor_id,
            "logical_actor": action.logical_actor,
            "declared_source_ip": action.source_ip,
            "shares_physical_interface": (action.actor_id != action.logical_actor),
        }

        # Modelado de visibilidad real en Zeek según el protocolo
        if action.protocol == "http":
            zeek = {
                "observed_l3_orig_h": action.source_ip,
                "observed_l4_proto": "tcp",
                "observed_l7_proto": "http",
                "l7_attribute_header_present": True,
                "l7_actor_attribution": action.logical_actor,
                "zeek_log_expected": "http.log",
                "notes": "Actor lógico distinguible si Zeek registra la cabecera X-Logical-Actor."
            }
        elif action.protocol == "smtp":
            zeek = {
                "observed_l3_orig_h": action.source_ip,
                "observed_l4_proto": "tcp",
                "observed_l7_proto": "smtp",
                "l7_attribute_header_present": True,
                "l7_actor_attribution": action.logical_actor,
                "zeek_log_expected": "smtp.log",
                "notes": "Actor lógico distinguible únicamente dentro del cuerpo DATA RFC 5322."
            }
        elif action.protocol == "dns":
            zeek = {
                "observed_l3_orig_h": action.source_ip,
                "observed_l4_proto": "udp",
                "observed_l7_proto": "dns",
                "l7_attribute_header_present": False,
                "l7_actor_attribution": None,
                "zeek_log_expected": "dns.log",
                "notes": "INOBERSEVABLE en L7 pasivo. Zeek solo registra la IP física de origen."
            }
        elif action.protocol == "tcp_db":
            zeek = {
                "observed_l3_orig_h": action.source_ip,
                "observed_l4_proto": "tcp",
                "observed_l7_proto": "unknown_or_postgres",
                "l7_attribute_header_present": False,
                "l7_actor_attribution": None,
                "zeek_log_expected": "conn.log",
                "notes": "INOBERSEVABLE en L7 pasivo. Zeek solo registra la conexión L4 entre IPs."
            }
        else:
            zeek = {
                "observed_l3_orig_h": action.source_ip,
                "observed_l4_proto": "unknown",
                "observed_l7_proto": "unknown",
                "l7_attribute_header_present": False,
                "l7_actor_attribution": None,
                "zeek_log_expected": "conn.log",
                "notes": "Protocolo desconocido."
            }

        return declared, zeek

    # -------------------------------------------------------------------------
    # 3. Despacho y Ejecución de Acciones Individuales
    # -------------------------------------------------------------------------
    def execute_action(self, action: PlannedAction) -> ExecutionRecord:
        """
        Ejecuta una acción individual validando su estado, allowlist y parámetros.
        Si la validación falla, NUNCA invoca el transporte subyacente.
        """
        # Prevención de re-ejecución de acciones en estado terminal
        if action.state in (ActionState.COMPLETED, ActionState.FAILED, ActionState.SKIPPED):
            raise TerminalActionError(
                f"Acción '{action.action_id}' ya está en estado terminal '{action.state.value}'. "
                f"No se permite su re-ejecución."
            )

        if action.action_id in self._executed_action_ids:
            raise TerminalActionError(
                f"Acción duplicada: '{action.action_id}' ya fue despachada y registrada."
            )

        declared_id, zeek_id = self._build_identity_split(action)
        t_start = time.time()

        # Transicionar formalmente a DISPATCHED al iniciar el procesamiento por el worker
        if action.state == ActionState.SCHEDULED:
            action.transition_to(ActionState.DISPATCHED, virtual_now=action.virtual_time_s)

        # 1. Validación de Allowlist de Destino
        try:
            profile = self._validate_target_security(action)
        except WorkerSecurityError as sec_err:
            t_end = time.time()
            action.transition_to(ActionState.FAILED, virtual_now=action.virtual_time_s, error=str(sec_err))
            record = ExecutionRecord(
                run_id=action.run_id,
                action_id=action.action_id,
                actor_id=action.actor_id,
                logical_actor=action.logical_actor,
                source_ip=action.source_ip,
                target_id=action.target_id,
                target_ip=action.target_ip,
                protocol=action.protocol,
                action_type=action.action_type,
                virtual_time_s=action.virtual_time_s,
                wall_start_epoch=t_start,
                wall_end_epoch=t_end,
                latency_ms=round((t_end - t_start) * 1000, 3),
                final_state=ActionState.FAILED,
                status_code=None,
                error_message=str(sec_err),
                telemetry_metadata={},
                declared_identity=declared_id,
                zeek_observable_identity=zeek_id
            )
            self._records.append(record)
            self._executed_action_ids.add(action.action_id)
            return record

        # 2. Despacho por Protocolo
        status_code: Optional[int] = None
        error_msg: Optional[str] = None
        telemetry: Dict[str, Any] = {}

        try:
            if action.protocol == "http":
                status_code, error_msg, telemetry = self._dispatch_http(action, profile)
            elif action.protocol == "smtp":
                status_code, error_msg, telemetry = self._dispatch_smtp(action, profile)
            elif action.protocol == "dns":
                status_code, error_msg, telemetry = self._dispatch_dns(action, profile)
            elif action.protocol == "tcp_db":
                status_code, error_msg, telemetry = self._dispatch_tcp_db(action, profile)
            else:
                error_msg = f"Protocolo no soportado: '{action.protocol}'"
        except Exception as exc:
            error_msg = f"Excepción de transporte: {type(exc).__name__}: {str(exc)}"

        t_end = time.time()
        latency = round((t_end - t_start) * 1000, 3)

        if error_msg is None:
            action.transition_to(ActionState.COMPLETED, virtual_now=action.virtual_time_s)
            final_state = ActionState.COMPLETED
        else:
            action.transition_to(ActionState.FAILED, virtual_now=action.virtual_time_s, error=error_msg)
            final_state = ActionState.FAILED

        record = ExecutionRecord(
            run_id=action.run_id,
            action_id=action.action_id,
            actor_id=action.actor_id,
            logical_actor=action.logical_actor,
            source_ip=action.source_ip,
            target_id=action.target_id,
            target_ip=action.target_ip,
            protocol=action.protocol,
            action_type=action.action_type,
            virtual_time_s=action.virtual_time_s,
            wall_start_epoch=t_start,
            wall_end_epoch=t_end,
            latency_ms=latency,
            final_state=final_state,
            status_code=status_code,
            error_message=error_msg,
            telemetry_metadata=telemetry,
            declared_identity=declared_id,
            zeek_observable_identity=zeek_id
        )

        self._records.append(record)
        self._executed_action_ids.add(action.action_id)
        return record

    # -------------------------------------------------------------------------
    # 4. Manejadores Específicos por Protocolo
    # -------------------------------------------------------------------------
    def _dispatch_http(self, action: PlannedAction, profile: AllowedTargetProfile) -> Tuple[Optional[int], Optional[str], Dict[str, Any]]:
        """Valida y ejecuta una petición HTTP bajo la política estricta de solo GET a '/' o '/health'."""
        method = action.action_type.upper()
        if method not in profile.allowed_methods or method != "GET":
            raise UnauthorizedMethodError(
                f"Método HTTP no autorizado: '{method}'. Solo GET está permitido."
            )

        uri = action.params.get("uri", "/")
        if uri not in profile.allowed_routes:
            raise UnauthorizedRouteError(
                f"Ruta HTTP no autorizada: '{uri}'. Rutas permitidas: {profile.allowed_routes}"
            )

        headers = action.params.get("headers", {}).copy()
        headers["User-Agent"] = "CorporateSimulation/1.0"
        headers["X-Run-ID"] = action.run_id
        headers["X-Action-ID"] = action.action_id
        headers["X-Logical-Actor"] = action.logical_actor

        target_url = f"http://{profile.ip}:{profile.port}{uri}"

        if self._http is None:
            return 200, None, {"method": method, "url": target_url, "mocked": True}

        # Invocar transporte inyectable
        status, body, resp_headers = self._http.get(target_url, headers=headers, timeout_s=self.default_timeout_s)

        # Verificación explícita anti-redirección
        if 300 <= status < 400:
            raise RedirectRejectedError(f"Redirección HTTP {status} hacia '{resp_headers.get('Location')}' rechazada.")

        if 200 <= status < 300:
            return status, None, {"bytes_received": len(body), "status": status}
        else:
            return status, f"HTTP Error {status}", {"status": status}

    def _dispatch_smtp(self, action: PlannedAction, profile: AllowedTargetProfile) -> Tuple[Optional[int], Optional[str], Dict[str, Any]]:
        """Valida y ejecuta una transacción SMTP RFC 5321 inyectando cabeceras de trazabilidad."""
        sender = action.params.get("sender", f"{action.logical_actor.lower()}@corp.local")
        recipient = action.params.get("recipient", "direccion@corp.local")
        subject = action.params.get("subject", "Actividad de rutina")

        # 1. Rechazo estricto de caracteres de control CR/LF (prevención de SMTP header injection)
        if any(c in sender for c in ("\r", "\n")):
            raise UnauthorizedRecipientError("Saltos de línea (CR/LF) detectados en el remitente SMTP.")
        if any(c in recipient for c in ("\r", "\n")):
            raise UnauthorizedRecipientError("Saltos de línea (CR/LF) detectados en el destinatario SMTP.")
        if any(c in subject for c in ("\r", "\n")):
            raise WorkerSecurityError("Saltos de línea (CR/LF) detectados en el asunto del correo.")

        # 2. Validación estricta de formato y pertenencia exacta al dominio @corp.local
        if not STRICT_EMAIL_REGEX.match(sender):
            raise UnauthorizedRecipientError(
                f"Remitente SMTP no autorizado o inválido: '{sender}'. "
                f"Debe coincidir con ^[a-zA-Z0-9_.+-]+@corp\\.local$"
            )
        if not STRICT_EMAIL_REGEX.match(recipient):
            raise UnauthorizedRecipientError(
                f"Destinatario SMTP no autorizado o inválido: '{recipient}'. "
                f"Debe coincidir con ^[a-zA-Z0-9_.+-]+@corp\\.local$"
            )

        headers = action.params.get("headers", {}).copy()
        headers["X-Run-ID"] = action.run_id
        headers["X-Action-ID"] = action.action_id
        headers["X-Logical-Actor"] = action.logical_actor

        body = (
            f"From: {sender}\r\n"
            f"To: {recipient}\r\n"
            f"Subject: {subject}\r\n"
            f"X-Logical-Actor: {action.logical_actor}\r\n"
            f"X-Run-ID: {action.run_id}\r\n"
            f"X-Action-ID: {action.action_id}\r\n\r\n"
            f"Mensaje de prueba generado deterministamente para validacion.\r\n"
        )

        if self._smtp is None:
            return 250, None, {"sender": sender, "recipient": recipient, "mocked": True}

        code, resp = self._smtp.send_mail(
            host=profile.ip,
            port=profile.port,
            sender=sender,
            recipient=recipient,
            headers=headers,
            body=body,
            timeout_s=self.default_timeout_s
        )

        if code == 250:
            return code, None, {"smtp_code": code, "response": resp}
        else:
            return code, f"SMTP Error {code}: {resp}", {"smtp_code": code}

    def _dispatch_dns(self, action: PlannedAction, profile: AllowedTargetProfile) -> Tuple[Optional[int], Optional[str], Dict[str, Any]]:
        """Construye y despacha una consulta DNS sin utilizar getaddrinfo ni el resolver del host."""
        query_name = action.params.get("query_name", "intranet.corp.local")
        qtype = action.params.get("qtype", "A")

        # 1. Limitación explícita al tipo de consulta permitido ('A')
        if qtype != "A":
            raise WorkerSecurityError(
                f"Tipo de consulta DNS no permitido: '{qtype}'. Solo el tipo 'A' está autorizado."
            )

        if not isinstance(query_name, str):
            raise WorkerSecurityError(f"El nombre DNS debe ser string, recibido: {type(query_name)}")

        query_name = query_name.strip()

        # 2. Validación estructural según RFC 1035
        if len(query_name) > 253 or len(query_name) < 12:
            raise WorkerSecurityError(
                f"Longitud de FQDN DNS inválida ({len(query_name)} caracteres). Límite RFC 1035: [12, 253]."
            )

        if any(c in query_name for c in ("\r", "\n", " ", "/", "\\", ";", ":", "@")):
            raise WorkerSecurityError(f"Caracteres ilegales en nombre DNS: '{query_name}'.")

        if not query_name.endswith(".corp.local"):
            raise WorkerSecurityError(
                f"Consulta DNS hacia dominio no corporativo: '{query_name}'. Solo se permite '*.corp.local'."
            )

        labels = query_name.split(".")
        if len(labels) < 3 or labels[-2] != "corp" or labels[-1] != "local":
            raise WorkerSecurityError(
                f"Estructura jerárquica DNS inválida: '{query_name}'. Debe tener al menos un subdominio bajo corp.local."
            )

        for label in labels:
            if not (1 <= len(label) <= 63):
                raise WorkerSecurityError(f"Longitud de etiqueta DNS fuera de norma RFC 1035 (1-63): '{label}'.")
            if not DNS_LABEL_REGEX.match(label):
                raise WorkerSecurityError(
                    f"Etiqueta DNS contiene caracteres inválidos o guiones en extremos: '{label}'."
                )

        if self._dns is None:
            return 0, None, {"query_name": query_name, "qtype": qtype, "mocked": True}

        rcode, payload = self._dns.query_a(
            server_ip=profile.ip,
            port=profile.port,
            query_name=query_name,
            timeout_s=self.default_timeout_s
        )

        if rcode == 0:
            return rcode, None, {"rcode": rcode, "payload_len": len(payload)}
        else:
            return rcode, f"DNS Error RCODE {rcode}", {"rcode": rcode}

    def _dispatch_tcp_db(self, action: PlannedAction, profile: AllowedTargetProfile) -> Tuple[Optional[int], Optional[str], Dict[str, Any]]:
        """
        Ejecuta un sondeo de conectividad de transporte TCP puro sin emitir consultas SQL ni payloads.
        Rechaza cualquier parámetro que no pertenezca al esquema permitido.
        """
        # 1. Validación de esquema positivo de parámetros (no se confía únicamente en lista de palabras SQL)
        for param_key in action.params.keys():
            if param_key not in ALLOWED_TCP_DB_PARAMS:
                raise WorkerSecurityError(
                    f"Parámetro no autorizado para sondeo TCP: '{param_key}'. "
                    f"El sondeo TCP prohíbe campos de carga útil o consultas (payloads/queries). "
                    f"Parámetros permitidos: {sorted(ALLOWED_TCP_DB_PARAMS)}"
                )

        # 2. Defensa en profundidad: verificación de ausencia de palabras clave SQL en strings
        for k, v in action.params.items():
            if isinstance(v, str):
                v_upper = v.upper()
                for kw in ("SELECT", "UPDATE", "INSERT", "DELETE", "DROP", "ALTER", "CREATE", "EXEC"):
                    if kw in v_upper:
                        raise WorkerSecurityError(
                            f"Consulta SQL detectada en parámetro '{k}': '{v}'. "
                            f"Las acciones de sondeo TCP prohíben operaciones SQL."
                        )

        if self._tcp is None:
            return 0, None, {"connected": True, "mocked": True}

        connected, banner = self._tcp.probe_connection(
            host=profile.ip,
            port=profile.port,
            timeout_s=self.default_timeout_s
        )

        if connected:
            return 0, None, {"connected": True, "banner_len": len(banner) if banner else 0}
        else:
            return -1, "Conexión TCP rechazada o agotada por timeout", {"connected": False}

    # -------------------------------------------------------------------------
    # 5. Ejecución del Plan Completo con Mutex y Cancelación
    # -------------------------------------------------------------------------
    def execute_plan(self, manifest: SimulationManifest) -> List[ExecutionRecord]:
        """
        Ejecuta el conjunto ordenado de acciones del manifiesto.
        Garantiza que no puedan correr dos instancias simultáneas y gestiona cancelación.
        """
        # Adquisición no bloqueante del cerrojo de ejecución
        acquired = self._execution_lock.acquire(blocking=False)
        if not acquired:
            raise ConcurrencyLockError(
                "El worker ya se encuentra ejecutando un plan de simulación activo."
            )

        self._is_running = True
        self.reset_cancellation()

        try:
            for action in manifest.planned_actions:
                # Comprobar si se solicitó cancelación
                if self._abort_requested.is_set():
                    if action.state == ActionState.SCHEDULED:
                        action.transition_to(
                            ActionState.SKIPPED,
                            virtual_now=action.virtual_time_s,
                            error="Ejecución cancelada por el usuario"
                        )
                        record = ExecutionRecord(
                            run_id=action.run_id,
                            action_id=action.action_id,
                            actor_id=action.actor_id,
                            logical_actor=action.logical_actor,
                            source_ip=action.source_ip,
                            target_id=action.target_id,
                            target_ip=action.target_ip,
                            protocol=action.protocol,
                            action_type=action.action_type,
                            virtual_time_s=action.virtual_time_s,
                            wall_start_epoch=time.time(),
                            wall_end_epoch=time.time(),
                            latency_ms=0.0,
                            final_state=ActionState.SKIPPED,
                            status_code=None,
                            error_message="Ejecución cancelada por el usuario",
                            telemetry_metadata={},
                            declared_identity={"logical_actor": action.logical_actor},
                            zeek_observable_identity={}
                        )
                        self._records.append(record)
                    continue

                # Despachar la acción si sigue en SCHEDULED
                if action.state == ActionState.SCHEDULED:
                    self.execute_action(action)

        finally:
            self._is_running = False
            self._execution_lock.release()

        return self.records
