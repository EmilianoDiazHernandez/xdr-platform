#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
simpy_planner.py — Planificador Temporal de Eventos Discretos para Simulación Corporativa.
Plataforma XDR | Fase 7B / Módulo de Emulación y Validación

Este componente implementa la planificación temporal estocástica desacoplada de la red:
  - Generación de eventos reproducibles basados en semillas pseudoaleatorias configurables.
  - Separación formal entre tiempo virtual (t_virtual) y reloj de pared (t_wall).
  - Generación de identificadores deterministas (run_id, action_id) independientes del reloj del host.
  - Gestión estricta de la máquina de estados de las acciones y transiciones permitidas.
  - Control de horizonte temporal (time_horizon_s) con política de límites explícita.
  - Cero emisión de paquetes de red y cero interacción con Docker en esta etapa.
"""

from __future__ import annotations

import heapq
import random
import hashlib
import math
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Callable, Any, Optional, Dict, List, Set, Tuple


class ActionState(str, Enum):
    """Estados formales del ciclo de vida de una acción en la simulación."""
    SCHEDULED = "SCHEDULED"    # Creada y posicionada en el plan temporal
    DISPATCHED = "DISPATCHED"  # Liberada para ejecución en su tiempo virtual correspondiente
    COMPLETED = "COMPLETED"    # Ejecutada exitosamente por el worker
    FAILED = "FAILED"          # Fallida (error de protocolo, timeout o rechazo)
    SKIPPED = "SKIPPED"        # Omitida (e.g. excede el horizonte temporal o condición previa)


ALLOWED_TRANSITIONS: Dict[ActionState, Set[ActionState]] = {
    ActionState.SCHEDULED: {ActionState.DISPATCHED, ActionState.SKIPPED},
    ActionState.DISPATCHED: {ActionState.COMPLETED, ActionState.FAILED},
    ActionState.COMPLETED: set(),  # Terminal
    ActionState.FAILED: set(),     # Terminal
    ActionState.SKIPPED: set(),    # Terminal
}


class InvalidStateTransitionError(Exception):
    """Excepción emitida ante intentos de transición de estado ilegales."""
    pass


class SimulationConfigurationError(ValueError):
    """Excepción emitida ante parámetros de configuración inválidos o inconsistentes."""
    pass


@dataclass
class PlannedAction:
    """Representa una acción individual planificada dentro del entorno de simulación."""
    action_id: str
    run_id: str
    virtual_time_s: float
    actor_id: str
    logical_actor: str
    source_ip: str
    target_id: str
    target_ip: str
    protocol: str
    action_type: str
    params: Dict[str, Any] = field(default_factory=dict)
    state: ActionState = ActionState.SCHEDULED
    dispatched_at_virtual_s: Optional[float] = None
    completed_at_virtual_s: Optional[float] = None
    error_message: Optional[str] = None
    is_anomaly: bool = False
    anomaly_type: Optional[str] = None
    provenance_profile: Optional[str] = None

    def transition_to(self, new_state: ActionState, virtual_now: Optional[float] = None, error: Optional[str] = None) -> None:
        """
        Ejecuta una transición de estado validada contra la matriz de transiciones permitidas.
        
        Args:
            new_state: El nuevo estado al que se desea transicionar.
            virtual_now: Marca de tiempo virtual en el momento de la transición.
            error: Mensaje de error en caso de transición a FAILED.
            
        Raises:
            InvalidStateTransitionError: Si la transición no está permitida.
        """
        if new_state not in ALLOWED_TRANSITIONS[self.state]:
            raise InvalidStateTransitionError(
                f"Transición ilegal para acción '{self.action_id}': "
                f"de {self.state.value} a {new_state.value}. "
                f"Transiciones permitidas desde {self.state.value}: {[s.value for s in ALLOWED_TRANSITIONS[self.state]]}"
            )
        
        self.state = new_state
        if new_state == ActionState.DISPATCHED:
            self.dispatched_at_virtual_s = virtual_now
        elif new_state in (ActionState.COMPLETED, ActionState.FAILED, ActionState.SKIPPED):
            self.completed_at_virtual_s = virtual_now
            if error:
                self.error_message = error

    def to_dict(self) -> Dict[str, Any]:
        """Serializa la acción planificada a un diccionario serializable en JSON."""
        d = asdict(self)
        d["state"] = self.state.value
        d["is_anomaly"] = self.is_anomaly
        d["anomaly_type"] = self.anomaly_type
        d["provenance_profile"] = self.provenance_profile
        return d


@dataclass
class SimulationConfig:
    """Configuración determinista y estocástica del planificador corporativo."""
    seed: int
    time_horizon_s: float
    deterministic_ids: bool = True
    actors: List[Dict[str, Any]] = field(default_factory=list)
    targets: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    activity_rate_lambda: float = 0.2  # Peticiones promedio por segundo por actor (Poisson)
    think_time_mu: float = 1.0         # Parámetro mu de distribución lognormal
    think_time_sigma: float = 0.4      # Parámetro sigma de distribución lognormal
    min_pause_s: float = 0.2           # Cota mínima física de pausa
    max_pause_s: float = 20.0          # Cota máxima física de pausa

    def validate(self) -> None:
        """Valida que los parámetros de configuración sean numéricamente coherentes y legales."""
        if not isinstance(self.seed, int) or isinstance(self.seed, bool):
            raise SimulationConfigurationError(f"La semilla ('seed') debe ser un entero estrictamente positivo, recibido: {type(self.seed)}")
        if self.seed < 0:
            raise SimulationConfigurationError(f"La semilla ('seed') no puede ser negativa: {self.seed}")
        if not isinstance(self.time_horizon_s, (int, float)) or self.time_horizon_s <= 0:
            raise SimulationConfigurationError(f"El horizonte temporal ('time_horizon_s') debe ser un número positivo > 0: {self.time_horizon_s}")
        if not self.actors or not isinstance(self.actors, list):
            raise SimulationConfigurationError("La lista de actores ('actors') no puede estar vacía.")
        for idx, actor in enumerate(self.actors):
            if "actor_id" not in actor or "source_ip" not in actor:
                raise SimulationConfigurationError(f"El actor en índice {idx} carece de claves obligatorias ('actor_id', 'source_ip'): {actor}")
        if self.activity_rate_lambda <= 0:
            raise SimulationConfigurationError(f"La tasa de actividad ('activity_rate_lambda') debe ser > 0: {self.activity_rate_lambda}")
        if self.min_pause_s < 0 or self.max_pause_s <= self.min_pause_s:
            raise SimulationConfigurationError(f"Rango de pausas inválido: min={self.min_pause_s}, max={self.max_pause_s}")


@dataclass
class SimulationManifest:
    """Manifiesto formal resultante de la planificación determinista."""
    run_id: str
    seed: int
    time_horizon_s: float
    deterministic_ids: bool
    total_actions: int
    actors_count: int
    planned_actions: List[PlannedAction]
    protocol_distribution: Dict[str, int]
    actor_distribution: Dict[str, int]
    time_span_virtual_s: float
    calibrated_parameters: Optional[Dict[str, Any]] = None
    is_calibrated: bool = False
    is_anomaly_injected: bool = False
    anomalies_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "seed": self.seed,
            "time_horizon_s": self.time_horizon_s,
            "deterministic_ids": self.deterministic_ids,
            "total_actions": self.total_actions,
            "actors_count": self.actors_count,
            "protocol_distribution": self.protocol_distribution,
            "actor_distribution": self.actor_distribution,
            "time_span_virtual_s": self.time_span_virtual_s,
            "is_calibrated": self.is_calibrated,
            "is_anomaly_injected": self.is_anomaly_injected,
            "anomalies_count": self.anomalies_count,
            "calibrated_parameters": self.calibrated_parameters,
            "planned_actions": [a.to_dict() for a in self.planned_actions],
        }


class DiscreteEventEngine:
    """
    Motor autónomo de Simulación de Eventos Discretos (DES) basado en cola de prioridad.
    Garantiza compatibilidad funcional con el modelo de SimPy sin requerir dependencias externas.
    """
    def __init__(self):
        self._events: List[Tuple[float, int, Callable, Tuple[Any, ...]]] = []
        self._now: float = 0.0
        self._counter: int = 0

    @property
    def now(self) -> float:
        """Tiempo virtual actual de la simulación."""
        return self._now

    def schedule(self, delay: float, callback: Callable, *args) -> None:
        """Programa un callback para ser ejecutado tras un retardo virtual (delay >= 0)."""
        if delay < 0:
            raise ValueError(f"El retardo no puede ser negativo: {delay}")
        event_time = self._now + delay
        self._counter += 1
        heapq.heappush(self._events, (event_time, self._counter, callback, args))

    def step(self) -> bool:
        """Avanza al siguiente evento en la cola de prioridad. Retorna True si procesó un evento."""
        if not self._events:
            return False
        event_time, _, callback, args = heapq.heappop(self._events)
        self._now = event_time
        callback(*args)
        return True

    def run(self, until: Optional[float] = None) -> None:
        """Ejecuta el bucle de eventos discretos hasta agotar la cola o alcanzar el horizonte virtual."""
        while self._events:
            if until is not None and self._events[0][0] > until:
                # El siguiente evento excede el horizonte; avanzar tiempo al límite y detenerse
                self._now = until
                break
            self.step()
        if until is not None and self._now < until:
            self._now = until


class CorporateSimulationPlanner:
    """
    Planificador estocástico determinista de la simulación corporativa integrada.
    Orquesta las 22 entidades respetando las limitaciones físicas de red y la calibración.
    
    Nota metodológica: El motor de simulación es un motor DES propio basado en heapq
    (cola de prioridad en tiempo virtual), no utiliza el paquete externo SimPy.
    """
    def __init__(self, config: SimulationConfig, calibrated_params: Optional[Any] = None):
        config.validate()
        self.config = config
        self.calibrated_params = calibrated_params

        # Si se inyectan parámetros calibrados, actualizar parámetros de configuración estocástica
        if calibrated_params and getattr(calibrated_params, "is_calibrated", False):
            if getattr(calibrated_params, "activity_rate_lambda", None):
                self.config.activity_rate_lambda = calibrated_params.activity_rate_lambda
            if getattr(calibrated_params, "think_time_mu", None):
                self.config.think_time_mu = calibrated_params.think_time_mu
            if getattr(calibrated_params, "think_time_sigma", None):
                self.config.think_time_sigma = calibrated_params.think_time_sigma

        self._rng = random.Random(config.seed)
        self._engine = DiscreteEventEngine()
        self._run_id = self._generate_run_id()

    @property
    def run_id(self) -> str:
        return self._run_id

    def _generate_run_id(self) -> str:
        """Genera un run_id determinista basado exclusivamente en la configuración y semilla."""
        if self.config.deterministic_ids:
            is_anom = bool(self.calibrated_params and getattr(self.calibrated_params, "is_anomaly_injected", False))
            if is_anom:
                digest = hashlib.sha256(f"{self.config.seed}:{self.config.time_horizon_s}:{len(self.config.actors)}:anom".encode("utf-8")).hexdigest()[:8]
                return f"run_sim_corp_seed{self.config.seed}_anom_{digest}"
            else:
                digest = hashlib.sha256(f"{self.config.seed}:{self.config.time_horizon_s}:{len(self.config.actors)}".encode("utf-8")).hexdigest()[:8]
                return f"run_sim_corp_seed{self.config.seed}_{digest}"
        else:
            random_salt = random.randint(100000, 999999)
            return f"run_sim_corp_dyn_{random_salt}"

    def _sample_exponential(self, rate_lambda: float) -> float:
        """Muestrea un intervalo de tiempo exponencial truncado (M/M/1 Poisson inter-arrival)."""
        u = max(1e-12, self._rng.random())
        raw_val = -math.log(u) / rate_lambda
        return max(self.config.min_pause_s, min(raw_val, self.config.max_pause_s))

    def _sample_lognormal_think_time(self) -> float:
        """Muestrea un tiempo de pausa/lectura humano siguiendo distribución Lognormal acotada."""
        u1 = max(1e-12, self._rng.random())
        u2 = self._rng.random()
        z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
        val = math.exp(self.config.think_time_mu + self.config.think_time_sigma * z)
        return max(self.config.min_pause_s, min(val, self.config.max_pause_s))

    def _select_protocol(self, allowed_protocols: List[str]) -> str:
        """Selecciona un protocolo ponderado según perfiles calibrados o uniforme si no hay perfil."""
        if self.calibrated_params and getattr(self.calibrated_params, "protocol_weights", None):
            weights = [self.calibrated_params.protocol_weights.get(p, 0.0) for p in allowed_protocols]
            tot = sum(weights)
            if tot > 0:
                norm_weights = [w / tot for w in weights]
                r = self._rng.random()
                cum = 0.0
                for p, w in zip(allowed_protocols, norm_weights):
                    cum += w
                    if r <= cum:
                        return p
                return allowed_protocols[-1]
        return self._rng.choice(allowed_protocols)

    def generate_plan(self) -> SimulationManifest:
        """
        Construye el plan determinista de eventos para todos los actores dentro del horizonte.
        
        Garantías del manifiesto:
          - Misma semilla y configuración generan exactamente la misma lista de acciones.
          - Los tiempos virtuales son estrictamente monótonos (t_(k+1) >= t_k).
          - Ninguna acción se programa en t > time_horizon_s (política de límite estricto).
          - Cada action_id es único dentro del run_id.
        """
        all_actions: List[PlannedAction] = []
        action_counter = 0

        # Para cada actor corporativo, simular su secuencia de actividad en el tiempo virtual
        for actor in self.config.actors:
            actor_id = actor["actor_id"]
            logical_actor = actor.get("logical_actor", actor_id)
            source_ip = actor["source_ip"]
            allowed_protocols = actor.get("allowed_protocols", ["http"])

            t_actor = self._sample_exponential(self.config.activity_rate_lambda)

            while t_actor <= self.config.time_horizon_s:
                action_counter += 1
                proto = self._select_protocol(allowed_protocols)
                
                # Selección de destino según protocolo
                target_id, target_ip, action_type, params = self._select_target_for_protocol(proto, actor_id, logical_actor)

                action_id = f"ACT-{self._run_id[-6:]}-{action_counter:04d}"

                action = PlannedAction(
                    action_id=action_id,
                    run_id=self._run_id,
                    virtual_time_s=round(t_actor, 6),
                    actor_id=actor_id,
                    logical_actor=logical_actor,
                    source_ip=source_ip,
                    target_id=target_id,
                    target_ip=target_ip,
                    protocol=proto,
                    action_type=action_type,
                    params=params,
                    state=ActionState.SCHEDULED
                )
                all_actions.append(action)

                # Avanzar tiempo virtual del actor mediante intervalo Poisson + pausa humana Lognormal
                t_inter = self._sample_exponential(self.config.activity_rate_lambda)
                t_think = self._sample_lognormal_think_time()
                t_actor += (t_inter + t_think)

        # Inyección controlada de anomalías sintéticas si está habilitado en calibrated_params
        is_anomaly_injected = False
        anomalies_count = 0
        if self.calibrated_params and getattr(self.calibrated_params, "is_anomaly_injected", False) and getattr(self.calibrated_params, "anomaly_spec", None):
            spec = self.calibrated_params.anomaly_spec
            is_anomaly_injected = True
            
            # Actor infectado emulando escaneo de botnet (WS-VENTAS-02 en LAN)
            compromised_actor = self.config.actors[1] if len(self.config.actors) > 1 else self.config.actors[0]
            actor_id = compromised_actor["actor_id"]
            logical_actor = compromised_actor.get("logical_actor", actor_id)
            source_ip = compromised_actor["source_ip"]

            burst_count = spec.get("injected_burst_count", 6)
            burst_interval = spec.get("burst_interval_s", 0.2)
            burst_start_t = min(20.0, self.config.time_horizon_s * 0.4)

            for b_idx in range(burst_count):
                t_burst = burst_start_t + (b_idx * burst_interval)
                if t_burst > self.config.time_horizon_s:
                    break
                action_counter += 1
                anomalies_count += 1
                act_id = f"ACT-{self._run_id[-6:]}-{action_counter:04d}"

                anomaly_act = PlannedAction(
                    action_id=act_id,
                    run_id=self._run_id,
                    virtual_time_s=round(t_burst, 6),
                    actor_id=actor_id,
                    logical_actor=logical_actor,
                    source_ip=source_ip,
                    target_id="SRV-DB-PROD",
                    target_ip="10.20.30.50",
                    protocol="tcp_db",
                    action_type="DB_QUERY",
                    params={
                        "port": 5432,
                        "headers": {
                            "X-Is-Synthetic-Anomaly": "true",
                            "X-Anomaly-Type": spec.get("anomaly_type", "SYN_PROBE_BURST"),
                            "X-Provenance-Profile": spec.get("source_profile", "PROF-IOT23-MALICIOUS-V2")
                        }
                    },
                    state=ActionState.SCHEDULED,
                    is_anomaly=True,
                    anomaly_type=spec.get("anomaly_type", "SYN_PROBE_BURST"),
                    provenance_profile=spec.get("source_profile", "PROF-IOT23-MALICIOUS-V2")
                )
                all_actions.append(anomaly_act)

        # Ordenar globalmente por tiempo virtual y desempatar por action_id
        all_actions.sort(key=lambda a: (a.virtual_time_s, a.action_id))

        # Re-indexar los identificadores tras el ordenamiento global para mantener secuencia limpia
        indexed_actions: List[PlannedAction] = []
        for idx, act in enumerate(all_actions, start=1):
            act.action_id = f"ACT-{self._run_id[-6:]}-{idx:04d}"
            # Inyectar trazabilidad obligatoria en los parámetros de cabecera
            if "headers" not in act.params:
                act.params["headers"] = {}
            act.params["headers"]["X-Run-ID"] = self._run_id
            act.params["headers"]["X-Action-ID"] = act.action_id
            act.params["headers"]["X-Logical-Actor"] = act.logical_actor
            if act.is_anomaly:
                act.params["headers"]["X-Is-Synthetic-Anomaly"] = "true"
                act.params["headers"]["X-Anomaly-Type"] = act.anomaly_type or "SYN_PROBE_BURST"
                act.params["headers"]["X-Provenance-Profile"] = act.provenance_profile or "UNKNOWN"
            indexed_actions.append(act)

        # Estadísticas agregadas
        proto_dist: Dict[str, int] = {}
        actor_dist: Dict[str, int] = {}
        for a in indexed_actions:
            proto_dist[a.protocol] = proto_dist.get(a.protocol, 0) + 1
            actor_dist[a.actor_id] = actor_dist.get(a.actor_id, 0) + 1

        span = indexed_actions[-1].virtual_time_s if indexed_actions else 0.0

        calibrated_dict = self.calibrated_params.to_dict() if self.calibrated_params else None

        return SimulationManifest(
            run_id=self._run_id,
            seed=self.config.seed,
            time_horizon_s=self.config.time_horizon_s,
            deterministic_ids=self.config.deterministic_ids,
            total_actions=len(indexed_actions),
            actors_count=len(self.config.actors),
            planned_actions=indexed_actions,
            protocol_distribution=proto_dist,
            actor_distribution=actor_dist,
            time_span_virtual_s=round(span, 6),
            calibrated_parameters=calibrated_dict,
            is_calibrated=bool(self.calibrated_params and getattr(self.calibrated_params, "is_calibrated", False)),
            is_anomaly_injected=is_anomaly_injected,
            anomalies_count=anomalies_count,
        )

    def _select_target_for_protocol(self, protocol: str, actor_id: str, logical_actor: str) -> Tuple[str, str, str, Dict[str, Any]]:
        """Mapea el protocolo solicitado a los endpoints legítimos configurados en la topología."""
        if protocol == "http":
            targets = [
                ("SRV-WEB-INTRANET", "172.16.0.10", "GET", {"uri": "/", "port": 80}),
                ("SRV-WEB-INTRANET", "172.16.0.10", "GET", {"uri": "/health", "port": 80}),
                ("SRV-WEB-ERP", "172.16.0.11", "GET", {"uri": "/", "port": 80}),
                ("SRV-WEB-ERP", "172.16.0.11", "GET", {"uri": "/health", "port": 80}),
            ]
            t_id, t_ip, a_type, params = self._rng.choice(targets)
            return t_id, t_ip, a_type, params
        
        elif protocol == "smtp":
            recipients = ["direccion@corp.local", "ventas@corp.local", "rrhh@corp.local", "soporte@corp.local"]
            rcpt = self._rng.choice(recipients)
            return "SRV-MAIL-CORP", "172.16.0.20", "SEND_MAIL", {
                "port": 25,
                "recipient": rcpt,
                "sender": f"{logical_actor.lower()}@corp.local",
                "subject": f"Notificación de actividad rutinaria - {logical_actor}"
            }

        elif protocol == "dns":
            queries = ["intranet.corp.local", "erp.corp.local", "mail.corp.local", "db.corp.local"]
            q = self._rng.choice(queries)
            return "SRV-DNS-LOCAL", "172.16.0.53", "DNS_QUERY", {
                "port": 53,
                "query_name": q,
                "qtype": "A"
            }

        elif protocol == "tcp_db":
            targets = [
                ("SRV-DB-PROD", "10.20.30.50", "DB_QUERY", {"port": 5432}),
                ("SRV-DB-ANALYTICS", "10.20.30.51", "DB_QUERY", {"port": 5432}),
            ]
            t_id, t_ip, a_type, params = self._rng.choice(targets)
            return t_id, t_ip, a_type, params

        else:
            return "UNKNOWN", "0.0.0.0", "NOOP", {}

    def execute_virtual_simulation(
        self,
        manifest: SimulationManifest,
        dispatch_callback: Optional[Callable[[PlannedAction, float], None]] = None
    ) -> Dict[str, Any]:
        """
        Ejecuta el ciclo de vida de la simulación en tiempo virtual sin emitir paquetes reales.
        
        Transiciona las acciones de SCHEDULED a DISPATCHED en su marca temporal exacta,
        permitiendo al llamador registrar o simular la finalización.
        """
        dispatched_count = 0
        skipped_count = 0

        for action in manifest.planned_actions:
            # Comprobación estricta de horizonte temporal
            if action.virtual_time_s > manifest.time_horizon_s:
                action.transition_to(ActionState.SKIPPED, virtual_now=manifest.time_horizon_s, error="Excede horizonte temporal")
                skipped_count += 1
                continue

            # Programar en el motor DES
            delay = action.virtual_time_s - self._engine.now
            if delay < 0:
                delay = 0.0

            def _action_handler(act=action):
                nonlocal dispatched_count
                act.transition_to(ActionState.DISPATCHED, virtual_now=self._engine.now)
                dispatched_count += 1
                if dispatch_callback:
                    dispatch_callback(act, self._engine.now)

            self._engine.schedule(delay, _action_handler)

        # Ejecutar hasta el horizonte temporal
        self._engine.run(until=manifest.time_horizon_s)

        return {
            "run_id": manifest.run_id,
            "horizon_s": manifest.time_horizon_s,
            "final_virtual_now": self._engine.now,
            "total_actions": manifest.total_actions,
            "dispatched_actions": dispatched_count,
            "skipped_actions": skipped_count,
            "engine_events_processed": self._engine._counter
        }
