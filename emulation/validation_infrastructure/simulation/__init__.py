"""
emulation.validation_infrastructure.simulation
Módulo de simulación de eventos discretos y modelado temporal corporativo.
"""

from .simpy_planner import (
    ActionState,
    PlannedAction,
    SimulationConfig,
    SimulationManifest,
    CorporateSimulationPlanner,
    InvalidStateTransitionError,
    SimulationConfigurationError,
)

__all__ = [
    "ActionState",
    "PlannedAction",
    "SimulationConfig",
    "SimulationManifest",
    "CorporateSimulationPlanner",
    "InvalidStateTransitionError",
    "SimulationConfigurationError",
]
