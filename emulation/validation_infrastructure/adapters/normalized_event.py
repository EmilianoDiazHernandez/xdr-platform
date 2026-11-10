#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
normalized_event.py — Esquema normalizado para ingesta offline de evidencias históricas.
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 4)

Este esquema define la estructura canónica para normalizar eventos provenientes de
múltiples fuentes heterogéneas (Zeek TSV, Sysmon EVTX, CICFlowMeter CSV, Email RFC 822).
Garantiza:
  1. Trazabilidad de origen y procedencia estricta.
  2. Preservación íntegra de campos crudos en raw_fields.
  3. Separación categórica entre telemetría de Red, Endpoint y Correo.
  4. Identificación explícita de eventos históricos (is_historical=True).
  5. Cero invención de datos: campos ausentes se registran como None/null.
"""

from __future__ import annotations

import os
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Optional, Union
from datetime import datetime, timezone


FORBIDDEN_SOURCE_PATTERNS = [
    "topologias/red-corporativa-15-nodos/zeek_logs",
    "topologias/red-corporativa-base/zeek_logs",
    "collector/logs",
    "backend",
    "frontend",
]


class AdapterSecurityError(Exception):
    """Excepción para violaciones de aislamiento o acceso a rutas prohibidas."""
    pass


def validate_safe_source_path(filepath: Union[str, Path]) -> str:
    """
    Verifica que la ruta de origen sea segura y no acceda a rutas protegidas de la topología
    o componentes de producción.
    """
    resolved_path = str(Path(filepath).resolve())
    norm_path = os.path.normpath(resolved_path).lower().replace("\\", "/")

    for forbidden in FORBIDDEN_SOURCE_PATTERNS:
        if forbidden in norm_path:
            raise AdapterSecurityError(
                f"Violación de seguridad: Intento de acceso a ruta protegida '{forbidden}' en '{filepath}'."
            )

    return resolved_path


@dataclass
class NormalizedEvent:
    """
    Evento de evidencia normalizado independiente de la fuente de origen.
    """
    event_id: str
    source_dataset: str
    source_file: str
    source_record_id: Union[int, str]
    event_category: str                          # "network", "endpoint", "email"
    event_timestamp: Optional[float] = None     # Epoch en segundos (float)
    event_timestamp_iso: Optional[str] = None # Formato ISO 8601 UTC
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None              # "tcp", "udp", "icmp", "dns", "http", "smtp", etc.
    event_action: Optional[str] = None          # "connection", "process_create", "send_mail", etc.
    label: Optional[str] = None                 # "benign", "malicious", etc.
    detailed_label: Optional[str] = None        # Sub-etiqueta o técnica específica
    is_historical: bool = True
    raw_fields: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        # Auto-completar timestamp ISO si se dispone del epoch float y no del ISO
        if self.event_timestamp is not None and self.event_timestamp_iso is None:
            try:
                dt = datetime.fromtimestamp(self.event_timestamp, tz=timezone.utc)
                self.event_timestamp_iso = dt.isoformat()
            except (ValueError, OverflowError, OSError):
                self.event_timestamp_iso = None

        # Categoría obligatoria
        valid_categories = {"network", "endpoint", "email"}
        if self.event_category not in valid_categories:
            raise ValueError(f"Categoría inválida '{self.event_category}'. Debe ser una de {valid_categories}.")

    def to_dict(self) -> Dict[str, Any]:
        """Convierte el evento a diccionario serializable a JSON."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> NormalizedEvent:
        """Construye un NormalizedEvent a partir de un diccionario."""
        return cls(**data)
