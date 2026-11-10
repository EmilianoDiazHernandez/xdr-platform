"""
Package validation_infrastructure.adapters
Adaptadores de ingesta offline y normalización de telemetría histórica.
"""

from .normalized_event import NormalizedEvent, AdapterSecurityError, validate_safe_source_path
from .zeek_tsv_adapter import ZeekTSVAdapter
from .sysmon_evtx_adapter import SysmonEVTXAdapter
from .cicflowmeter_csv_adapter import CICFlowMeterCSVAdapter
from .email_dataset_adapter import EmailDatasetAdapter

__all__ = [
    "NormalizedEvent",
    "AdapterSecurityError",
    "validate_safe_source_path",
    "ZeekTSVAdapter",
    "SysmonEVTXAdapter",
    "CICFlowMeterCSVAdapter",
    "EmailDatasetAdapter",
]
