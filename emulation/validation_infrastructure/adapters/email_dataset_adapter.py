#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
email_dataset_adapter.py — Adaptador de ingesta offline para datasets de correo (RFC 822 / MIME).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa (Etapa 4)

Soporta:
  1. Archivos RFC 822 individuales (SpamAssassin / Enron maildir).
  2. Extracción de cabeceras estándar (From, To, Subject, Date, Message-ID).
  3. Conversión de fechas RFC 2822 a epoch/ISO UTC.

Características:
  - Lectura incremental archivo a archivo mediante generador streaming.
  - Normalización a NormalizedEvent (categoría 'email').
  - Preservación de procedencia y etiquetas (spam -> 'malicious', ham -> 'benign').
  - Manejo de correos truncados o cabeceras corruptas sin interrumpir el flujo.
"""

from __future__ import annotations

import os
import email
from email import policy
from email.utils import parsedate_to_datetime
from pathlib import Path
from datetime import datetime, timezone
from typing import Iterator, Dict, Any, Optional, List, Union

from .normalized_event import NormalizedEvent, validate_safe_source_path


class EmailDatasetAdapter:
    """Adaptador de streaming offline para colecciones de correos en formato RFC 822."""

    def __init__(
        self,
        directory_path: Union[str, Path],
        source_dataset: str = "Email-Dataset",
        default_label: Optional[str] = "malicious",
        max_records: Optional[int] = None,
    ):
        self.directory_path = validate_safe_source_path(directory_path)
        self.source_dataset = source_dataset
        self.default_label = default_label
        self.max_records = max_records

        self.files_scanned: int = 0
        self.records_valid: int = 0
        self.records_malformed: int = 0
        self.errors: List[Dict[str, Any]] = []

    def stream_events(self) -> Iterator[NormalizedEvent]:
        """
        Generador streaming de eventos de correo normalizados.
        """
        p = Path(self.directory_path)
        if not p.is_dir():
            raise FileNotFoundError(f"Directorio de correos no encontrado: {self.directory_path}")

        # Recorrer archivos de forma determinista y acotada
        for root, _, files in os.walk(self.directory_path):
            files.sort()
            for fn in files:
                filepath = os.path.join(root, fn)
                self.files_scanned += 1

                if self.max_records and self.records_valid >= self.max_records:
                    return

                try:
                    with open(filepath, "rb") as f:
                        msg = email.message_from_binary_file(f, policy=policy.default)
                except Exception as ex:
                    self.records_malformed += 1
                    self.errors.append({
                        "file": fn,
                        "reason": f"Error de lectura/parsing RFC 822: {type(ex).__name__}: {str(ex)[:100]}",
                    })
                    continue

                # Extracción de campos
                sender = str(msg.get("from", "")).strip() or None
                recipient = str(msg.get("to", "")).strip() or None
                subject = str(msg.get("subject", "")).strip() or None
                raw_date = str(msg.get("date", "")).strip() or None
                message_id = str(msg.get("message-id", "")).strip() or None

                # Conversión de timestamp RFC 2822
                ts_epoch = None
                ts_iso = None
                if raw_date:
                    try:
                        dt = parsedate_to_datetime(raw_date)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        ts_epoch = dt.timestamp()
                        ts_iso = dt.isoformat()
                    except Exception:
                        ts_epoch = None

                raw_headers = {
                    "From": sender,
                    "To": recipient,
                    "Subject": subject,
                    "Date": raw_date,
                    "Message-ID": message_id,
                    "Content-Type": str(msg.get("content-type", "")),
                }

                evt = NormalizedEvent(
                    event_id=f"EVT-MAIL-{fn[:8]}-{self.records_valid + 1:07d}",
                    source_dataset=self.source_dataset,
                    source_file=fn,
                    source_record_id=self.records_valid + 1,
                    event_category="email",
                    event_timestamp=ts_epoch,
                    event_timestamp_iso=ts_iso,
                    protocol="smtp",
                    event_action="send_mail",
                    label=self.default_label,
                    detailed_label="spam" if self.default_label == "malicious" else "ham",
                    is_historical=True,
                    raw_fields=raw_headers,
                )

                self.records_valid += 1
                yield evt

    def get_quality_report(self) -> Dict[str, Any]:
        """Genera un informe auditable de calidad de ingesta de correos."""
        return {
            "source_dataset": self.source_dataset,
            "directory": self.directory_path,
            "format": "RFC-822-MIME",
            "files_scanned": self.files_scanned,
            "records_valid": self.records_valid,
            "records_malformed": self.records_malformed,
            "error_sample": self.errors[:10],
        }
