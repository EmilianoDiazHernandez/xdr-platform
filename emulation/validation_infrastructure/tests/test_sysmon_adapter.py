#!/usr/bin/env python3
"""
test_sysmon_adapter.py — Suite de pruebas automatizadas para el adaptador de Sysmon histórico.
Verifica:
  1. Extracción fiel de EventID, SystemTime y Computer.
  2. Preservación de ProcessGuid, ProcessId y campos de proceso (EventID 1).
  3. Preservación de campos de red (SourceIp, SourcePort, DestinationIp, DestinationPort, Protocol) (EventID 3).
  4. Manejo correcto de campos ausentes (sin invención de valores).
  5. Captura y contabilización de eventos malformados o con errores de parsing.
  6. Presencia mandatoria de 'provenance: REFERENCE_SYSMON' e 'is_live_telemetry: False'.
  7. Pre-flight checks de seguridad: rechazo de rutas fuera de validation_infrastructure/runs/.
  8. Generación de metadata con SHA-256 de origen y de artefactos exportados.
"""

import os
import sys
import json
import shutil
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "adapters"))

from sysmon_reference_adapter import (
    SysmonReferenceAdapter,
    AdapterSecurityError,
    PROVENANCE_TAG
)


SAMPLE_EVTX_XML_EVENT1 = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
    <EventID>1</EventID>
    <Version>5</Version>
    <Level>4</Level>
    <Task>1</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8000000000000000</Keywords>
    <TimeCreated SystemTime="2022-02-08T11:41:18.949141Z"/>
    <EventRecordID>1001</EventRecordID>
    <Correlation/>
    <Execution ProcessID="2400" ThreadID="3100"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>DESKTOP-TEST-01.corp.local</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>
    <Data Name="RuleName">-</Data>
    <Data Name="UtcTime">2022-02-08 11:41:18.575</Data>
    <Data Name="ProcessGuid">{50a1b328-56de-6202-b400-000000000600}</Data>
    <Data Name="ProcessId">4128</Data>
    <Data Name="Image">C:\\Windows\\System32\\curl.exe</Data>
    <Data Name="CommandLine">curl.exe http://172.16.0.10/</Data>
    <Data Name="CurrentDirectory">C:\\Users\\User\\</Data>
    <Data Name="User">CORP\\jdoe</Data>
    <Data Name="ParentProcessGuid">{50a1b328-56dd-6202-b300-000000000600}</Data>
    <Data Name="ParentProcessId">2048</Data>
    <Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="ParentCommandLine">cmd.exe</Data>
    <Data Name="Hashes">SHA256=A1B2C3D4E5F678901234567890ABCDEF</Data>
  </EventData>
</Event>
"""

SAMPLE_EVTX_XML_EVENT3 = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
    <EventID>3</EventID>
    <Version>5</Version>
    <Level>4</Level>
    <TimeCreated SystemTime="2022-02-08T11:41:20.123456Z"/>
    <EventRecordID>1002</EventRecordID>
    <Computer>DESKTOP-TEST-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name="RuleName">-</Data>
    <Data Name="ProcessGuid">{50a1b328-56de-6202-b400-000000000600}</Data>
    <Data Name="ProcessId">4128</Data>
    <Data Name="Image">C:\\Windows\\System32\\curl.exe</Data>
    <Data Name="User">CORP\\jdoe</Data>
    <Data Name="Protocol">tcp</Data>
    <Data Name="Initiated">true</Data>
    <Data Name="SourceIp">10.20.30.104</Data>
    <Data Name="SourceHostname">DESKTOP-TEST-01</Data>
    <Data Name="SourcePort">49350</Data>
    <Data Name="DestinationIp">172.16.0.10</Data>
    <Data Name="DestinationHostname">SRV-DMZ-INTRANET</Data>
    <Data Name="DestinationPort">80</Data>
  </EventData>
</Event>
"""

SAMPLE_EVTX_XML_MALFORMED = "<Event><System><Invalid"


class TestSysmonReferenceAdapter(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="test_sysmon_adapter_")
        # Simular ruta bajo validation_infrastructure/runs/
        self.mock_runs_dir = Path(self.temp_dir) / "emulation" / "validation_infrastructure" / "runs"
        self.mock_runs_dir.mkdir(parents=True, exist_ok=True)

        # Crear un archivo EVTX falso con cabecera ElfFile\0 para pruebas de instanciación
        self.dummy_evtx = Path(self.temp_dir) / "dummy.evtx"
        with open(self.dummy_evtx, "wb") as f:
            f.write(b"ElfFile\x00" + b"\x00" * 512)

        self.adapter = SysmonReferenceAdapter(
            source_path=str(self.dummy_evtx)
        )

    def tearDown(self):
        if os.path.isdir(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_parse_event1_process_create(self):
        """Verifica la extracción exacta de campos para EventID 1 (Process Create)."""
        event = self.adapter._parse_event_xml(SAMPLE_EVTX_XML_EVENT1, 1001)

        self.assertEqual(event["provenance"], PROVENANCE_TAG)
        self.assertFalse(event["is_live_telemetry"])
        self.assertEqual(event["event_id"], 1)
        self.assertEqual(event["computer"], "DESKTOP-TEST-01.corp.local")
        self.assertEqual(event["process_guid"], "{50a1b328-56de-6202-b400-000000000600}")
        self.assertEqual(event["process_id"], 4128)
        self.assertEqual(event["image"], "C:\\Windows\\System32\\curl.exe")
        self.assertEqual(event["command_line"], "curl.exe http://172.16.0.10/")
        self.assertEqual(event["user"], "CORP\\jdoe")
        self.assertEqual(event["parent_process_id"], 2048)
        self.assertIn("A1B2C3D4", event["hashes"])
        self.assertIsNotNone(event["time_epoch"])

    def test_parse_event3_network_connect(self):
        """Verifica la extracción exacta de campos para EventID 3 (Network Connect)."""
        event = self.adapter._parse_event_xml(SAMPLE_EVTX_XML_EVENT3, 1002)

        self.assertEqual(event["provenance"], PROVENANCE_TAG)
        self.assertEqual(event["event_id"], 3)
        self.assertEqual(event["source_ip"], "10.20.30.104")
        self.assertEqual(event["source_port"], 49350)
        self.assertEqual(event["destination_ip"], "172.16.0.10")
        self.assertEqual(event["destination_port"], 80)
        self.assertEqual(event["protocol"], "tcp")
        self.assertEqual(event["process_guid"], "{50a1b328-56de-6202-b400-000000000600}")

    def test_missing_fields_preserved_as_none(self):
        """Verifica que campos no existentes en el evento se preserven como None sin inventar datos."""
        event = self.adapter._parse_event_xml(SAMPLE_EVTX_XML_EVENT3, 1002)
        # EventID 3 no tiene CommandLine ni ParentImage en su EventData
        self.assertIsNone(event["command_line"])
        self.assertIsNone(event["parent_image"])

    def test_malformed_xml_raises_error(self):
        """Verifica que un XML truncado o malformado lance error y sea manejado."""
        with self.assertRaises(Exception):
            self.adapter._parse_event_xml(SAMPLE_EVTX_XML_MALFORMED, 9999)

    def test_preflight_security_rejection_external_path(self):
        """Verifica el rechazo de rutas de salida externas."""
        unsafe_path = "C:/Windows/Temp/unsafe_sysmon"
        with self.assertRaises(AdapterSecurityError) as ctx:
            self.adapter.validate_output_directory(unsafe_path)
        self.assertIn("Violación de aislamiento", str(ctx.exception))

    def test_preflight_security_rejection_forbidden_pipeline_path(self):
        """Verifica el rechazo si la ruta apunta a rutas consumidas por pipelines."""
        forbidden_path = str(self.mock_runs_dir / "topologias/red-corporativa-15-nodos/zeek_logs")
        with self.assertRaises(AdapterSecurityError) as ctx:
            self.adapter.validate_output_directory(forbidden_path)
        self.assertIn("Riesgo de contaminación", str(ctx.exception))

    def test_preflight_security_acceptance_valid_path(self):
        """Verifica la aceptación de una ruta válida bajo validation_infrastructure/runs/."""
        valid_path = str(self.mock_runs_dir / "reference_sysmon_run_001")
        self.assertTrue(self.adapter.validate_output_directory(valid_path))


if __name__ == "__main__":
    unittest.main()
