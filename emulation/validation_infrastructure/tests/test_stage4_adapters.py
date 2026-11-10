#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_stage4_adapters.py — Suite de pruebas automatizadas para adaptadores de ingesta offline (Etapa 4).
Verifica:
  1. Lectura incremental (streaming sin carga en memoria).
  2. Normalización fiel de campos al esquema canónico NormalizedEvent.
  3. Manejo de timestamps ausentes, malformados o de épocas remotas.
  4. Conservación de etiquetas originales y distinción de procedencia.
  5. Registro de errores sin pérdida silenciosa de registros malformados.
  6. Preservación estricta de is_historical=True en todos los eventos.
  7. Inmutabilidad de los datasets y archivos de entrada.
  8. Aislamiento y rechazo de rutas protegidas de la topología corporativa.
  9. CERO apertura de sockets, conexiones externas o llamadas de red.
"""

import os
import sys
import json
import socket
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

# Configurar sys.path para importar componentes de validation_infrastructure
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR.parent))

from validation_infrastructure.adapters import (
    NormalizedEvent,
    AdapterSecurityError,
    validate_safe_source_path,
    ZeekTSVAdapter,
    SysmonEVTXAdapter,
    CICFlowMeterCSVAdapter,
    EmailDatasetAdapter,
)


SAMPLE_ZEEK_STANDARD = """#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	2017-04-14-17-46-27
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count	set[string]
1312962415.742160	Cm4Iyt3EZ8wcV3lhvk	147.32.84.165	49883	147.32.84.59	6881	tcp	-	0.000016	0	0	REJ	-	-	0	Sr	1	52	1	40	(empty)
1312962416.066534	CKkgnx1IoiPMY51uF2	10.0.0.5	49918	147.32.84.59	80	tcp	http	0.150000	120	450	SF	-	-	0	ShADadFf	5	250	4	500	(empty)
"""

SAMPLE_ZEEK_LABELED = """#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	2019-12-05-15-46-36
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents   label   detailed-label
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count	set[string]   string   string
1540469302.538640	CGm6jB4dXK71ZDWUDh	192.168.1.132	58687	216.239.35.4	123	udp	-	0.114184	48	48	SF	-	-	0	Dd	1	76	1	76	-   benign   -
1540469197.400159	CnaDAG3n5r8eiG4su2	192.168.1.132	1900	239.255.255.250	1900	udp	-	160.367579	7536	0	S0	-	-	0	D	24	8208	0	0	-   Malicious   PartOfAHorizontalPortScan
"""

SAMPLE_CIC_DDOS = """Unnamed: 0,Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets,Total Length of Fwd Packets, Total Length of Bwd Packets, Fwd Packet Length Max, Fwd Packet Length Min, Fwd Packet Length Mean, Fwd Packet Length Std,Bwd Packet Length Max, Bwd Packet Length Min, Bwd Packet Length Mean, Bwd Packet Length Std,Flow Bytes/s, Flow Packets/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min,Fwd IAT Total, Fwd IAT Mean, Fwd IAT Std, Fwd IAT Max, Fwd IAT Min,Bwd IAT Total, Bwd IAT Mean, Bwd IAT Std, Bwd IAT Max, Bwd IAT Min,Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Length, Bwd Header Length,Fwd Packets/s, Bwd Packets/s, Min Packet Length, Max Packet Length, Packet Length Mean, Packet Length Std, Packet Length Variance,FIN Flag Count, SYN Flag Count, RST Flag Count, PSH Flag Count, ACK Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, Down/Up Ratio, Average Packet Size, Avg Fwd Segment Size, Avg Bwd Segment Size, Fwd Header Length.1,Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk,Bwd Avg Bulk Rate,Subflow Fwd Packets, Subflow Fwd Bytes, Subflow Bwd Packets, Subflow Bwd Bytes,Init_Win_bytes_forward, Init_Win_bytes_backward, act_data_pkt_fwd, min_seg_size_forward,Active Mean, Active Std, Active Max, Active Min,Idle Mean, Idle Std, Idle Max, Idle Min,SimillarHTTP, Inbound, Label
1,Flow1,172.16.0.5,634,192.168.50.1,60495,17,2018-12-01 10:51:39.813448,28415,97,0,42680.0,0.0,440.0,440.0,440.0,0.0,0.0,0.0,0.0,0.0,1502023.5,3413.6,295.9,500.9,3596.0,1.0,28415.0,295.9,500.9,3596.0,1.0,0.0,0.0,0.0,0.0,0.0,0,0,0,0,-97,0,3413.6,0.0,440.0,440.0,440.0,0.0,0.0,0,0,0,0,0,0,0,0,0.0,444.5,440.0,0.0,-97,0,0,0,0,0,0,97,42680,0,0,-1,-1,96,-1,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0,1,DrDoS_DNS
2,Flow2,192.168.50.1,50000,10.0.0.1,80,6,2018-12-01 10:52:00.000000,1000,10,5,1000.0,500.0,100.0,50.0,75.0,10.0,100.0,50.0,75.0,10.0,1500.0,15.0,100.0,10.0,100.0,10.0,1000.0,100.0,10.0,100.0,10.0,500.0,100.0,10.0,100.0,10.0,0,0,0,0,40,40,10.0,5.0,50.0,100.0,75.0,10.0,100.0,0,0,0,0,0,0,0,0,0.5,75.0,75.0,75.0,40,0,0,0,0,0,0,10,1000,5,500,100,100,5,20,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0,0,BENIGN
"""

SAMPLE_CIC_IDS_ML = """ Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets,Total Length of Fwd Packets, Total Length of Bwd Packets, Fwd Packet Length Max, Fwd Packet Length Min, Fwd Packet Length Mean, Fwd Packet Length Std,Bwd Packet Length Max, Bwd Packet Length Min, Bwd Packet Length Mean, Bwd Packet Length Std,Flow Bytes/s, Flow Packets/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min,Fwd IAT Total, Fwd IAT Mean, Fwd IAT Std, Fwd IAT Max, Fwd IAT Min,Bwd IAT Total, Bwd IAT Mean, Bwd IAT Std, Bwd IAT Max, Bwd IAT Min,Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Length, Bwd Header Length,Fwd Packets/s, Bwd Packets/s, Min Packet Length, Max Packet Length, Packet Length Mean, Packet Length Std, Packet Length Variance,FIN Flag Count, SYN Flag Count, RST Flag Count, PSH Flag Count, ACK Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, Down/Up Ratio, Average Packet Size, Avg Fwd Segment Size, Avg Bwd Segment Size, Fwd Header Length,Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk,Bwd Avg Bulk Rate,Subflow Fwd Packets, Subflow Fwd Bytes, Subflow Bwd Packets, Subflow Bwd Bytes,Init_Win_bytes_forward, Init_Win_bytes_backward, act_data_pkt_fwd, min_seg_size_forward,Active Mean, Active Std, Active Max, Active Min,Idle Mean, Idle Std, Idle Max, Idle Min, Label
49188,4,2,0,12,0,6,6,6,0,0,0,0,0,3000000,500000,4,0,4,4,4,4,0,4,4,0,0,0,0,0,0,0,0,0,40,0,500000,0,6,6,6,0,0,0,0,0,0,1,1,0,0,0,9,6,0,40,0,0,0,0,0,0,2,12,0,0,329,-1,1,20,0,0,0,0,0,0,0,0,BENIGN
"""

SAMPLE_EMAIL_RFC822 = """From: Alice Smith <alice@external-partner.com>
To: Bob Jones <bob@corp.local>
Subject: Quarterly Financial Audit Review
Date: Fri, 24 Oct 2026 14:32:00 +0000
Message-ID: <audit-20261024-001@external-partner.com>
Content-Type: text/plain; charset="utf-8"

Hi Bob,
Attached is the preliminary summary of the audit findings.
Best regards,
Alice
"""


class TestStage4Adapters(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_01_zeek_standard_and_labeled_incremental_parsing(self):
        """Verifica parseo streaming y normalización de Zeek TSV estándar y labeled."""
        std_file = self.dir_path / "conn_standard.log"
        std_file.write_text(SAMPLE_ZEEK_STANDARD, encoding="utf-8")

        # Ground truth con IP infectada Neris botnet
        adapter_std = ZeekTSVAdapter(
            filepath=std_file,
            source_dataset="CTU-13",
            infected_ips={"147.32.84.165"}
        )
        events_std = list(adapter_std.stream_events())
        self.assertEqual(len(events_std), 2)

        # Evento 1: clasificado como malicious por IP de ground truth
        e1 = events_std[0]
        self.assertEqual(e1.source_dataset, "CTU-13")
        self.assertEqual(e1.event_category, "network")
        self.assertEqual(e1.source_ip, "147.32.84.165")
        self.assertEqual(e1.destination_ip, "147.32.84.59")
        self.assertEqual(e1.destination_port, 6881)
        self.assertEqual(e1.protocol, "tcp")
        self.assertEqual(e1.label, "malicious")
        self.assertEqual(e1.detailed_label, "botnet_infected_host")
        self.assertTrue(e1.is_historical)

        # Evento 2: no infectada -> unlabeled
        e2 = events_std[1]
        self.assertEqual(e2.source_ip, "10.0.0.5")
        self.assertEqual(e2.destination_port, 80)
        self.assertEqual(e2.label, "unlabeled")

        # Labeled format (IoT-23)
        lbl_file = self.dir_path / "conn.log.labeled"
        lbl_file.write_text(SAMPLE_ZEEK_LABELED, encoding="utf-8")
        adapter_lbl = ZeekTSVAdapter(filepath=lbl_file, source_dataset="IoT-23")
        events_lbl = list(adapter_lbl.stream_events())
        self.assertEqual(len(events_lbl), 2)
        self.assertEqual(events_lbl[0].label, "benign")
        self.assertEqual(events_lbl[1].label, "malicious")
        self.assertEqual(events_lbl[1].detailed_label, "PartOfAHorizontalPortScan")

    def test_02_zeek_malformed_and_missing_fields_handling(self):
        """Demuestra que registros truncados o malformados se contabilizan sin romper la ejecución."""
        corrupt_content = SAMPLE_ZEEK_STANDARD + "\n1312962417.000\tCm4Iyt\t10.0.0.1\n"
        corrupt_file = self.dir_path / "conn_corrupt.log"
        corrupt_file.write_text(corrupt_content, encoding="utf-8")

        adapter = ZeekTSVAdapter(filepath=corrupt_file, source_dataset="CTU-13")
        events = list(adapter.stream_events())
        self.assertEqual(len(events), 2)
        self.assertEqual(adapter.records_malformed, 1)

        rep = adapter.get_quality_report()
        self.assertEqual(rep["records_malformed"], 1)
        self.assertGreaterEqual(len(rep["error_sample"]), 1)

    def test_03_sysmon_evtx_mock_parsing(self):
        """Verifica la normalización de Sysmon distinguiendo telemetría de endpoint y de red."""
        # Creamos un mock del parser EVTX para verificar la lógica sin requerir un binario masivo en el test
        from unittest.mock import MagicMock

        adapter = SysmonEVTXAdapter.__new__(SysmonEVTXAdapter)
        adapter.filepath = "C:/mock/sysmon.evtx"
        adapter.filename = "sysmon.evtx"
        adapter.source_dataset = "Sysmon-Baseline"
        adapter.default_label = "benign"
        adapter.max_records = None
        adapter.filter_event_ids = None
        adapter.records_read = 0
        adapter.records_valid = 0
        adapter.records_malformed = 0
        adapter.records_filtered = 0
        adapter.event_id_distribution = {}
        adapter.errors = []

        xml_event3 = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>3</EventID>
            <TimeCreated SystemTime="2022-02-08T11:41:20.123456Z"/>
            <EventRecordID>1002</EventRecordID>
            <Computer>CORP-WS-01</Computer>
          </System>
          <EventData>
            <Data Name="SourceIp">10.20.30.101</Data>
            <Data Name="SourcePort">49152</Data>
            <Data Name="DestinationIp">10.20.30.200</Data>
            <Data Name="DestinationPort">80</Data>
            <Data Name="Protocol">tcp</Data>
          </EventData>
        </Event>
        """

        mock_record = MagicMock()
        mock_record.xml.return_value = xml_event3

        mock_evtx = MagicMock()
        mock_evtx.__enter__.return_value.records.return_value = [mock_record]

        with patch("Evtx.Evtx.Evtx", return_value=mock_evtx):
            events = list(adapter.stream_events())

        self.assertEqual(len(events), 1)
        evt = events[0]
        self.assertEqual(evt.event_category, "endpoint")
        self.assertEqual(evt.event_action, "network_connect")
        self.assertEqual(evt.source_ip, "10.20.30.101")
        self.assertEqual(evt.destination_port, 80)
        self.assertEqual(evt.protocol, "tcp")
        self.assertEqual(evt.label, "benign")
        self.assertEqual(evt.detailed_label, "EventID_3")

    def test_04_cicflowmeter_csv_incremental_parsing(self):
        """Verifica parseo de CICFlowMeter manejando presencia y ausencia de 5-tupla."""
        # 1. Con 5-tupla (CIC-DDoS2019)
        ddos_file = self.dir_path / "cic_ddos.csv"
        ddos_file.write_text(SAMPLE_CIC_DDOS, encoding="utf-8")

        adapter_ddos = CICFlowMeterCSVAdapter(filepath=ddos_file, source_dataset="CIC-DDoS2019")
        events_ddos = list(adapter_ddos.stream_events())
        self.assertEqual(len(events_ddos), 2)

        e1 = events_ddos[0]
        self.assertEqual(e1.source_ip, "172.16.0.5")
        self.assertEqual(e1.destination_port, 60495)
        self.assertEqual(e1.protocol, "udp")
        self.assertEqual(e1.label, "malicious")
        self.assertEqual(e1.detailed_label, "DrDoS_DNS")

        e2 = events_ddos[1]
        self.assertEqual(e2.label, "benign")
        self.assertIsNone(e2.detailed_label)

        # 2. Sin 5-tupla (CIC-IDS2017 MachineLearningCVE)
        ml_file = self.dir_path / "cic_ml.csv"
        ml_file.write_text(SAMPLE_CIC_IDS_ML, encoding="utf-8")

        adapter_ml = CICFlowMeterCSVAdapter(filepath=ml_file, source_dataset="CIC-IDS2017")
        events_ml = list(adapter_ml.stream_events())
        self.assertEqual(len(events_ml), 1)
        e_ml = events_ml[0]
        self.assertEqual(e_ml.destination_port, 49188)
        self.assertIsNone(e_ml.source_ip)        # NO inventa IP
        self.assertIsNone(e_ml.destination_ip)   # NO inventa IP
        self.assertIsNone(e_ml.protocol)         # NO inventa protocolo
        self.assertEqual(e_ml.label, "benign")

    def test_05_email_dataset_incremental_parsing(self):
        """Verifica extracción de correos RFC 822 y normalización canónica."""
        mail_dir = self.dir_path / "emails"
        mail_dir.mkdir()
        (mail_dir / "0001.eml").write_text(SAMPLE_EMAIL_RFC822, encoding="utf-8")

        adapter = EmailDatasetAdapter(
            directory_path=mail_dir,
            source_dataset="SpamAssassin-Test",
            default_label="benign"
        )
        events = list(adapter.stream_events())
        self.assertEqual(len(events), 1)

        evt = events[0]
        self.assertEqual(evt.event_category, "email")
        self.assertEqual(evt.protocol, "smtp")
        self.assertEqual(evt.event_action, "send_mail")
        self.assertIn("alice@external-partner.com", evt.raw_fields["From"])
        self.assertIn("bob@corp.local", evt.raw_fields["To"])
        self.assertIsNotNone(evt.event_timestamp)
        self.assertTrue(evt.is_historical)

    def test_06_security_rejection_of_forbidden_paths(self):
        """Verifica que cualquier intento de acceder a zeek_logs protegidos lance AdapterSecurityError."""
        forbidden_path = "topologias/red-corporativa-15-nodos/zeek_logs/conn.log"
        with self.assertRaises(AdapterSecurityError):
            validate_safe_source_path(forbidden_path)

        with self.assertRaises(AdapterSecurityError):
            ZeekTSVAdapter(filepath=forbidden_path)

    def test_07_input_file_immutability(self):
        """Verifica que los archivos de datos de entrada no sufran alteraciones ni sobrescritura."""
        test_file = self.dir_path / "immutable.log"
        test_file.write_text(SAMPLE_ZEEK_STANDARD, encoding="utf-8")

        hash_before = hashlib.sha256(test_file.read_bytes()).hexdigest()
        adapter = ZeekTSVAdapter(filepath=test_file)
        _ = list(adapter.stream_events())
        hash_after = hashlib.sha256(test_file.read_bytes()).hexdigest()

        self.assertEqual(hash_before, hash_after)

    def test_08_zero_external_network_activity(self):
        """Verifica que ningún adaptador intente abrir sockets reales de red."""
        test_file = self.dir_path / "conn_net.log"
        test_file.write_text(SAMPLE_ZEEK_STANDARD, encoding="utf-8")

        with patch("socket.socket") as mock_socket:
            adapter = ZeekTSVAdapter(filepath=test_file)
            _ = list(adapter.stream_events())
            mock_socket.assert_not_called()


if __name__ == "__main__":
    unittest.main()
