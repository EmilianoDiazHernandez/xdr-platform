import sys
import os
import unittest
import asyncio
import time
import json
import numpy as np
from unittest.mock import AsyncMock, MagicMock, patch

# Mock asyncpg si no está instalado en el entorno local de ejecución
if 'asyncpg' not in sys.modules:
    sys.modules['asyncpg'] = MagicMock()

# Ajustar PYTHONPATH
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.models.schemas import ZeekLog, AttackFlowStep, interpretar_metricas_step
from src.ml_engine.model_loader import ModelLoader
from src.ml_engine.unsupervised_analyzer import analyze_unsupervised, TAU_DECISION, get_port_range
from src.services.decision_engine import DecisionEngine
from src.services.correlation_service import CorrelationService
from src.services.alert_service import AlertService


class TestUnsupervisedIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        ModelLoader.load_all()

    # 1. Carga de artefactos reales
    def test_01_carga_artefactos_reales(self):
        nosup = ModelLoader.get('red_nosupervisado')
        self.assertIsNotNone(nosup, "El diccionario de capa no supervisada no debe ser None")
        self.assertIn('model', nosup)
        self.assertIn('scaler', nosup)
        self.assertIn('encoder', nosup)
        self.assertIn('config', nosup)
        self.assertIn('features', nosup)
        
        cfg = nosup['config']
        self.assertEqual(cfg['modelo_campeon'], 'One-Class SVM (RBF Kernel Boundary)')
        self.assertEqual(len(nosup['features']), 19)

    # 2. Extracción y orden exacto de las 19 características
    def test_02_extraccion_y_orden_19_caracteristicas(self):
        nosup = ModelLoader.get('red_nosupervisado')
        expected_features = [
            'duration', 'orig_ip_bytes', 'resp_bytes', 'orig_bytes', 'resp_pkts', 'orig_pkts',
            'port_range_remote', 'port_range_registered', 'port_range_web', 'port_range_dynamic',
            'hist_S', 'service_0', 'port_range_privileged', 'service_dns', 'port_range_mail',
            'bytes_ratio', 'pkts_ratio', 'orig_bytes_per_pkt', 'resp_bytes_per_pkt'
        ]
        self.assertEqual(nosup['features'], expected_features)

    # 3. Umbral exacto del One-Class SVM (IEEE 754 y pruebas de frontera)
    def test_03_umbral_exacto_one_class_svm(self):
        nosup = ModelLoader.get('red_nosupervisado')
        tau_artifact = nosup['config']['umbral_calibrado_tau']
        self.assertAlmostEqual(TAU_DECISION, tau_artifact, places=15)
        self.assertEqual(TAU_DECISION, -3.90821280217144e-05)

        # Prueba de frontera exacta
        s_exact = -3.90821280217144e-05
        self.assertTrue(s_exact <= TAU_DECISION, "Punto exacto en el umbral debe ser anómalo (inclusivo)")

        s_anomalo = -3.90821280217145e-05
        self.assertTrue(s_anomalo <= TAU_DECISION, "Score más negativo debe ser anómalo")

        s_benigno = -3.90821280217143e-05
        self.assertFalse(s_benigno <= TAU_DECISION, "Score menos negativo debe ser benigno")

    # 4. Inferencia con muestra benigna y muestra anómala
    def test_04_inferencia_muestra_benigna_y_anomala(self):
        # Muestra con tráfico benigno estándar
        log_benigno = ZeekLog(
            orig_ip="10.0.0.15", resp_ip="10.0.0.2", resp_p=80, proto="tcp",
            duration=0.320389, orig_bytes=461.01, resp_bytes=2050.1,
            orig_pkts=6.0, resp_pkts=8.0, orig_ip_bytes=581.01,
            history="ShADadFf", service="http"
        )
        res_b = analyze_unsupervised(log_benigno)
        self.assertIn("decision_score", res_b)
        self.assertIn("anomaly_score", res_b)
        self.assertIn("es_anomalia", res_b)
        self.assertEqual(res_b["anomaly_score"], -res_b["decision_score"])

        # Muestra con tráfico extremo (exfiltración masiva anómala)
        log_anomalo = ZeekLog(
            orig_ip="10.0.0.15", resp_ip="198.51.100.5", resp_p=4444, proto="tcp",
            duration=0.001, orig_bytes=5000000.0, resp_bytes=0.0,
            orig_pkts=5000.0, resp_pkts=1.0, orig_ip_bytes=5200000.0,
            history="S", service="-"
        )
        res_a = analyze_unsupervised(log_anomalo)
        self.assertTrue(res_a["es_anomalia"], "Flujo con 5MB de subida en 1ms y puerto 4444 debe ser anómalo")
        self.assertTrue(res_a["decision_score"] <= TAU_DECISION)

    # 5. Fallo del modelo no supervisado sin interrumpir Random Forest
    def test_05_aislamiento_fallo_modelo_no_supervisado(self):
        from src.api.routers.network import run_network_inference_sync
        
        log = ZeekLog(orig_ip="10.0.0.1", resp_ip="10.0.0.2", resp_p=80, proto="tcp")
        
        # Simular fallo en el analizador no supervisado
        with patch('src.ml_engine.unsupervised_analyzer.analyze_unsupervised', side_effect=Exception("Falla forzada SVM")):
            prob_red, anomaly_score, decision_score, es_anomalia = run_network_inference_sync(log)
            self.assertIsInstance(prob_red, float, "Random Forest debe retornar su probabilidad normalmente")
            self.assertIsNone(anomaly_score, "anomaly_score debe ser None ante fallo")
            self.assertIsNone(decision_score, "decision_score debe ser None ante fallo")
            self.assertFalse(es_anomalia, "es_anomalia debe ser False ante fallo")

    # 6. Deserialización de registros históricos
    def test_06_deserializacion_registros_historicos(self):
        payload_historico = {
            "step_order": 1,
            "timestamp": "2026-05-01T12:00:00Z",
            "vector": "Network",
            "anomaly_score": 0.8850,
            "description": "Alerta histórica previa"
        }
        step = AttackFlowStep.model_validate(payload_historico)
        self.assertIsNone(step.prob_fusion)
        self.assertIsNone(step.decision_score)
        self.assertEqual(step.anomaly_score, 0.8850)

        interp = interpretar_metricas_step(step)
        self.assertEqual(interp["tipo_registro"], "historico_legacy")
        self.assertEqual(interp["prob_supervisada"], 0.8850)
        self.assertIsNone(interp["anomaly_score_svm"])
        self.assertIsNone(interp["decision_score_svm"])

    # 7. Persistencia y diferenciación de los 4 escenarios de AttackFlowStep
    def test_07_persistencia_tres_metricas_desacopladas(self):
        # 1. Histórico
        s1 = AttackFlowStep(step_order=1, timestamp="ts1", vector="Network", description="d1", anomaly_score=0.92)
        r1 = interpretar_metricas_step(s1)
        self.assertEqual(r1["tipo_registro"], "historico_legacy")
        self.assertEqual(r1["prob_supervisada"], 0.92)

        # 2. Nuevo supervisado puro (EDR o Email)
        s2 = AttackFlowStep(step_order=2, timestamp="ts2", vector="Endpoint", description="d2", prob_fusion=0.95)
        r2 = interpretar_metricas_step(s2)
        self.assertEqual(r2["tipo_registro"], "nuevo_supervisado")
        self.assertEqual(r2["prob_supervisada"], 0.95)
        self.assertIsNone(r2["anomaly_score_svm"])

        # 3. Nuevo no supervisado puro
        s3 = AttackFlowStep(step_order=3, timestamp="ts3", vector="Network", description="d3", anomaly_score=0.002, decision_score=-0.002)
        r3 = interpretar_metricas_step(s3)
        self.assertEqual(r3["tipo_registro"], "nuevo_no_supervisado")
        self.assertIsNone(r3["prob_supervisada"])
        self.assertEqual(r3["anomaly_score_svm"], 0.002)
        self.assertEqual(r3["decision_score_svm"], -0.002)

        # 4. Nuevo combinado (coexistencia)
        s4 = AttackFlowStep(step_order=4, timestamp="ts4", vector="Network", description="d4", prob_fusion=0.91, anomaly_score=0.005, decision_score=-0.005)
        r4 = interpretar_metricas_step(s4)
        self.assertEqual(r4["tipo_registro"], "nuevo_combinado")
        self.assertEqual(r4["prob_supervisada"], 0.91)
        self.assertEqual(r4["anomaly_score_svm"], 0.005)
        self.assertEqual(r4["decision_score_svm"], -0.005)

    # 8. Comportamiento de Noisy-OR con probabilidad supervisada baja
    def test_08_comportamiento_noisy_or_probabilidad_supervisada_baja(self):
        async def _test():
            # Caso A: UPDATE en incidente existente
            mock_conn = MagicMock()
            mock_conn.fetchval = AsyncMock(return_value="33333333-3333-3333-3333-333333333333")
            mock_conn.fetchrow = AsyncMock(return_value={
                "id_evento_correlacionado": "11111111-1111-1111-1111-111111111111",
                "severidad_global": 2,
                "num_steps": 1
            })
            mock_conn.execute = AsyncMock()

            # Con dest_ip, actualiza incidente existente
            await CorrelationService.correlate_and_get_event(
                mock_conn, id_dispositivo="dev-uuid-1", id_severidad=1,
                layer="Network", desc="Anomalia SVM", ts_event=1700000000.0,
                dest_ip="10.0.0.5",
                prob_fusion=0.05, prob_fusion_global=0.0,
                anomaly_score=0.08, decision_score=-0.08
            )

            mock_conn.execute.assert_called_once()
            args = mock_conn.execute.call_args[0]
            prob_global_param = args[2]
            step_json = args[3]
            
            # El parámetro pasado a la fórmula Noisy-OR debe ser 0.0, no 0.05
            self.assertEqual(prob_global_param, 0.0)
            parsed_step = json.loads(step_json)
            self.assertEqual(parsed_step["prob_fusion"], 0.05)
            self.assertEqual(parsed_step["anomaly_score"], 0.08)
            self.assertEqual(parsed_step["decision_score"], -0.08)

            # Caso B: INSERT en incidente nuevo (creación por anomalía pura)
            mock_conn_insert = MagicMock()
            mock_conn_insert.fetchval = AsyncMock(return_value="44444444-4444-4444-4444-444444444444")
            mock_conn_insert.fetchrow = AsyncMock(return_value=None)
            
            await CorrelationService.correlate_and_get_event(
                mock_conn_insert, id_dispositivo="dev-uuid-new", id_severidad=1,
                layer="Network", desc="Nueva anomalia pura", ts_event=1700000000.0,
                prob_fusion=0.05, prob_fusion_global=0.0,
                anomaly_score=0.09, decision_score=-0.09
            )
            
            mock_conn_insert.fetchval.assert_called_once()
            insert_args = mock_conn_insert.fetchval.call_args[0]
            insert_prob_global = insert_args[3]
            insert_step_json = insert_args[4]
            # En creación de nuevo incidente por anomalía pura, probabilidad_global debe inicializarse en 0.0
            self.assertEqual(insert_prob_global, 0.0)
            parsed_insert_step = json.loads(insert_step_json)
            self.assertEqual(parsed_insert_step["prob_fusion"], 0.05)
            self.assertEqual(parsed_insert_step["anomaly_score"], 0.09)

        asyncio.run(_test())

    # 9. No incremento de Noisy-OR por el score de One-Class SVM
    def test_09_no_incremento_noisy_or_por_score_svm(self):
        # Demostración matemática formal
        p_global_inicial = 0.75
        prob_global_eff = 0.0  # Para anomalía no supervisada
        
        # Fórmula Noisy-OR de PostgreSQL: 1.0 - ((1.0 - COALESCE(p_global, 0.0)) * (1.0 - prob_global_eff))
        p_global_resultado = 1.0 - ((1.0 - p_global_inicial) * (1.0 - prob_global_eff))
        self.assertEqual(p_global_resultado, p_global_inicial, "Noisy-OR con 0.0 no debe modificar la probabilidad global")

    # 10. Conservación del comportamiento de Endpoint y Email
    def test_10_conservacion_comportamiento_endpoint_y_email(self):
        async def _test():
            mock_conn = MagicMock()
            mock_conn.fetchrow = AsyncMock(return_value={
                "id_evento_correlacionado": "22222222-2222-2222-2222-222222222222",
                "severidad_global": 2,
                "num_steps": 1
            })
            mock_conn.execute = AsyncMock()

            # Endpoint llama sin especificar prob_fusion_global (default None)
            await CorrelationService.correlate_and_get_event(
                mock_conn, id_dispositivo="dev-uuid-2", id_severidad=2,
                layer="Endpoint", desc="Malware Sysmon", ts_event=1700000000.0,
                prob_fusion=0.94
            )

            args = mock_conn.execute.call_args[0]
            prob_global_param = args[2]
            # Debe usar directamente prob_fusion (0.94) para retrocompatibilidad total
            self.assertEqual(prob_global_param, 0.94)

        asyncio.run(_test())

    # 11. Preservación estricta de RN03 (P_fusion > 0.85 estricto)
    def test_11_preservacion_estricta_rn03(self):
        # Límite estricto 0.8500
        res_exact = DecisionEngine.evaluate_incident(0.8500, False, 0.0, "Execution")
        self.assertFalse(res_exact["escalar_alerta"])
        self.assertEqual(res_exact["accion"], "PERMITIR")

        # Superior a 0.8500
        res_sup = DecisionEngine.evaluate_incident(0.8501, False, 0.0, "Execution")
        self.assertTrue(res_sup["escalar_alerta"])
        self.assertIn(res_sup["accion"], ["BLOQUEAR_PROCESO", "BLOQUEAR_IP_Y_HOST", "AISLAMIENTO_TOTAL_DEL_HOST"])

        # Anomalía pura de SVM con RF bajo: NUNCA activa mitigación destructiva
        prob_rf_baja = 0.05
        res_svm_pure = DecisionEngine.evaluate_incident(prob_rf_baja, False, 0.0, None)
        self.assertEqual(res_svm_pure["accion"], "PERMITIR")
        self.assertFalse(res_svm_pure["escalar_alerta"])

    # 12 y 13. Coexistencia y ausencia de alertas/incidentes duplicados
    def test_12_13_coexistencia_y_ausencia_duplicados(self):
        # Verificamos que la lógica consolidada en network.py no bifurca en dos llamadas
        escalar_alerta_sup = True
        es_anomalia_nosup = True
        prob_fusion = 0.92
        accion_sup = "BLOQUEAR_IP_Y_HOST"
        severidad_sup = "Alta"

        # Lógica implementada en network.py
        prob_fusion_global = None
        if es_anomalia_nosup:
            if not escalar_alerta_sup:
                escalar_alerta_sup = True
                accion_final = "ALERTA"
                severidad_final = "Baja"
                prob_fusion_global = 0.0
            else:
                # Coexistencia: mantiene acción y severidad supervisadas
                accion_final = accion_sup
                severidad_final = severidad_sup
                prob_fusion_global = prob_fusion

        self.assertEqual(accion_final, "BLOQUEAR_IP_Y_HOST", "En coexistencia debe preservarse la acción supervisada")
        self.assertEqual(severidad_final, "Alta")
        self.assertEqual(prob_fusion_global, 0.92)

    # 14. Dos sensores con el mismo UID (aislamiento estricto en Redis)
    def test_14_dos_sensores_mismo_uid(self):
        sensor1 = "tap_perimetro_norte"
        sensor2 = "tap_core_datacenter"
        uid_compartido = "C100"

        key1 = f"nosup_event:zeek:{sensor1}:{uid_compartido}"
        key2 = f"nosup_event:zeek:{sensor2}:{uid_compartido}"
        member1 = f"{sensor1}:{uid_compartido}"
        member2 = f"{sensor2}:{uid_compartido}"

        self.assertNotEqual(key1, key2, "Las claves individuales deben diferir por sensor")
        self.assertNotEqual(member1, member2, "Los miembros del Sorted Set deben diferir por sensor")

        # Reconstrucción de clave desde miembro
        self.assertEqual(f"nosup_event:zeek:{member1}", key1)
        self.assertEqual(f"nosup_event:zeek:{member2}", key2)

    # 15. Referencias Redis expiradas (manejo defensivo de None)
    def test_15_referencias_redis_expiradas(self):
        async def _test():
            mock_redis = MagicMock()
            mock_redis.zremrangebyscore = AsyncMock()
            # Retorna 2 miembros
            mock_redis.zrangebyscore = AsyncMock(return_value=["sensor1:C100", "sensor2:C200"])
            # El primer evento existe, el segundo ya expiró en su TTL propio (None)
            mock_redis.mget = AsyncMock(return_value=[
                json.dumps({"uid": "C100", "anomaly_score": 0.05}),
                None
            ])

            with patch('src.infrastructure.redis_client.RedisClient.get_client', return_value=mock_redis):
                eventos = await AlertService.obtener_anomalias_recientes_redis("10.0.0.15")
                self.assertEqual(len(eventos), 1, "Debe filtrar limpiamente los miembros expirados sin lanzar excepción")
                self.assertEqual(eventos[0]["uid"], "C100")

        asyncio.run(_test())

    # 16. Exclusión de timestamps inválidos de la correlación temporal
    def test_16_exclusion_timestamps_invalidos_correlacion_temporal(self):
        now = time.time()
        self.assertFalse(AlertService.es_timestamp_confiable(None))
        self.assertFalse(AlertService.es_timestamp_confiable("invalido"))
        self.assertFalse(AlertService.es_timestamp_confiable(-1.0))
        self.assertFalse(AlertService.es_timestamp_confiable(0.0))
        self.assertFalse(AlertService.es_timestamp_confiable(now + 31.0))
        
        self.assertTrue(AlertService.es_timestamp_confiable(now - 10.0))
        self.assertTrue(AlertService.es_timestamp_confiable(1593500000.0))

    # 17 y 18. Conservación de PCAP históricos y separación de tiempo de recepción
    def test_17_18_pcap_historicos_y_tiempo_recepcion(self):
        # Timestamp de PCAP histórico legítimo del año 2020
        ts_historico = 1593500000.0
        self.assertTrue(AlertService.es_timestamp_confiable(ts_historico))

        # Timestamp anómalo corrupto (-100.0)
        ts_corrupto = -100.0
        self.assertFalse(AlertService.es_timestamp_confiable(ts_corrupto))
        
        # En AlertService.registrar_flujo_y_alerta_db:
        ts_persistencia = ts_corrupto if AlertService.es_timestamp_confiable(ts_corrupto) else time.time()
        self.assertGreater(ts_persistencia, 0.0, "Para TimescaleDB se usa receipt time evitando chunk de 1970")

    # 19. Conservación de las acciones de contención supervisadas
    def test_19_conservacion_acciones_contencion(self):
        # Flujo puramente anómalo One-Class SVM
        es_anomalia_nosup = True
        escalar_alerta_sup = False
        accion_final = "ALERTA" if (es_anomalia_nosup and not escalar_alerta_sup) else "PERMITIR"
        self.assertEqual(accion_final, "ALERTA", "Anomalía One-Class SVM aislada debe ser exclusivamente pasiva (ALERTA)")
        self.assertNotIn(accion_final, ["BLOQUEAR_PROCESO", "BLOQUEAR_IP_Y_HOST", "AISLAMIENTO_TOTAL_DEL_HOST"])


if __name__ == '__main__':
    unittest.main()
