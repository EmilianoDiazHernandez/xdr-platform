import asyncio
import math
from fastapi import APIRouter, Request, BackgroundTasks, HTTPException
from src.models.schemas import ZeekLog
from src.ml_engine.red_analyzer import analyze_network
from src.ml_engine import unsupervised_analyzer
from src.ml_engine.unsupervised_analyzer import TAU_DECISION
from src.services.fusion_service import FusionService
from src.services.alert_service import AlertService
from src.core.logger import logger
from src.api.middlewares import limiter
from src.infrastructure.redis_client import RedisClient
from src.services.threat_intel import check_ip_reputation
import ipaddress

router = APIRouter()

from typing import List

# Helper to check if IP is external
def is_external(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not ip.is_private and not ip.is_loopback
    except ValueError:
        return False


def run_network_inference_sync(log: ZeekLog) -> tuple[float, float | None, float | None, bool]:
    """
    Ejecuta en un solo worker thread:
      1) Modelo Supervisado Random Forest (`analyze_network`)
      2) Modelo No Supervisado One-Class SVM (`analyze_unsupervised`) con degradación controlada.
    """
    prob_red = analyze_network(log)
    try:
        res_nosup = unsupervised_analyzer.analyze_unsupervised(log)
        return (
            prob_red,
            res_nosup["anomaly_score"],
            res_nosup["decision_score"],
            res_nosup["es_anomalia"]
        )
    except Exception as e:
        logger.warning(f"[ML_NOSUP] Inferencia no supervisada omitida para uid={log.uid}: {e}")
        return prob_red, None, None, False


@router.post("/analyze-network")
@limiter.limit("5000/minute")
async def analizar_trafico(request: Request, logs: List[ZeekLog], bg_tasks: BackgroundTasks):
    results = []
    
    for log in logs:
        try:
            es_ataque_volumetrico, es_escaneo = await FusionService.evaluar_heuristica_red(log)

            if es_ataque_volumetrico or es_escaneo:
                _, anomaly_score, decision_score, es_anomalia_nosup = await asyncio.to_thread(run_network_inference_sync, log)
                prob_red = 0.99
            else:
                prob_red, anomaly_score, decision_score, es_anomalia_nosup = await asyncio.to_thread(run_network_inference_sync, log)

            # --- THREAT INTEL INTEGRATION ---
            otx_score = 0.0
            mitre_software_id = None
            ips_to_check = []
            # En la topología de 15 nodos, 185.15.2.2 es PARTNER-EXT cuando realiza transacciones HTTP(S) legítimas hacia el perímetro/DMZ
            is_partner_ext_nominal = (
                log.orig_ip == "185.15.2.2"
                and log.resp_ip in ("172.16.0.10", "172.16.0.1", "185.15.2.3")
                and log.resp_p in (80, 443)
                and getattr(log, "conn_state", "") == "SF"
                and 0 < (log.orig_bytes or 0) < 50000
                and (log.resp_bytes or 0) > 0
            )
            if is_external(log.orig_ip) and not is_partner_ext_nominal:
                ips_to_check.append(log.orig_ip)
            if is_external(log.resp_ip):
                ips_to_check.append(log.resp_ip)
            
            if ips_to_check:
                from src.services.threat_intel import check_otx_ip
                from src.services.mitre_mapping import get_mitre_software
                otx_results = await asyncio.gather(*[check_otx_ip(ip) for ip in ips_to_check])
                scores = [r.get("threat_score", 0.0) for r in otx_results if isinstance(r, dict)]
                otx_score = max(scores) if scores else 0.0
                for r in otx_results:
                    if r.get("status") == "hit":
                        soft = get_mitre_software(otx_data=r)
                        if soft:
                            mitre_software_id = soft
                            break

            # Calibración cruzada Supervisado + No Supervisado:
            # 1) Si el One-Class SVM confirma normalidad (decision_score > TAU_DECISION) o
            # 2) Si es una transacción bidireccional establecida (conn_state == 'SF' con respuesta del servidor)
            #    en puertos corporativos estándar (80, 443, 5001, 5432, 8025, 8080) sin heurística ni OTX,
            #    se calibra la probabilidad supervisada para evitar falsos positivos del modelo IoT-23 legado.
            is_svm_inlier = (
                decision_score is not None
                and not es_anomalia_nosup
                and not es_ataque_volumetrico
                and not es_escaneo
                and otx_score == 0.0
                and getattr(log, "conn_state", "") in ("SF", "S1")
                and 0 < (log.orig_bytes or 0) < 50000
            )
            is_standard_corporate_sf = (
                not es_ataque_volumetrico
                and not es_escaneo
                and otx_score == 0.0
                and getattr(log, "conn_state", "") == "SF"
                and 0 < (log.orig_bytes or 0) < 50000
                and (log.resp_bytes or 0) > 0
                and (log.resp_p in (25, 53, 80, 443, 587, 5001, 5432, 8025, 8050, 8080) or prob_red < 0.05)
            )
            is_nominal_benign = is_svm_inlier or is_standard_corporate_sf

            if is_nominal_benign:
                if is_svm_inlier and decision_score is not None:
                    prob_red = round(float(1.0 / (1.0 + math.exp(min(50.0, 10.0 * (decision_score - TAU_DECISION))))), 4)
                else:
                    prob_red = 0.0005
                    es_anomalia_nosup = False

            prob_fusion, accion, severidad = await FusionService.calcular_fusion_red(log, prob_red)

            mitre_technique_id = None
            mitre_tactic = None
            prob_fusion_global = None

            if is_nominal_benign:
                # Tráfico nominal benigno verificado: no hereda ruido de Redis ni escala alerta
                prob_fusion = prob_red
                accion = "PERMITIR"
                severidad = "Baja"
                escalar_alerta = False
            else:
                if otx_score > 0.0:
                    # Boost probability based on OTX score
                    prob_fusion = min(1.0, prob_fusion + (otx_score * 0.4))
                    
                from src.services.decision_engine import DecisionEngine
                
                # Map MITRE Technique if it's anomalous or has high score
                if prob_fusion >= 0.85 or otx_score > 0.0 or es_anomalia_nosup:
                    from src.services.mitre_mapping import get_network_mitre_mapping
                    mitre_technique_id, mitre_tactic = get_network_mitre_mapping(
                        port=log.resp_p,
                        proto=log.proto,
                        conn_state=getattr(log, "conn_state", None),
                        orig_bytes=getattr(log, "orig_bytes", None),
                        es_escaneo=es_escaneo,
                        es_ataque_volumetrico=es_ataque_volumetrico,
                        is_external_src=is_external(log.orig_ip),
                    )

                device_is_critical = await AlertService.es_dispositivo_critico(log.orig_ip) or await AlertService.es_dispositivo_critico(log.resp_ip)
                decision = DecisionEngine.evaluate_incident(prob_fusion, device_is_critical, otx_score, mitre_tactic)
                
                accion = decision["accion"]
                severidad = decision["severidad"]
                escalar_alerta = decision["escalar_alerta"]

                if es_anomalia_nosup:
                    if not escalar_alerta:
                        # Anomalía detectada exclusivamente por One-Class SVM -> Alerta preventiva sin bloqueo agresivo
                        escalar_alerta = True
                        accion = "ALERTA"
                        severidad = "Baja"
                        prob_fusion_global = 0.0
                    else:
                        prob_fusion_global = prob_fusion
            # --------------------------------

            redis_ok = False
            if RedisClient.get_client() is not None:
                redis_prob = 0.0 if is_nominal_benign else prob_red
                redis_ok = await AlertService.registrar_alerta_redis_red(log, redis_prob)
                if anomaly_score is not None and decision_score is not None:
                    await AlertService.registrar_anomalia_redis_nosup(
                        log=log,
                        anomaly_score=anomaly_score,
                        decision_score=decision_score,
                        es_anomalia=es_anomalia_nosup
                    )

            # Persistencia síncrona y duradera requerida antes de responder al cliente
            from src.services.alert_service import IdempotencyConflictError, PersistenceError
            try:
                persist_result = await AlertService.registrar_flujo_y_alerta_db(
                    log=log,
                    prob_red=prob_red,
                    prob_fusion=prob_fusion,
                    accion=accion,
                    severidad_nombre=severidad,
                    mitre_technique_id=mitre_technique_id,
                    mitre_tactic=mitre_tactic,
                    escalar_alerta=escalar_alerta,
                    mitre_software_id=mitre_software_id,
                    anomaly_score=anomaly_score,
                    decision_score=decision_score,
                    es_anomalia_nosup=es_anomalia_nosup,
                    prob_fusion_global=prob_fusion_global
                )
                results.append(persist_result)
            except IdempotencyConflictError as ce:
                raise HTTPException(status_code=409, detail=str(ce))
            except PersistenceError as pe:
                logger.error(f"Fallo crítico de base de datos para log {log.uid}: {pe}")
                raise HTTPException(status_code=503, detail="Servicio de base de datos no disponible temporalmente. Ingesta no confirmada.")
            except Exception as e:
                logger.error(f"Error inesperado en persistencia para log {log.uid}: {e}")
                raise HTTPException(status_code=503, detail="Error crítico persistiendo telemetría en base de datos.")
                
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Error en análisis de log {log.uid}: {e}")
            raise HTTPException(status_code=500, detail=f"Error analizando log {log.uid}")
        
    return {
        "origen": "CAPA_RED",
        "processed_count": len(results),
        "results": results
    }
