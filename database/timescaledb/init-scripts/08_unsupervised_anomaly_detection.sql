-- =================================================================================
-- 08_unsupervised_anomaly_detection.sql
-- Propósito: Documentación e índice funcional para el soporte del modelo No Supervisado
--            One-Class SVM (CAPA_RED_NOSUPERVISADO) sin mutar el esquema base de
--            flujos_trafico ni romper compatibilidad con eventos_correlacionados.
-- =================================================================================

-- 1. Comentarios de metadatos sobre coexistencia de modelos en flujos_trafico y alertas_xdr
COMMENT ON COLUMN flujos_trafico.es_anomalia IS
'Indica si el flujo disparó alerta XDR por modelo Supervisado (prob_red >= 0.48 con escalar_alerta) o modelo No Supervisado One-Class SVM (decision_score <= -3.90821280217144e-05).';

COMMENT ON COLUMN flujos_trafico.probabilidad_anomalia IS
'Probabilidad acotada [0.0, 1.0] estimada por el modelo Supervisado Random Forest (CAPA_RED) calibrada con la frontera del One-Class SVM.';

COMMENT ON COLUMN eventos_correlacionados.attack_flow IS
'Arreglo JSONB de pasos del incidente (AttackFlowStep). Soporta prob_fusion [0,1] (supervisado) y anomaly_score/decision_score ilimitados (One-Class SVM no supervisado).';

-- 2. Índice GIN sobre attack_flow para acelerar búsquedas forenses y correlación por IP/hash/métricas
CREATE INDEX IF NOT EXISTS idx_eventos_corr_attack_flow_gin
ON eventos_correlacionados USING GIN (attack_flow jsonb_path_ops);

-- 3. Índice parcial sobre alertas_xdr originadas por detección de anomalías no supervisadas
CREATE INDEX IF NOT EXISTS idx_alertas_xdr_nosup
ON alertas_xdr (time DESC, id_dispositivo_afectado)
WHERE tipo_ataque = 'ANOMALIA_NO_SUPERVISADA';
