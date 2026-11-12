import numpy as np
import pandas as pd
from src.core.logger import logger
from src.ml_engine.model_loader import ModelLoader

# Umbral de frontera calibrado exacto extraído del artefacto xdr_nosupervisado_config.pkl (IEEE 754 float64)
TAU_DECISION = -3.90821280217144e-05

def get_port_range(port: int) -> str:
    """Clasifica el puerto de destino en categorías reconocidas por el modelo."""
    if port in [80, 443, 8080, 8443]:
        return 'web'
    elif port in [53, 5353]:
        return 'dns'
    elif port in [22, 23, 3389]:
        return 'remote'
    elif port in [25, 587, 993, 465]:
        return 'mail'
    elif 1 <= port <= 1024:
        return 'privileged'
    elif 1025 <= port <= 49151:
        return 'registered'
    else:
        return 'dynamic'

def analyze_unsupervised(log) -> dict:
    """
    Ejecuta la inferencia del modelo no supervisado One-Class SVM (RBF)
    sobre el log Zeek recibido.
    
    Retorna un diccionario con:
        - decision_score: salida nativa de decision_function (distancia al hiperplano)
        - anomaly_score: score de anomalía inverso (-decision_score)
        - es_anomalia: True si decision_score <= TAU_DECISION, False de lo contrario.
    """
    nosup = ModelLoader.get('red_nosupervisado')
    if not nosup or not nosup.get('model'):
        raise RuntimeError("Modelo RED NO SUPERVISADO no cargado en ModelLoader.")

    model = nosup['model']
    scaler = nosup['scaler']
    features_top = nosup['features']

    # 1. Extracción de variables numéricas y transformaciones log1p
    dur = max(0.0, float(getattr(log, 'duration', 0.0) or 0.0))
    ob = max(0.0, float(getattr(log, 'orig_bytes', 0.0) or 0.0))
    rb = max(0.0, float(getattr(log, 'resp_bytes', 0.0) or 0.0))
    op = max(0.0, float(getattr(log, 'orig_pkts', 0.0) or 0.0))
    oib = max(0.0, float(getattr(log, 'orig_ip_bytes', 0.0) or 0.0))
    rp = max(0.0, float(getattr(log, 'resp_pkts', 0.0) or 0.0))

    l_dur = np.log1p(dur)
    l_ob = np.log1p(ob)
    l_rb = np.log1p(rb)
    l_op = np.log1p(op)
    l_oib = np.log1p(oib)
    l_rp = np.log1p(rp)

    l_br = np.log1p(l_ob / (l_rb + 1.0))
    l_pr = np.log1p(op / (rp + 1.0))
    l_ob_pkt = np.log1p(ob / (op + 1.0))
    l_rb_pkt = np.log1p(rb / (rp + 1.0))

    scl_cols = list(scaler.feature_names_in_)
    df_num = pd.DataFrame([[l_dur, l_ob, l_rb, l_op, l_oib, l_rp, l_br, l_pr, l_ob_pkt, l_rb_pkt]], columns=scl_cols)
    scaled_vals = scaler.transform(df_num)[0]
    scaled_dict = dict(zip(scl_cols, scaled_vals))

    # 2. Extracción de variables categóricas y banderas binarias
    puerto_destino = int(getattr(log, 'resp_p', 0) or 0)
    prange = get_port_range(puerto_destino)

    history = str(getattr(log, 'history', '') or '').lower()
    hist_S = 1.0 if 's' in history else 0.0

    service = str(getattr(log, 'service', '-') or '-').strip().lower()
    service_0 = 1.0 if service in ['-', '0', 'unknown'] else 0.0
    service_dns = 1.0 if service == 'dns' else 0.0

    # 3. Ensamblado de las 19 características en el orden estricto de entrenamiento
    feature_map = {
        'duration': scaled_dict['duration'],
        'orig_ip_bytes': scaled_dict['orig_ip_bytes'],
        'resp_bytes': scaled_dict['resp_bytes'],
        'orig_bytes': scaled_dict['orig_bytes'],
        'resp_pkts': scaled_dict['resp_pkts'],
        'orig_pkts': scaled_dict['orig_pkts'],
        'port_range_remote': 1.0 if prange == 'remote' else 0.0,
        'port_range_registered': 1.0 if prange == 'registered' else 0.0,
        'port_range_web': 1.0 if prange == 'web' else 0.0,
        'port_range_dynamic': 1.0 if prange == 'dynamic' else 0.0,
        'hist_S': hist_S,
        'service_0': service_0,
        'port_range_privileged': 1.0 if prange == 'privileged' else 0.0,
        'service_dns': service_dns,
        'port_range_mail': 1.0 if prange == 'mail' else 0.0,
        'bytes_ratio': scaled_dict['bytes_ratio'],
        'pkts_ratio': scaled_dict['pkts_ratio'],
        'orig_bytes_per_pkt': scaled_dict['orig_bytes_per_pkt'],
        'resp_bytes_per_pkt': scaled_dict['resp_bytes_per_pkt']
    }

    X_sample = np.array([[feature_map[k] for k in features_top]], dtype=np.float64)

    # 4. Inferencia con One-Class SVM
    decision_score = float(model.decision_function(X_sample)[0])
    anomaly_score = float(-decision_score)
    es_anomalia = bool(decision_score <= TAU_DECISION)

    return {
        "decision_score": decision_score,
        "anomaly_score": anomaly_score,
        "es_anomalia": es_anomalia
    }
