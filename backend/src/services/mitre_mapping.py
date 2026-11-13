from typing import Optional, Dict, Any, Tuple

# Estados de conexión Zeek que indican intentos fallidos, rechazados o sondas SYN sin handshake completo
SCAN_OR_FAILED_CONN_STATES = {
    "S0",      # SYN enviado, sin respuesta (puerto filtrado o host inactivo)
    "REJ",     # Conexión rechazada explícitamente con RST
    "RSTO",    # Conexión reiniciada por el originador
    "RSTOS0",  # Originador envió SYN seguido de RST sin SYN-ACK (típico escaneo)
    "RSTR",    # Respondedor envió RST
    "RSTRH",   # Respondedor envió SYN-ACK seguido de RST
    "SH",      # Originador envió SYN, luego FIN sin intercambio (sonda half-open)
    "SHR",     # Respondedor envió SYN-ACK, luego FIN
    "OTH",     # Tráfico a mitad de flujo sin handshake válido
}

def get_network_mitre_mapping(
    port: int,
    proto: str,
    conn_state: Optional[str] = None,
    orig_bytes: Optional[float] = None,
    es_escaneo: bool = False,
    es_ataque_volumetrico: bool = False,
    is_external_src: bool = False,
) -> Tuple[str, str]:
    """
    Mapea eventos de red a técnicas y tácticas de MITRE ATT&CK evaluando el contexto L4/L7:
    1. Diferencia escaneos de puertos o conexiones fallidas sin payload (Reconnaissance / Discovery)
       de sesiones reales establecidas con transferencia de datos (Command & Control / Lateral Movement).
    2. Identifica ráfagas volumétricas como Denegación de Servicio de Red (Impact - T1498).
    3. Mantiene retrocompatibilidad total cuando se invoca solo con (port, proto).
    """
    state_upper = (conn_state or "").strip().upper()
    sin_payload = orig_bytes is not None and float(orig_bytes) <= 0.0
    estado_fallido_o_sonda = state_upper in SCAN_OR_FAILED_CONN_STATES

    # 1. Prioridad Táctica: Escaneo de puertos confirmado por heurística o sonda sin carga útil (0 bytes)
    if es_escaneo or (sin_payload and (estado_fallido_o_sonda or state_upper != "SF")) or sin_payload:
        if es_ataque_volumetrico and not es_escaneo:
            return "T1498", "Impact - Network Denial of Service"
        if is_external_src:
            # Escaneo desde segmento externo (WAN -> DMZ): Reconocimiento Activo
            return "T1595", "Reconnaissance - Active Scanning"
        # Escaneo desde segmento interno (LAN -> LAN/DMZ): Descubrimiento de Servicios Internos
        return "T1046", "Discovery - Network Service Discovery"

    # 2. Ataque volumétrico (Flood / DoS) aun cuando envíe bytes residuales
    if es_ataque_volumetrico:
        return "T1498", "Impact - Network Denial of Service"

    # 3. Si se proporcionó contexto de flujo pero la conexión NO llegó a establecerse ('SF'),
    #    no puede clasificarse como sesión activa de C2 ni transferencia lateral de herramientas.
    if conn_state is not None and state_upper != "SF":
        if is_external_src:
            return "T1595", "Reconnaissance - Active Scanning"
        return "T1046", "Discovery - Network Service Discovery"

    # 4. Conexión establecida con carga útil (orig_bytes > 0 y conn_state == 'SF')
    #    o llamada retrocompatible sin metadatos de estado/bytes: mapeo por puerto de aplicación.
    port_mapping = {
        80: ("T1071.001", "Command and Control - Web Protocols"),
        443: ("T1071.001", "Command and Control - Web Protocols"),
        8080: ("T1071.001", "Command and Control - Web Protocols"),
        53: ("T1071.004", "Command and Control - DNS"),
        21: ("T1071.002", "Command and Control - File Transfer Protocols"),
        22: ("T1071.002", "Command and Control - File Transfer Protocols"),
        25: ("T1071.003", "Command and Control - Mail Protocols"),
        587: ("T1071.003", "Command and Control - Mail Protocols"),
        445: ("T1570", "Lateral Movement - Lateral Tool Transfer"),
    }

    if port in port_mapping:
        return port_mapping[port][0], port_mapping[port][1]

    return "T1071", "Command and Control - Application Layer Protocol"

def get_edr_mitre_mapping(proceso: str, cmd: str):
    """
    Map EDR Process execution to a MITRE Sub-technique.
    Base technique is T1059 (Command and Scripting Interpreter).
    """
    if not proceso:
        return "T1059", "Execution - Command and Scripting Interpreter"
        
    proc_lower = proceso.lower()
    cmd_lower = cmd.lower() if cmd else ""
    
    if "powershell" in proc_lower or "pwsh" in proc_lower:
        return "T1059.001", "Execution - PowerShell"
    elif "cmd.exe" in proc_lower or "bat" in proc_lower:
        return "T1059.003", "Execution - Windows Command Shell"
    elif "wscript" in proc_lower or "cscript" in proc_lower or ".vbs" in cmd_lower:
        return "T1059.005", "Execution - Visual Basic"
    elif "python" in proc_lower:
        return "T1059.006", "Execution - Python"
    elif "sh" in proc_lower or "bash" in proc_lower:
        return "T1059.004", "Execution - Unix Shell"
    elif "wmic" in proc_lower:
        return "T1047", "Execution - Windows Management Instrumentation"
    else:
        return "T1059", "Execution - Command and Scripting Interpreter"

def get_email_mitre_mapping(num_maliciosas: int):
    """
    Map Email anomaly to a MITRE Sub-technique.
    Base technique is T1566 (Phishing).
    """
    if num_maliciosas > 0:
        return "T1566.002", "Initial Access - Spearphishing Link"
    return "T1566.001", "Initial Access - Spearphishing Attachment"

def get_mitre_software(file_hash: Optional[str] = None, process_name: Optional[str] = None, cmd: Optional[str] = None, otx_data: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """
    Identifica el identificador de software MITRE ATT&CK (Sxxxx) a partir de evidencias
    forenses de procesos, comandos o inteligencia de amenazas (OTX).
    Retorna None si no hay coincidencia fiable (sin invención arbitraria).
    """
    # Recolectar cadenas de búsqueda
    text_corpus = []
    if process_name:
        text_corpus.append(process_name.lower())
    if cmd:
        text_corpus.append(cmd.lower())
    if otx_data and isinstance(otx_data, dict):
        for ind in otx_data.get("indicators", []):
            if ind.get("name"):
                text_corpus.append(ind["name"].lower())
            for tag in ind.get("tags", []):
                text_corpus.append(str(tag).lower())
            for mw in ind.get("malware_families", []):
                text_corpus.append(str(mw).lower())

    joined_text = " ".join(text_corpus)
    
    # Mapeos MITRE ATT&CK Software reconocidos
    if "mimikatz" in joined_text or "sekurlsa" in joined_text:
        return "S0002"
    if "cobalt" in joined_text or "cobaltstrike" in joined_text or "beacon" in joined_text:
        return "S0154"
    if "psexec" in joined_text:
        return "S0029"
    if "bloodhound" in joined_text or "sharphound" in joined_text:
        return "S0521"
    if "rclone" in joined_text:
        return "S0638"
    if "empire" in joined_text:
        return "S0363"
        
    return None
