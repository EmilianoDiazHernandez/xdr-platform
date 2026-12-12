from typing import Optional, Dict

class DecisionEngine:
    @staticmethod
    def evaluate_incident(
        confidence_score: float,
        device_is_critical: bool,
        threat_intel_score: float,
        mitre_tactic: Optional[str]
    ) -> Optional[Dict]:
        """
        Evalúa si un evento debe escalar a alerta y determina su severidad final.
        Separa la Confianza estadística (ML) de la Severidad táctica (Impacto de Negocio).
        """
        # Regla estricta RN03: Solo escala a alerta si supera 0.85
        escalar_alerta = confidence_score > 0.85

        # Normalizar táctica compuesta (ej. "Reconnaissance - Active Scanning" -> "Reconnaissance")
        tactic_full = (mitre_tactic or "").strip()
        tactic_root = tactic_full.split(" - ")[0].strip() if tactic_full else ""
        tactic_lower = tactic_full.lower()

        # Identificar si el evento corresponde puramente a fase de Reconocimiento / Descubrimiento
        is_reconnaissance = "reconnaissance" in tactic_lower
        is_discovery = "discovery" in tactic_lower
        is_scan_phase = is_reconnaissance or is_discovery

        # Asignación de puntaje base según la táctica MITRE ATT&CK
        if is_reconnaissance:
            # Escaneo externo sin payload (WAN -> DMZ): severidad estrictamente Baja (1)
            tactic_base = 1
        elif is_discovery:
            # Escaneo de servicios desde red interna (Este-Oeste): severidad Media (2)
            tactic_base = 2
        elif tactic_root in ["Execution", "Initial Access", "Privilege Escalation", "Persistence", "Credential Access", "Impact"]:
            tactic_base = 2
        elif tactic_root in ["Command and Control", "Exfiltration", "Lateral Movement"]:
            tactic_base = 3
        else:
            tactic_base = 1

        severity_level = tactic_base

        # Restricción de modificadores:
        # En un SOC real, un escaneo de puertos sin carga útil (Reconnaissance / Discovery)
        # NO compromete el host ni debe aislar un servidor crítico en DMZ (evita auto-DoS),
        # incluso si la IP origen figura en feeds de Threat Intel (OTX).
        if not is_scan_phase:
            # +1 si el equipo afectado es un activo crítico de negocio
            if device_is_critical:
                severity_level += 1

            # +1 si la reputación en Threat Intel (OTX) es alta
            if threat_intel_score and threat_intel_score > 0.5:
                severity_level += 1

            # Topado a 4 (Crítica)
            severity_level = min(4, severity_level)
        else:
            # Garantía estricta: un escaneo jamás supera Nivel 2 (Media) ni llega a 4 (Crítica)
            severity_level = min(2, severity_level)

        mapping = {1: "Baja", 2: "Media", 3: "Alta", 4: "Crítica"}
        actions = {
            1: "ALERTA",
            2: "BLOQUEAR_PROCESO",
            3: "BLOQUEAR_IP_Y_HOST",
            4: "AISLAMIENTO_TOTAL_DEL_HOST"
        }

        return {
            "escalar_alerta": escalar_alerta,
            "severidad": mapping[severity_level],
            "accion": actions[severity_level] if escalar_alerta else "PERMITIR"
        }
