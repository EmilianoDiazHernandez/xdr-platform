#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
stage5_scenario_runner.py — Ejecutor y comparador de escenarios corporativos calibrados (Etapa 5).
Plataforma XDR | Fase 7B / Validación de Simulación Corporativa

Orquesta dos escenarios corporativos reproducibles de 22 entidades lógicas:
  1. Escenario A: Línea base corporativa benigna (calibrada con profile_iot23_benign_v2).
  2. Escenario B: Inyección de anomalías controladas (calibrada con profile_iot23_malicious_v2).
  
Genera informes estructurados en JSON, calcula el hash determinista de reproducibilidad
y produce un análisis comparativo de divergencia estadística sin emitir tráfico real.
"""

from __future__ import annotations

import os
import sys
import json
from pathlib import Path
from typing import Dict, Any, Tuple, Optional

# Ajustar sys.path para importar desde validation_infrastructure
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR.parent))

from validation_infrastructure.profilers import ProfileLoader, CalibratedScenarioParameters
from validation_infrastructure.simulation.scenario_integrator import (
    ScenarioIntegrator,
    get_22_entity_scenario_config,
)


class Stage5ScenarioRunner:
    """Orquestador de los escenarios comparativos de la Etapa 5."""

    def __init__(self, profiles_dir: Optional[Path] = None, runs_dir: Optional[Path] = None):
        self.profiles_dir = profiles_dir or (BASE_DIR / "profiles")
        self.runs_dir = runs_dir or (BASE_DIR / "runs")
        self.loader = ProfileLoader(profiles_dir=self.profiles_dir)

    def run_scenario_a_benign_baseline(
        self,
        seed: int = 42,
        horizon_s: float = 60.0,
        save_artifacts: bool = True
    ) -> Dict[str, Any]:
        """
        Ejecuta el Escenario A: Línea base benigna corporativa con las 22 entidades lógicas.
        Utiliza exclusivamente parámetros de perfiles benignos validados.
        """
        # Cargar perfil benigno auditado v2
        benign_prof = self.loader.load_profile_by_name("profile_iot23_benign_v2.json")
        calibrated_params = self.loader.build_calibrated_parameters(
            benign_network_profile=benign_prof,
            malicious_anomaly_profile=None,  # CERO contaminación maliciosa
            override_lambda=0.2
        )

        config = get_22_entity_scenario_config(seed=seed, horizon_s=horizon_s)
        integrator = ScenarioIntegrator(
            config=config,
            output_base_dir=self.runs_dir,
            save_artifacts=save_artifacts,
            calibrated_params=calibrated_params
        )

        report = integrator.run_offline()
        report["scenario_name"] = "ESCENARIO_A_LINEA_BASE_BENIGNA"
        report["scenario_description"] = (
            "Línea base corporativa de 22 entidades lógicas parametrizada con distribuciones "
            "observadas en profile_iot23_benign_v2. Cero parámetros ni acciones maliciosas."
        )

        if save_artifacts:
            # Re-guardar informe con metadatos del escenario
            run_dir = self.runs_dir / report["run_id"]
            report_file = run_dir / "simulation_report.json"
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)

        return report

    def run_scenario_b_anomalous(
        self,
        seed: int = 42,
        horizon_s: float = 60.0,
        save_artifacts: bool = True
    ) -> Dict[str, Any]:
        """
        Ejecuta el Escenario B: Misma línea base benigna + Inyección de anomalías sintéticas controladas.
        Anomalías parametrizadas a partir de profile_iot23_malicious_v2.
        """
        benign_prof = self.loader.load_profile_by_name("profile_iot23_benign_v2.json")
        malicious_prof = self.loader.load_profile_by_name("profile_iot23_malicious_v2.json")

        calibrated_params = self.loader.build_calibrated_parameters(
            benign_network_profile=benign_prof,
            malicious_anomaly_profile=malicious_prof,
            override_lambda=0.2
        )

        config = get_22_entity_scenario_config(seed=seed, horizon_s=horizon_s)
        integrator = ScenarioIntegrator(
            config=config,
            output_base_dir=self.runs_dir,
            save_artifacts=save_artifacts,
            calibrated_params=calibrated_params
        )

        report = integrator.run_offline()
        report["scenario_name"] = "ESCENARIO_B_ANOMALIA_INYECTADA"
        report["scenario_description"] = (
            "Escenario corporativo con inyección de ráfaga sintética de sondeo TCP SYN "
            "basada en profile_iot23_malicious_v2. Acciones anómalas explícitamente etiquetadas."
        )

        if save_artifacts:
            run_dir = self.runs_dir / report["run_id"]
            report_file = run_dir / "simulation_report.json"
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)

        return report

    @staticmethod
    def compare_scenarios(report_a: Dict[str, Any], report_b: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calcula la comparación cuantitativa y divergencia estadística entre ambos escenarios.
        """
        actions_a = report_a["total_planned_actions"]
        actions_b = report_b["total_planned_actions"]
        delta_actions = actions_b - actions_a

        proto_a = report_a.get("protocol_results", {})
        proto_b = report_b.get("protocol_results", {})

        # Desglose de protocolos
        all_protos = set(proto_a.keys()).union(set(proto_b.keys()))
        proto_comparison = {}
        for p in all_protos:
            cnt_a = proto_a.get(p, {}).get("COMPLETED", 0)
            cnt_b = proto_b.get(p, {}).get("COMPLETED", 0)
            proto_comparison[p] = {
                "count_scenario_a": cnt_a,
                "count_scenario_b": cnt_b,
                "delta": cnt_b - cnt_a,
                "share_scenario_a": round(cnt_a / actions_a, 4) if actions_a > 0 else 0.0,
                "share_scenario_b": round(cnt_b / actions_b, 4) if actions_b > 0 else 0.0,
            }

        anomalies_b = report_b.get("anomalies_count", 0)
        anomalies_a = report_a.get("anomalies_count", 0)

        comparison = {
            "comparison_metadata": {
                "scenario_a_run_id": report_a["run_id"],
                "scenario_b_run_id": report_b["run_id"],
                "seed_identical": report_a["seed"] == report_b["seed"],
                "seed_value": report_a["seed"],
                "time_horizon_s": report_a["time_horizon_s"],
                "entities_count": report_a["actors_count"],
            },
            "actions_summary": {
                "scenario_a_total_actions": actions_a,
                "scenario_b_total_actions": actions_b,
                "delta_actions": delta_actions,
                "anomalies_in_scenario_a": anomalies_a,
                "anomalies_in_scenario_b": anomalies_b,
            },
            "protocol_divergence": proto_comparison,
            "reproducibility": {
                "scenario_a_hash": report_a["reproducibility_hash"],
                "scenario_b_hash": report_b["reproducibility_hash"],
                "hashes_differ_as_expected": report_a["reproducibility_hash"] != report_b["reproducibility_hash"],
            },
            "provenance_traceability": {
                "scenario_a_profiles": report_a.get("calibrated_parameters", {}).get("profile_sources", {}),
                "scenario_b_profiles": report_b.get("calibrated_parameters", {}).get("profile_sources", {}),
            },
            "statistical_divergence_summary": (
                f"El Escenario B presenta exactamente +{delta_actions} acciones adicionales sobre la línea base. "
                f"Las {anomalies_b} anomalías inyectadas corresponden a sondeos TCP SYN (protocolo 'tcp_db' en puerto 5432) "
                f"provenientes de WS-VENTAS-02, aumentando la participación de tcp_db de "
                f"{proto_comparison.get('tcp_db', {}).get('share_scenario_a', 0)*100:.1f}% en Escenario A a "
                f"{proto_comparison.get('tcp_db', {}).get('share_scenario_b', 0)*100:.1f}% en Escenario B."
            ),
            "methodological_limitation": (
                "La divergencia estadística cuantitativa demuestra la sensibilidad y fidelidad del integrador offline, "
                "pero NO constituye certificación de detección por la plataforma XDR de producción, la cual no fue "
                "ejecutada ni conectada durante esta etapa."
            ),
        }

        return comparison

    def run_and_compare(self, seed: int = 42, horizon_s: float = 60.0) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        """Ejecuta ambos escenarios y genera el informe de comparación."""
        rep_a = self.run_scenario_a_benign_baseline(seed=seed, horizon_s=horizon_s, save_artifacts=True)
        rep_b = self.run_scenario_b_anomalous(seed=seed, horizon_s=horizon_s, save_artifacts=True)
        comparison = self.compare_scenarios(rep_a, rep_b)

        # Guardar informe comparativo
        comp_file = self.runs_dir / "scenario_comparison_report.json"
        with open(comp_file, "w", encoding="utf-8") as f:
            json.dump(comparison, f, indent=2, ensure_ascii=False)

        return rep_a, rep_b, comparison


if __name__ == "__main__":
    runner = Stage5ScenarioRunner()
    a, b, comp = runner.run_and_compare()
    print("[+] Escenario A finalizado. Total acciones:", a["total_planned_actions"], "Hash:", a["reproducibility_hash"][:12])
    print("[+] Escenario B finalizado. Total acciones:", b["total_planned_actions"], "Hash:", b["reproducibility_hash"][:12])
    print("[+] Anomalías inyectadas en B:", b["anomalies_count"])
    print("[+] Comparación guardada en validation_infrastructure/runs/scenario_comparison_report.json")
