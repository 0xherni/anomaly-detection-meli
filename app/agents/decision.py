"""
Agente de Decisión (DecisionAgent).

Segundo eslabón del flujo. Recibe del pipeline los registros ya puntuados por
el modelo y decide qué hacer con cada uno y con el lote en su conjunto.

Traduce un score numérico en una acción operativa accionable:
  - PERMITIR : tráfico normal, sin acción.
  - ALERTAR  : sospechoso; notificar al equipo de seguridad para revisión.
  - BLOQUEAR : amenaza clara; recomendar bloqueo de la IP de origen.

La decisión combina el veredicto del modelo (no supervisado) con reglas de
negocio explicables. Esta capa híbrida (modelo + reglas) es deliberada: en
seguridad, una recomendación de bloqueo debe poder justificarse, no salir de
una caja negra.
"""
from __future__ import annotations

from collections import defaultdict
from typing import List, Dict, Any

# Umbrales de score (0-1) para graduar la acción.
ALERT_THRESHOLD = 0.45
BLOCK_THRESHOLD = 0.55


class DecisionAgent:
    name = "decision-agent"

    def decide(self, records: List[Dict], scores: List[Dict]) -> Dict[str, Any]:
        """
        Combina registros + scores y produce un veredicto por registro y un
        veredicto agregado por IP (que es donde el bloqueo tiene sentido real).
        """
        per_record = []
        ip_threat = defaultdict(lambda: {"max_score": 0.0, "anomalies": 0, "count": 0})

        for rec, sc in zip(records, scores):
            action, reason = self._action_for(rec, sc)
            per_record.append({
                "ip": rec["ip"],
                "endpoint": rec["endpoint"],
                "status_code": rec["status_code"],
                "is_anomaly": sc["is_anomaly"],
                "anomaly_score": sc["anomaly_score"],
                "action": action,
                "reason": reason,
            })
            agg = ip_threat[rec["ip"]]
            agg["count"] += 1
            agg["max_score"] = max(agg["max_score"], sc["anomaly_score"])
            if sc["is_anomaly"]:
                agg["anomalies"] += 1

        # Veredicto por IP: una IP con anomalías recurrentes es candidata a bloqueo.
        ip_verdicts = []
        for ip, agg in ip_threat.items():
            ratio = agg["anomalies"] / agg["count"] if agg["count"] else 0.0
            if agg["max_score"] >= BLOCK_THRESHOLD or (ratio >= 0.5 and agg["anomalies"] >= 5):
                verdict = "BLOQUEAR"
            elif agg["anomalies"] > 0:
                verdict = "ALERTAR"
            else:
                verdict = "PERMITIR"
            ip_verdicts.append({
                "ip": ip,
                "verdict": verdict,
                "anomalies": agg["anomalies"],
                "requests": agg["count"],
                "max_score": round(agg["max_score"], 4),
            })

        ip_verdicts.sort(key=lambda v: -v["max_score"])
        total_anomalies = sum(1 for r in per_record if r["is_anomaly"])
        threat_detected = total_anomalies > 0

        # Acción global recomendada: la más severa entre las IPs evaluadas.
        if any(v["verdict"] == "BLOQUEAR" for v in ip_verdicts):
            overall = "BLOQUEAR"
        elif any(v["verdict"] == "ALERTAR" for v in ip_verdicts):
            overall = "ALERTAR"
        else:
            overall = "PERMITIR"

        return {
            "agent": self.name,
            "threat_detected": threat_detected,
            "recommended_action": overall,
            "summary": {
                "total_records": len(per_record),
                "anomalies": total_anomalies,
                "ips_flagged": sum(1 for v in ip_verdicts if v["verdict"] != "PERMITIR"),
            },
            "ip_verdicts": ip_verdicts,
            "records": per_record,
        }

    @staticmethod
    def _action_for(rec: Dict, sc: Dict) -> tuple[str, str]:
        """Acción y justificación legible para un registro individual."""
        score = sc["anomaly_score"]
        if not sc["is_anomaly"]:
            return "PERMITIR", "Comportamiento dentro del perfil normal."

        # Reglas explicables que enriquecen el veredicto del modelo
        reasons = []
        if rec["status_code"] >= 400:
            reasons.append(f"respuesta de error {rec['status_code']}")
        ua = rec.get("user_agent", "").lower()
        if ua == "" or any(m in ua for m in ("sqlmap", "nikto", "nmap", "curl", "python-requests")):
            reasons.append("user-agent sospechoso")
        if rec["bytes_sent"] > 1_000_000:
            reasons.append("volumen de datos anómalo")
        ep = rec["endpoint"].lower()
        if any(m in ep for m in ("/admin", ".env", "wp-login", "phpmyadmin", "backup", ".git")):
            reasons.append("acceso a ruta sensible")

        detail = "; ".join(reasons) if reasons else "patrón estadísticamente anómalo"
        if score >= BLOCK_THRESHOLD:
            return "BLOQUEAR", f"Score alto ({score:.2f}): {detail}."
        return "ALERTAR", f"Score moderado ({score:.2f}): {detail}."
