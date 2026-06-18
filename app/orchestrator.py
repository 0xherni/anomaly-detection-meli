"""
Orquestador del flujo de agentes.

Conecta los dos agentes en una canalización y gestiona la comunicación interna
entre ellos:

    logs crudos
        -> [IngestionAgent]  normaliza + extrae features
        -> [AnomalyDetector] puntúa cada registro
        -> [DecisionAgent]   decide acción por registro y por IP
        -> veredicto final

El "flujo interno" exigido por el desafío se materializa aquí: la salida de un
agente es la entrada del siguiente, con un contrato de datos explícito en cada
paso. El orquestador no toma decisiones de negocio; solo coordina.
"""
from __future__ import annotations

from typing import List, Dict, Any

from app.agents.ingestion import IngestionAgent
from app.agents.decision import DecisionAgent
from app.model.detector import get_detector


class Orchestrator:
    def __init__(self):
        self.ingestion = IngestionAgent()
        self.decision = DecisionAgent()
        self.detector = get_detector()

    def run(self, raw_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        # Paso 1 — Ingesta: el agente de ingesta entrega datos normalizados.
        ingested = self.ingestion.process(raw_logs)

        # Paso 2 — Detección: el modelo puntúa los registros normalizados.
        scores = self.detector.score(ingested["records"])

        # Paso 3 — Decisión: el agente de decisión recibe registros + scores
        # (comunicación entre agentes) y produce el veredicto accionable.
        verdict = self.decision.decide(ingested["records"], scores)

        # Traza del pipeline para transparencia (qué hizo cada agente).
        verdict["pipeline"] = {
            "flow": [
                {"step": 1, "agent": self.ingestion.name, "out": ingested["meta"]},
                {"step": 2, "component": "anomaly-detector",
                 "out": {"scored": len(scores),
                         "model_metrics": self.detector.train_metrics}},
                {"step": 3, "agent": self.decision.name,
                 "out": {"recommended_action": verdict["recommended_action"]}},
            ]
        }
        return verdict


_orchestrator: Orchestrator | None = None


def get_orchestrator() -> Orchestrator:
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = Orchestrator()
    return _orchestrator
