"""
Detector de anomalías en runtime.

Carga el modelo preentrenado (Isolation Forest + scaler serializados) una sola
vez y expone un método para puntuar lotes de registros. Devuelve, por cada
registro, si es anómalo y un score normalizado 0-1 (1 = más anómalo), que el
Agente de Decisión usa para graduar la respuesta.
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Dict

import joblib
import numpy as np

from app.model.features import build_features

MODEL_PATH = Path(__file__).resolve().parents[2] / "model" / "isolation_forest.pkl"


class AnomalyDetector:
    """Envuelve el modelo serializado y traduce sus salidas a algo accionable."""

    def __init__(self, model_path: Path = MODEL_PATH):
        if not model_path.exists():
            raise FileNotFoundError(
                f"No se encontró el modelo en {model_path}. "
                f"Ejecutá primero: python -m app.model.train"
            )
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.scaler = bundle["scaler"]
        self.feature_columns = bundle["feature_columns"]
        self.train_metrics = bundle.get("metrics", {})

    def score(self, logs: List[Dict]) -> List[Dict]:
        """
        Puntúa un lote de registros.
        Devuelve una lista paralela a la entrada con: is_anomaly y anomaly_score.
        """
        if not logs:
            return []

        X = build_features(logs)[self.feature_columns]
        X_scaled = self.scaler.transform(X)

        # decision_function: mayor = más normal; menor (negativo) = más anómalo.
        raw = self.model.decision_function(X_scaled)
        preds = self.model.predict(X_scaled)  # -1 anómalo, 1 normal

        # Normalizamos el score crudo a 0-1 (1 = más anómalo) con una sigmoide
        # centrada en el umbral del modelo, para que sea interpretable.
        norm = 1.0 / (1.0 + np.exp(raw * 4.0))

        results = []
        for is_anom, s in zip(preds == -1, norm):
            results.append({
                "is_anomaly": bool(is_anom),
                "anomaly_score": round(float(s), 4),
            })
        return results


# Instancia única reutilizable (se carga una sola vez al importar)
_detector: AnomalyDetector | None = None


def get_detector() -> AnomalyDetector:
    global _detector
    if _detector is None:
        _detector = AnomalyDetector()
    return _detector


if __name__ == "__main__":
    from app.data.generator import generate_dataset
    df = generate_dataset(n_normal=50, seed=7)
    sample = df.to_dict("records")
    det = get_detector()
    scored = det.score(sample)
    anoms = [s for s in scored if s["is_anomaly"]]
    print(f"Registros puntuados: {len(scored)}")
    print(f"Anomalías detectadas: {len(anoms)}")
    print(f"Métricas de entrenamiento del modelo: {det.train_metrics}")
    print("\nTop 3 scores más altos:")
    for s in sorted(scored, key=lambda x: -x["anomaly_score"])[:3]:
        print(" ", s)
