"""
Entrenamiento del modelo de detección de anomalías (Isolation Forest).

Isolation Forest es un algoritmo no supervisado pensado para detección de
anomalías: aísla observaciones construyendo árboles aleatorios. Las anomalías,
al ser "raras y diferentes", se aíslan en menos cortes (menor profundidad) y
reciben un score más bajo. Es el estándar de la industria para este problema
y no requiere datos etiquetados para entrenar.

Este script genera el modelo PREENTRENADO que la API carga en runtime:
  - entrena el StandardScaler + IsolationForest sobre tráfico mayormente normal
  - serializa ambos a model/isolation_forest.pkl con joblib
  - reporta métricas usando las etiquetas sintéticas como ground truth

Ejecutar:  python -m app.model.train
"""
from __future__ import annotations

import os
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.data.generator import generate_dataset
from app.model.features import build_features, FEATURE_COLUMNS

MODEL_DIR = Path(__file__).resolve().parents[2] / "model"
MODEL_PATH = MODEL_DIR / "isolation_forest.pkl"

# Proporción de outliers esperada dentro del tráfico limpio de entrenamiento.
# Al entrenar solo sobre tráfico normal, este umbral se mantiene bajo.
CONTAMINATION = 0.02


def train_and_save(seed: int = 42, verbose: bool = True) -> dict:
    df = generate_dataset(seed=seed)
    X = build_features(df)
    y_true = (df["label"] == "anomaly").astype(int).to_numpy()  # 1 = anomalía

    # Escalado: Isolation Forest no lo exige, pero estabiliza el efecto de
    # features con rangos muy dispares (bytes_sent en millones vs. ratios 0-1).
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Entrenamiento semi-supervisado: el modelo aprende el perfil de "normalidad"
    # ajustándose SOLO sobre tráfico limpio. Incluir anomalías en el entrenamiento
    # contamina la noción de normal y degrada la detección. En producción este
    # baseline se construye con tráfico histórico validado como legítimo.
    normal_mask = y_true == 0
    model = IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        max_samples="auto",
        random_state=seed,
        n_jobs=-1,
    )
    model.fit(X_scaled[normal_mask])

    # Evaluación contra el ground truth sintético
    pred = model.predict(X_scaled)          # -1 = anomalía, 1 = normal
    y_pred = (pred == -1).astype(int)

    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "scaler": scaler,
            "feature_columns": FEATURE_COLUMNS,
            "contamination": CONTAMINATION,
            "metrics": {"precision": precision, "recall": recall, "f1": f1},
        },
        MODEL_PATH,
    )

    metrics = {
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "model_path": str(MODEL_PATH),
    }

    if verbose:
        print("=== Entrenamiento Isolation Forest ===")
        print(f"Registros de entrenamiento: {len(X)}")
        print(f"  Normales (ground truth):  {int((y_true == 0).sum())}")
        print(f"  Anómalos (ground truth):  {int((y_true == 1).sum())}")
        print(f"\nMétricas de detección:")
        print(f"  Precisión: {precision:.3f}")
        print(f"  Recall:    {recall:.3f}")
        print(f"  F1-score:  {f1:.3f}")
        print(f"\nMatriz de confusión:")
        print(f"  TP={tp}  FP={fp}")
        print(f"  FN={fn}  TN={tn}")
        print(f"\nModelo serializado en: {MODEL_PATH}")

    return metrics


if __name__ == "__main__":
    train_and_save()
