"""
Ajuste fino opcional con datos etiquetados (challenge: "al menos el 10%").

Isolation Forest es no supervisado: no usa etiquetas para entrenar. Pero
podemos usar una pequeña muestra etiquetada (10%) para CALIBRAR el umbral de
decisión que separa "normal" de "anómalo", optimizando el F1-score.

Esto es ajuste fino honesto para un modelo no supervisado: no reentrena el
bosque, sino que ajusta el punto de corte sobre el score con evidencia
etiquetada, que es donde las etiquetas realmente aportan valor.

Ejecutar:  python -m app.model.finetune
"""
from __future__ import annotations

import numpy as np

from app.data.generator import generate_dataset
from app.model.features import build_features
from app.model.detector import get_detector


def finetune_threshold(labeled_fraction: float = 0.10, seed: int = 123) -> dict:
    detector = get_detector()

    # Generamos un conjunto de evaluación independiente y tomamos solo el 10%
    # como "muestra etiquetada" disponible para el ajuste.
    df = generate_dataset(seed=seed)
    n_labeled = int(len(df) * labeled_fraction)
    sample = df.sample(n=n_labeled, random_state=seed).reset_index(drop=True)

    scored = detector.score(sample.to_dict("records"))
    scores = np.array([s["anomaly_score"] for s in scored])
    y_true = (sample["label"] == "anomaly").astype(int).to_numpy()

    # Buscamos el umbral que maximiza el F1 sobre la muestra etiquetada
    best = {"threshold": 0.5, "f1": -1.0}
    for thr in np.linspace(scores.min(), scores.max(), 100):
        y_pred = (scores >= thr).astype(int)
        tp = int(((y_pred == 1) & (y_true == 1)).sum())
        fp = int(((y_pred == 1) & (y_true == 0)).sum())
        fn = int(((y_pred == 0) & (y_true == 1)).sum())
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        if f1 > best["f1"]:
            best = {"threshold": round(float(thr), 4), "f1": round(f1, 4),
                    "precision": round(prec, 4), "recall": round(rec, 4)}

    return {
        "labeled_samples_used": n_labeled,
        "labeled_fraction": labeled_fraction,
        "default_threshold": 0.5,
        "tuned": best,
    }


if __name__ == "__main__":
    res = finetune_threshold()
    print("=== Ajuste fino del umbral con datos etiquetados ===")
    print(f"Muestra etiquetada usada: {res['labeled_samples_used']} registros "
          f"({int(res['labeled_fraction']*100)}% del dataset)")
    print(f"\nUmbral óptimo encontrado: {res['tuned']['threshold']}")
    print(f"  F1:        {res['tuned']['f1']}")
    print(f"  Precisión: {res['tuned']['precision']}")
    print(f"  Recall:    {res['tuned']['recall']}")
    print("\nEste umbral puede inyectarse en el Agente de Decisión para afinar "
          "la sensibilidad según el apetito de riesgo del negocio.")
