#!/usr/bin/env bash
# Punto de entrada del contenedor / arranque local.
# Si el modelo preentrenado no existe, lo entrena antes de levantar la API.
set -e

MODEL_FILE="model/isolation_forest.pkl"

if [ ! -f "$MODEL_FILE" ]; then
  echo "[entrypoint] Modelo no encontrado. Entrenando Isolation Forest..."
  python -m app.model.train
else
  echo "[entrypoint] Modelo preentrenado encontrado en $MODEL_FILE"
fi

echo "[entrypoint] Iniciando API en http://0.0.0.0:8000 ..."
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
