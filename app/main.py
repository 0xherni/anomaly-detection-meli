"""
API REST — Detección inteligente de anomalías en registros de acceso.

Expone el endpoint /analyze que recibe un lote de registros y devuelve, tras
pasarlos por el flujo de agentes, si hay amenaza y la acción sugerida.

Endpoints:
  GET  /          -> info del servicio
  GET  /health    -> healthcheck (para Docker / orquestadores)
  POST /analyze   -> análisis de un lote de registros
  GET  /demo      -> genera un lote sintético de ejemplo y lo analiza

Documentación interactiva automática en /docs (Swagger UI).
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from app.schemas import AnalyzeRequest, AnalyzeResponse
from app.orchestrator import get_orchestrator

app = FastAPI(
    title="Detección de Anomalías en Access Logs",
    description=(
        "Módulo backend con IA para detección de comportamientos anómalos en "
        "registros de acceso. Orquesta un agente de ingesta y un agente de "
        "decisión sobre un modelo Isolation Forest preentrenado."
    ),
    version="1.0.0",
)


@app.get("/", tags=["info"])
def root():
    return {
        "service": "anomaly-detection-meli",
        "version": "1.0.0",
        "endpoints": {
            "POST /analyze": "Analiza un lote de registros de acceso",
            "GET /demo": "Analiza un lote sintético de ejemplo",
            "GET /health": "Healthcheck",
            "GET /docs": "Documentación interactiva (Swagger)",
        },
    }


@app.get("/health", tags=["info"])
def health():
    # Verifica que el modelo está cargado y operativo
    orch = get_orchestrator()
    return {"status": "ok", "model_loaded": orch.detector.model is not None}


@app.post("/analyze", response_model=AnalyzeResponse, tags=["analysis"])
def analyze(request: AnalyzeRequest):
    """
    Recibe un lote de registros y devuelve el veredicto del flujo de agentes:
    si se detectó amenaza, la acción recomendada (PERMITIR/ALERTAR/BLOQUEAR),
    el desglose por IP y el detalle por registro.
    """
    orch = get_orchestrator()
    raw_logs = [log.model_dump() for log in request.logs]
    result = orch.run(raw_logs)
    return JSONResponse(content=result)


@app.get("/demo", tags=["analysis"])
def demo(n_normal: int = 80, seed: int = 7):
    """
    Atajo de demostración: genera un lote sintético (tráfico normal + ataques
    inyectados), lo pasa por el flujo completo y devuelve el veredicto.
    Útil para ver la aplicación funcionando sin construir un payload a mano.
    """
    from app.data.generator import generate_dataset
    df = generate_dataset(n_normal=n_normal, n_brute_force=1,
                          n_path_scan=1, n_exfil=1, seed=seed)
    raw_logs = df.drop(columns=["label"]).to_dict("records")
    orch = get_orchestrator()
    result = orch.run(raw_logs)
    result["_demo_meta"] = {
        "generated_records": len(raw_logs),
        "ground_truth_anomalies": int((df["label"] == "anomaly").sum()),
    }
    return JSONResponse(content=result)
