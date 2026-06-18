"""
Pruebas del flujo de detección y de la API.

Cubren:
  - healthcheck y endpoint raíz
  - validación de entrada (lote vacío -> 422)
  - clasificación correcta de los tres escenarios de ataque y del tráfico normal
  - presencia de la traza del pipeline (los dos agentes + el modelo)

Ejecutar:  pytest -v   (o)   python -m pytest
"""
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["model_loaded"] is True


def test_root_lists_endpoints():
    r = client.get("/")
    assert r.status_code == 200
    assert "/analyze" in str(r.json()["endpoints"])


def test_empty_batch_is_rejected():
    # min_length=1 en el schema -> 422 Unprocessable Entity
    r = client.post("/analyze", json={"logs": []})
    assert r.status_code == 422


def test_normal_traffic_is_allowed():
    payload = {"logs": [
        {"ip": "10.0.0.5", "endpoint": "/products", "status_code": 200,
         "bytes_sent": 1500, "user_agent": "Mozilla/5.0 Chrome/124", "response_time_ms": 120},
        {"ip": "10.0.0.5", "endpoint": "/cart", "status_code": 200,
         "bytes_sent": 900, "user_agent": "Mozilla/5.0 Chrome/124", "response_time_ms": 80},
    ]}
    d = client.post("/analyze", json=payload).json()
    assert d["threat_detected"] is False
    assert d["recommended_action"] == "PERMITIR"


def test_brute_force_is_blocked():
    payload = {"logs": [
        {"ip": "45.13.99.7", "endpoint": "/login", "method": "POST", "status_code": 401,
         "bytes_sent": 200, "user_agent": "sqlmap/1.8", "response_time_ms": 30}
        for _ in range(40)
    ]}
    d = client.post("/analyze", json=payload).json()
    assert d["threat_detected"] is True
    assert d["recommended_action"] == "BLOQUEAR"
    assert d["ip_verdicts"][0]["ip"] == "45.13.99.7"
    assert d["ip_verdicts"][0]["verdict"] == "BLOQUEAR"


def test_path_scan_is_blocked():
    payload = {"logs": [
        {"ip": "77.88.5.1", "endpoint": e, "status_code": 404,
         "bytes_sent": 150, "user_agent": "Nikto/2.5", "response_time_ms": 25}
        for e in ["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/backup.sql", "/.git/config", "/config.php"]
    ]}
    d = client.post("/analyze", json=payload).json()
    assert d["threat_detected"] is True
    assert d["recommended_action"] == "BLOQUEAR"


def test_pipeline_trace_includes_both_agents():
    payload = {"logs": [
        {"ip": "10.0.0.9", "endpoint": "/", "status_code": 200,
         "bytes_sent": 800, "user_agent": "Mozilla/5.0", "response_time_ms": 90}
    ]}
    d = client.post("/analyze", json=payload).json()
    agents = [step.get("agent") for step in d["pipeline"]["flow"]]
    assert "ingestion-agent" in agents
    assert "decision-agent" in agents


def test_demo_endpoint_runs():
    d = client.get("/demo").json()
    assert "recommended_action" in d
    assert d["_demo_meta"]["ground_truth_anomalies"] > 0
