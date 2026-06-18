"""
Generador de registros de acceso sintéticos.

Produce tráfico HTTP "normal" y le inyecta patrones anómalos conocidos
(fuerza bruta, escaneo de rutas, exfiltración de datos, picos de error).
Al conocer de antemano qué registros son anómalos, podemos validar que el
modelo de detección efectivamente los identifica.

El generador está aislado del resto del sistema: si se quisiera usar un
dataset real (p. ej. de Kaggle), bastaría con reemplazar esta fuente
manteniendo el mismo esquema de salida.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import List, Dict

import pandas as pd

# Catálogo de valores realistas para componer los logs
NORMAL_ENDPOINTS = [
    "/", "/products", "/products/search", "/cart", "/checkout",
    "/account", "/api/v1/items", "/api/v1/orders", "/static/app.js",
    "/static/style.css", "/login", "/blog", "/contact",
]
SENSITIVE_ENDPOINTS = [
    "/admin", "/wp-login.php", "/.env", "/api/v1/users",
    "/phpmyadmin", "/backup.sql", "/config.php", "/.git/config",
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Safari/17.4",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4) Safari/17.4",
]
SUSPICIOUS_AGENTS = ["sqlmap/1.8", "Nikto/2.5", "curl/8.4.0", "python-requests/2.31", ""]
METHODS = ["GET", "GET", "GET", "GET", "POST", "POST", "PUT", "DELETE"]


def _random_ip(third_octet_pool: range = range(0, 255)) -> str:
    return f"192.168.{random.choice(list(third_octet_pool))}.{random.randint(1, 254)}"


def _normal_request(ts: datetime, ip: str) -> Dict:
    """Una petición legítima típica."""
    endpoint = random.choice(NORMAL_ENDPOINTS)
    status = random.choices([200, 200, 200, 301, 304, 404], weights=[60, 15, 10, 5, 5, 5])[0]
    return {
        "timestamp": ts.isoformat(),
        "ip": ip,
        "method": random.choice(METHODS),
        "endpoint": endpoint,
        "status_code": status,
        "bytes_sent": random.randint(200, 5000),
        "user_agent": random.choice(USER_AGENTS),
        "response_time_ms": random.randint(20, 400),
        "label": "normal",
    }


def generate_normal_traffic(n: int, start: datetime) -> List[Dict]:
    """Genera n peticiones normales repartidas en el tiempo entre varias IPs."""
    logs = []
    ips = [_random_ip() for _ in range(max(5, n // 20))]
    ts = start
    for _ in range(n):
        ts = ts + timedelta(seconds=random.randint(1, 8))
        logs.append(_normal_request(ts, random.choice(ips)))
    return logs


def inject_brute_force(start: datetime) -> List[Dict]:
    """Una IP martillando /login con cientos de POST en pocos segundos."""
    ip = _random_ip()
    ts = start
    logs = []
    for _ in range(random.randint(60, 120)):
        ts = ts + timedelta(milliseconds=random.randint(50, 300))
        logs.append({
            "timestamp": ts.isoformat(),
            "ip": ip,
            "method": "POST",
            "endpoint": "/login",
            "status_code": random.choices([401, 401, 403, 200], weights=[70, 20, 8, 2])[0],
            "bytes_sent": random.randint(150, 400),
            "user_agent": random.choice(SUSPICIOUS_AGENTS),
            "response_time_ms": random.randint(10, 120),
            "label": "anomaly",
        })
    return logs


def inject_path_scan(start: datetime) -> List[Dict]:
    """Escaneo de rutas sensibles: muchos 404/403 sobre endpoints de admin."""
    ip = _random_ip()
    ts = start
    logs = []
    for ep in SENSITIVE_ENDPOINTS * random.randint(2, 4):
        ts = ts + timedelta(milliseconds=random.randint(80, 500))
        logs.append({
            "timestamp": ts.isoformat(),
            "ip": ip,
            "method": "GET",
            "endpoint": ep,
            "status_code": random.choices([404, 403, 404, 401], weights=[50, 30, 15, 5])[0],
            "bytes_sent": random.randint(100, 600),
            "user_agent": random.choice(SUSPICIOUS_AGENTS),
            "response_time_ms": random.randint(10, 150),
            "label": "anomaly",
        })
    return logs


def inject_data_exfiltration(start: datetime) -> List[Dict]:
    """Descarga anómala: respuestas enormes en pocas peticiones."""
    ip = _random_ip()
    ts = start
    logs = []
    for _ in range(random.randint(5, 12)):
        ts = ts + timedelta(seconds=random.randint(1, 5))
        logs.append({
            "timestamp": ts.isoformat(),
            "ip": ip,
            "method": "GET",
            "endpoint": random.choice(["/api/v1/users", "/api/v1/orders", "/backup.sql"]),
            "status_code": 200,
            "bytes_sent": random.randint(5_000_000, 50_000_000),  # MBs en una respuesta
            "user_agent": random.choice(SUSPICIOUS_AGENTS),
            "response_time_ms": random.randint(800, 4000),
            "label": "anomaly",
        })
    return logs


def generate_dataset(
    n_normal: int = 2000,
    n_brute_force: int = 3,
    n_path_scan: int = 3,
    n_exfil: int = 3,
    seed: int = 42,
) -> pd.DataFrame:
    """
    Construye el dataset completo: tráfico normal + ataques inyectados.
    Devuelve un DataFrame ordenado por timestamp con una columna 'label'
    (normal/anomaly) que sirve como ground truth para evaluar el modelo.
    """
    random.seed(seed)
    base = datetime(2026, 1, 1, 8, 0, 0)

    logs: List[Dict] = generate_normal_traffic(n_normal, base)

    for _ in range(n_brute_force):
        offset = timedelta(minutes=random.randint(0, 600))
        logs += inject_brute_force(base + offset)
    for _ in range(n_path_scan):
        offset = timedelta(minutes=random.randint(0, 600))
        logs += inject_path_scan(base + offset)
    for _ in range(n_exfil):
        offset = timedelta(minutes=random.randint(0, 600))
        logs += inject_data_exfiltration(base + offset)

    df = pd.DataFrame(logs)
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df


if __name__ == "__main__":
    df = generate_dataset()
    print(f"Total de registros: {len(df)}")
    print(f"  Normales: {(df.label == 'normal').sum()}")
    print(f"  Anómalos: {(df.label == 'anomaly').sum()}")
    print("\nDistribución de status codes:")
    print(df.status_code.value_counts().sort_index())
    print("\nMuestra:")
    print(df.head(3).to_string())
