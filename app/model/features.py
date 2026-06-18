"""
Ingeniería de características (feature engineering).

Convierte registros de acceso crudos en un vector numérico que el modelo
puede consumir. Es el núcleo compartido entre el entrenamiento y la
inferencia: si entrenamiento e inferencia no usan exactamente las mismas
features, el modelo no funciona. Por eso vive en un solo lugar.

Las features están diseñadas para capturar los patrones de los ataques
típicos en access logs:
  - request_rate      -> fuerza bruta (muchas peticiones de una IP en poco tiempo)
  - error_ratio       -> escaneo de rutas (proporción alta de 4xx)
  - bytes_sent        -> exfiltración (respuestas anormalmente grandes)
  - hits_sensitive    -> acceso a rutas sensibles (/admin, /.env, etc.)
  - suspicious_agent  -> herramientas de ataque en el User-Agent
"""
from __future__ import annotations

from typing import List, Dict

import numpy as np
import pandas as pd

SENSITIVE_MARKERS = (
    "/admin", "wp-login", ".env", "/phpmyadmin", "backup",
    "config.php", ".git", "/api/v1/users",
)
SUSPICIOUS_AGENT_MARKERS = ("sqlmap", "nikto", "nmap", "masscan", "python-requests", "curl")

FEATURE_COLUMNS = [
    "status_code",
    "bytes_sent",
    "response_time_ms",
    "is_error",
    "is_post",
    "hits_sensitive",
    "suspicious_agent",
    "ip_request_count",
    "ip_error_ratio",
    "ip_unique_endpoints",
    "ip_sensitive_ratio",
    "ip_burst_rate",
]


def _row_level_features(df: pd.DataFrame) -> pd.DataFrame:
    """Features que se calculan por registro individual."""
    out = pd.DataFrame(index=df.index)
    out["status_code"] = df["status_code"].astype(float)
    out["bytes_sent"] = df["bytes_sent"].astype(float)
    out["response_time_ms"] = df["response_time_ms"].astype(float)
    out["is_error"] = (df["status_code"] >= 400).astype(float)
    out["is_post"] = (df["method"].isin(["POST", "PUT", "DELETE"])).astype(float)
    out["hits_sensitive"] = df["endpoint"].str.lower().apply(
        lambda e: float(any(m in e for m in SENSITIVE_MARKERS))
    )
    out["suspicious_agent"] = df["user_agent"].fillna("").str.lower().apply(
        lambda a: float(a == "" or any(m in a for m in SUSPICIOUS_AGENT_MARKERS))
    )
    return out


def _ip_level_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Features agregadas por IP: contexto de comportamiento.
    Una petición aislada puede parecer normal; lo que delata a un atacante
    es el patrón del conjunto de sus peticiones.
    """
    df = df.copy()
    df["_is_error"] = (df["status_code"] >= 400).astype(float)
    df["_is_sensitive"] = df["endpoint"].str.lower().apply(
        lambda e: float(any(m in e for m in SENSITIVE_MARKERS))
    )
    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce") if "timestamp" in df.columns else pd.NaT

    grp = df.groupby("ip")
    ip_count = grp.size().rename("ip_request_count")
    ip_error = grp["_is_error"].mean().rename("ip_error_ratio")
    ip_endpoints = grp["endpoint"].nunique().rename("ip_unique_endpoints")
    ip_sensitive = grp["_is_sensitive"].mean().rename("ip_sensitive_ratio")

    # burst_rate: peticiones por segundo de la IP dentro de su ventana de actividad.
    # Una IP humana navega a segundos por click; un bot de fuerza bruta dispara
    # decenas por segundo. Es la señal más fuerte contra fuerza bruta y escaneo.
    def _burst(g: pd.DataFrame) -> float:
        ts = g["_ts"].dropna()
        if len(ts) < 2:
            return 0.0
        span = (ts.max() - ts.min()).total_seconds()
        return len(ts) / span if span > 0 else float(len(ts))
    ip_burst = grp.apply(_burst, include_groups=False).rename("ip_burst_rate")

    agg = pd.concat([ip_count, ip_error, ip_endpoints, ip_sensitive, ip_burst], axis=1)
    return df["ip"].map(agg.to_dict("index")).apply(pd.Series)


def build_features(logs: List[Dict] | pd.DataFrame) -> pd.DataFrame:
    """
    Punto de entrada único. Recibe logs crudos (lista de dicts o DataFrame)
    y devuelve la matriz de features en el orden definido por FEATURE_COLUMNS.
    """
    df = pd.DataFrame(logs) if not isinstance(logs, pd.DataFrame) else logs.copy()

    # Defaults defensivos por si faltan campos en el lote recibido por la API
    defaults = {
        "status_code": 200, "bytes_sent": 0, "response_time_ms": 0,
        "method": "GET", "endpoint": "/", "user_agent": "", "ip": "0.0.0.0",
    }
    for col, val in defaults.items():
        if col not in df.columns:
            df[col] = val
        df[col] = df[col].fillna(val)

    row_feats = _row_level_features(df)
    ip_feats = _ip_level_features(df)
    features = pd.concat([row_feats, ip_feats], axis=1)

    return features[FEATURE_COLUMNS].astype(float)


if __name__ == "__main__":
    from app.data.generator import generate_dataset
    df = generate_dataset(n_normal=200)
    X = build_features(df)
    print("Shape de features:", X.shape)
    print("\nColumnas:", list(X.columns))
    print("\nEstadísticas:")
    print(X.describe().round(2).to_string())
