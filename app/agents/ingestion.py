"""
Agente de Ingesta (IngestionAgent).

Primer eslabón del flujo. Su responsabilidad es recibir registros crudos,
validarlos, normalizarlos y enriquecerlos con las features de comportamiento,
para entregar al resto del pipeline datos limpios y consistentes.

Separar la ingesta de la decisión sigue el principio de responsabilidad única:
este agente no sabe nada de "amenazas" ni de "acciones"; solo prepara datos.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Dict, Any

from app.model.features import build_features


class IngestionAgent:
    name = "ingestion-agent"

    def process(self, raw_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Recibe un lote de logs crudos y devuelve un paquete normalizado:
          - records: los logs saneados
          - features: la matriz de features (lista de dicts)
          - meta: estadísticas de la ingesta
        """
        cleaned = [self._normalize(r) for r in raw_logs]

        # Construye las features una sola vez para todo el lote (las features
        # por IP necesitan ver el lote completo para tener contexto).
        features_df = build_features(cleaned)
        features = features_df.to_dict("records")

        meta = {
            "received": len(raw_logs),
            "processed": len(cleaned),
            "unique_ips": len({r["ip"] for r in cleaned}),
            "ingested_at": datetime.utcnow().isoformat() + "Z",
            "agent": self.name,
        }
        return {"records": cleaned, "features": features, "meta": meta}

    @staticmethod
    def _normalize(record: Dict[str, Any]) -> Dict[str, Any]:
        """Aplica defaults y tipos consistentes a un registro individual."""
        return {
            "timestamp": record.get("timestamp") or datetime.utcnow().isoformat(),
            "ip": str(record.get("ip", "0.0.0.0")),
            "method": str(record.get("method", "GET")).upper(),
            "endpoint": str(record.get("endpoint", "/")),
            "status_code": int(record.get("status_code", 200)),
            "bytes_sent": int(record.get("bytes_sent", 0)),
            "user_agent": str(record.get("user_agent", "") or ""),
            "response_time_ms": int(record.get("response_time_ms", 0)),
        }
