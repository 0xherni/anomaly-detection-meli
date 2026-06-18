# Detección Inteligente de Anomalías en Registros de Acceso

Módulo backend que usa un modelo de IA para detectar comportamientos anómalos en *access logs* y, a través de un flujo de dos agentes, sugerir una acción (permitir, alertar o bloquear).

Desarrollado como solución al desafío técnico de Mercado Libre para el equipo de Desarrollo y Seguridad.

---

## Tabla de contenidos

1. [Qué hace](#qué-hace)
2. [Arquitectura y flujo de agentes](#arquitectura-y-flujo-de-agentes)
3. [El modelo de IA](#el-modelo-de-ia)
4. [La aplicación funcionando](#la-aplicación-funcionando)
5. [Cómo ejecutarlo localmente](#cómo-ejecutarlo-localmente)
6. [La API](#la-api)
7. [Estructura del proyecto](#estructura-del-proyecto)
8. [Decisiones de diseño](#decisiones-de-diseño)

---

## Qué hace

El sistema recibe un lote de registros de acceso HTTP y responde si hay una amenaza y qué acción tomar. Internamente:

1. Un **agente de ingesta** normaliza los registros y extrae características de comportamiento.
2. Un **modelo Isolation Forest preentrenado** puntúa cada registro según cuán anómalo es.
3. Un **agente de decisión** combina ese puntaje con reglas explicables y decide: `PERMITIR`, `ALERTAR` o `BLOQUEAR`.

Detecta patrones de ataque típicos en logs de acceso:

| Patrón | Cómo se detecta |
|---|---|
| **Fuerza bruta** | Muchas peticiones de una IP en poco tiempo, alta tasa de error (401/403) |
| **Escaneo de rutas** | Una IP recorre endpoints sensibles (`/admin`, `/.env`, `/phpmyadmin`) con muchos 404 |
| **Exfiltración de datos** | Respuestas anormalmente grandes (volumen de bytes atípico) |

---

## Arquitectura y flujo de agentes

![Arquitectura](docs/img/00_architecture.png)

El sistema es una canalización donde **la salida de cada componente es la entrada del siguiente** (flujo interno). Los dos agentes están desacoplados y tienen una única responsabilidad cada uno:

- **`IngestionAgent`** (`app/agents/ingestion.py`): recibe registros crudos, los normaliza y construye la matriz de características. No sabe nada de amenazas ni acciones; solo prepara datos limpios.
- **`DecisionAgent`** (`app/agents/decision.py`): recibe los registros ya puntuados por el modelo y decide la acción, por registro y por IP. Combina el veredicto del modelo (no supervisado) con reglas de negocio explicables.

La comunicación entre agentes la coordina el **orquestador** (`app/orchestrator.py`), que pasa el resultado de un agente al siguiente con un contrato de datos explícito en cada paso. La respuesta incluye una traza del pipeline (`pipeline.flow`) que muestra qué hizo cada agente.

### Características que extrae el agente de ingesta

El modelo no mira peticiones aisladas, sino el **comportamiento agregado por IP**, que es lo que delata a un atacante:

| Característica | Qué captura |
|---|---|
| `ip_request_count` | Volumen de peticiones de la IP (fuerza bruta) |
| `ip_error_ratio` | Proporción de respuestas de error de la IP (escaneo) |
| `ip_burst_rate` | Peticiones por segundo (bots vs. humanos) |
| `ip_sensitive_ratio` | Proporción de accesos a rutas sensibles |
| `bytes_sent` | Volumen de datos en la respuesta (exfiltración) |
| `suspicious_agent` | User-agent de herramientas de ataque (sqlmap, nikto...) |
| `is_error`, `is_post`, `hits_sensitive` | Señales por registro |

---

## El modelo de IA

Se usa **Isolation Forest** (scikit-learn), el estándar de la industria para detección de anomalías no supervisada. El algoritmo aísla observaciones con cortes aleatorios: las anomalías, al ser raras y diferentes, se aíslan en menos cortes y reciben un puntaje más bajo.

**Decisión metodológica clave:** el modelo se entrena **solo sobre tráfico limpio** (semi-supervisado). Aprende el perfil de "normalidad" y luego marca como anómalo todo lo que se desvía. Incluir anomalías en el entrenamiento contamina la noción de normal y degrada la detección.

### Métricas de detección

Evaluadas contra el *ground truth* del dataset sintético (2000 registros normales + 399 anómalos):

| Métrica | Valor |
|---|---|
| Precisión | **0.90** |
| Recall | **0.94** |
| F1-score | **0.92** |

Matriz de confusión: TP=373, FP=40, FN=26, TN=1960.

### Ajuste fino opcional (10% etiquetado)

El desafío plantea como opcional ajustar con una muestra etiquetada (≥10%). Está implementado en `app/model/finetune.py`: usa el 10% del dataset con etiquetas para **calibrar el umbral de decisión** que maximiza el F1. Es el ajuste honesto para un modelo no supervisado — las etiquetas afinan el punto de corte, no reentrenan el bosque.

```bash
python -m app.model.finetune
```

### Conjunto de datos

Se usa un dataset **sintético** generado por `app/data/generator.py`, que produce tráfico normal realista e inyecta ataques conocidos. La elección es deliberada: tener el *ground truth* permite medir la detección y hace el proyecto autocontenido y reproducible (sin depender de descargas externas). El generador está aislado del resto del sistema, así que cambiarlo por un dataset real (p. ej. de Kaggle) solo requiere reemplazar esa fuente manteniendo el mismo esquema.

---

## La aplicación funcionando

### Entrenamiento del modelo y corrida del flujo

![Entrenamiento](docs/img/06_training_run.png)

### `POST /analyze` — Tráfico normal → PERMITIR

![Normal](docs/img/02_normal.png)

### `POST /analyze` — Fuerza bruta → BLOQUEAR

![Fuerza bruta](docs/img/03_brute_force.png)

### `POST /analyze` — Escaneo de rutas sensibles → BLOQUEAR

![Escaneo](docs/img/04_path_scan.png)

### `POST /analyze` — Exfiltración de datos → ALERTAR

![Exfiltración](docs/img/05_exfiltration.png)

---

## Cómo ejecutarlo localmente

### Opción A — Docker (recomendada)

Requiere Docker y Docker Compose.

```bash
# Construir y levantar
docker compose up --build
```

El contenedor entrena el modelo en el primer arranque (si no existe) y levanta la API. Queda disponible en:

```
http://localhost:8000
```

Documentación interactiva (Swagger UI): **http://localhost:8000/docs**

Para detener:

```bash
docker compose down
```

### Opción B — Local con requirements.txt

Requiere Python 3.12+.

```bash
# 1. Crear entorno virtual e instalar dependencias
python -m venv .venv
source .venv/bin/activate        # en Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 2. Entrenar el modelo (genera model/isolation_forest.pkl)
python -m app.model.train

# 3. Levantar la API
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Probar que funciona

```bash
# Healthcheck
curl http://localhost:8000/health

# Demo: genera un lote sintético con ataques y lo analiza
curl http://localhost:8000/demo

# Analizar un lote propio
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"logs":[{"ip":"45.13.99.7","endpoint":"/login","method":"POST","status_code":401,"user_agent":"sqlmap/1.8","bytes_sent":200,"response_time_ms":30}]}'
```

### Ejecutar los tests

```bash
pytest -v
```

---

## La API

Base URL: `http://localhost:8000`

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/` | Información del servicio |
| `GET` | `/health` | Healthcheck (verifica que el modelo está cargado) |
| `POST` | `/analyze` | Analiza un lote de registros |
| `GET` | `/demo` | Genera un lote sintético de ejemplo y lo analiza |
| `GET` | `/docs` | Documentación interactiva (Swagger UI) |

### `POST /analyze`

**Request:**

```json
{
  "logs": [
    {
      "ip": "45.13.99.7",
      "endpoint": "/login",
      "method": "POST",
      "status_code": 401,
      "bytes_sent": 200,
      "user_agent": "sqlmap/1.8",
      "response_time_ms": 30,
      "timestamp": "2026-01-01T08:00:00"
    }
  ]
}
```

Solo `ip` es obligatorio; el resto tiene valores por defecto razonables.

**Response:**

```json
{
  "threat_detected": true,
  "recommended_action": "BLOQUEAR",
  "summary": { "total_records": 1, "anomalies": 1, "ips_flagged": 1 },
  "ip_verdicts": [
    { "ip": "45.13.99.7", "verdict": "BLOQUEAR", "anomalies": 1, "requests": 1, "max_score": 0.58 }
  ],
  "records": [
    {
      "ip": "45.13.99.7", "endpoint": "/login", "status_code": 401,
      "is_anomaly": true, "anomaly_score": 0.58, "action": "BLOQUEAR",
      "reason": "Score alto (0.58): respuesta de error 401; user-agent sospechoso."
    }
  ],
  "pipeline": { "flow": [ ... ] }
}
```

El campo `recommended_action` es la acción global (la más severa entre las IPs). Cada IP y cada registro traen además su propio veredicto con una razón legible.

---

## Estructura del proyecto

```
anomaly-detection-meli/
├── app/
│   ├── main.py              # API FastAPI + endpoint /analyze
│   ├── orchestrator.py      # Coordina el flujo entre agentes
│   ├── schemas.py           # Modelos Pydantic (validación)
│   ├── agents/
│   │   ├── ingestion.py     # Agente 1: ingesta y normalización
│   │   └── decision.py      # Agente 2: decisión y acción
│   ├── model/
│   │   ├── features.py      # Ingeniería de características (compartida)
│   │   ├── train.py         # Entrena y serializa el modelo
│   │   ├── detector.py      # Carga el modelo y puntúa en runtime
│   │   └── finetune.py      # (Opcional) ajuste de umbral con 10% etiquetado
│   └── data/
│       └── generator.py     # Generador de logs sintéticos + ataques
├── model/
│   └── isolation_forest.pkl # Modelo preentrenado serializado
├── tests/
│   └── test_analyze.py      # Suite de pruebas (pytest)
├── docs/img/                # Capturas para esta documentación
├── Dockerfile
├── docker-compose.yml
├── entrypoint.sh
└── requirements.txt
```

---

## Decisiones de diseño

- **FastAPI** por su rendimiento async, la validación automática con Pydantic y la documentación Swagger sin esfuerzo adicional.
- **Dos agentes desacoplados** con responsabilidad única (ingesta ≠ decisión), comunicados por un orquestador. Esto hace el sistema testeable y extensible: agregar un tercer agente (p. ej. de notificación) no toca a los demás.
- **Modelo híbrido (IA + reglas)** en el agente de decisión: en seguridad, una recomendación de bloqueo debe poder justificarse. El puntaje del modelo dice *cuán* anómalo es; las reglas explican *por qué*, y eso queda en el campo `reason`.
- **Decisión por IP, no solo por registro**: una petición aislada puede parecer normal; lo que delata a un atacante es el patrón del conjunto de sus peticiones. Por eso el bloqueo se evalúa a nivel de IP.
- **Entrenamiento sobre tráfico limpio** (semi-supervisado), que es la práctica correcta para detección de anomalías y la que dio el salto de calidad en las métricas.
