FROM python:3.12-slim

# Evita prompts y archivos .pyc; salida sin buffer para ver logs en tiempo real
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Instalar dependencias primero (mejor aprovechamiento de la cache de capas)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar el código de la aplicación
COPY app/ ./app/
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh

# El modelo se entrena en el primer arranque si no está presente (ver entrypoint.sh).
# Se crea el directorio para que el volumen/serialización tenga dónde escribir.
RUN mkdir -p model

EXPOSE 8000

# Healthcheck: la API expone /health
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"

ENTRYPOINT ["./entrypoint.sh"]
