# WallDict API — single-container production image (CPU inference, no GPU needed)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    WALLDICT_HOST=0.0.0.0 \
    WALLDICT_PORT=8000 \
    WALLDICT_DEVICE=cpu \
    WALLDICT_DB_PATH=/app/data/walldict.db \
    WALLDICT_LOG_DIR=/app/logs

# tesseract-ocr enables OCR for image uploads (optional at runtime; gateway degrades honestly without it).
# curl is used by the container healthcheck. libgomp1 is required by CPU PyTorch.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr libgomp1 curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install CPU-only PyTorch first so pip does not pull multi-GB CUDA wheels.
COPY requirements.txt ./
RUN pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.6,<3.0" \
    && pip install -r requirements.txt

COPY gateway ./gateway
COPY detection ./detection
COPY dashboard ./dashboard
COPY models/manifest.json ./models/manifest.json
# Only the current model version ships in the image (v1/v2 are historical).
COPY models/v3 ./models/v3

RUN mkdir -p /app/data /app/logs \
    && useradd --create-home --uid 10001 walldict \
    && chown -R walldict:walldict /app
USER walldict

EXPOSE 8000
VOLUME ["/app/data", "/app/logs"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health/ready || exit 1

CMD ["uvicorn", "gateway.multimodal_gateway:app", "--host", "0.0.0.0", "--port", "8000"]
