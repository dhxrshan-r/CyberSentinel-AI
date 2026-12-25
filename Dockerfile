# Multi-stage CyberSentinel AI Backend Image (Python 3.12 CPU-only, non-root, resource-bounded)
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build
COPY requirements.txt .

# Install CPU-only PyTorch first in its own cached layer, then project deps & Python 3.12 security fixes
RUN python -m pip install --upgrade pip \
    && pip install --no-cache-dir --retries 10 --timeout 60 --index-url https://download.pytorch.org/whl/cpu torch

RUN pip install --no-cache-dir --retries 10 --timeout 60 -r requirements.txt \
    && pip install --no-cache-dir --retries 10 --timeout 60 --upgrade "setuptools>=84.1.0" "filelock>=4.2.1" "pillow>=13.0.0" "soupsieve>=3.0.2" "transformers>=5.25.0" \
    && python -m pip check

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    CYBERSENTINEL_CONTAINER=true \
    APP_ENV=production \
    APP_HOST=0.0.0.0 \
    APP_PORT=8012 \
    OMP_NUM_THREADS=2 \
    OPENBLAS_NUM_THREADS=2 \
    MKL_NUM_THREADS=2 \
    TOKENIZERS_PARALLELISM=false \
    HF_HOME=/home/cybersentinel/.cache/huggingface

RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
    libgomp1 \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 cybersentinel \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin cybersentinel

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

COPY --chown=cybersentinel:cybersentinel app.py dashboard.html requirements.txt ./
COPY --chown=cybersentinel:cybersentinel agents/ ./agents/
COPY --chown=cybersentinel:cybersentinel config/ ./config/
COPY --chown=cybersentinel:cybersentinel core/ ./core/
COPY --chown=cybersentinel:cybersentinel database/ ./database/
COPY --chown=cybersentinel:cybersentinel deploy/scripts/init_artifacts.py ./deploy/scripts/init_artifacts.py
COPY --chown=cybersentinel:cybersentinel deploy/scripts/recover_admin.py ./deploy/scripts/recover_admin.py
COPY --chown=cybersentinel:cybersentinel ml/ ./ml/
COPY --chown=cybersentinel:cybersentinel monitoring/ ./monitoring/
COPY --chown=cybersentinel:cybersentinel rag/ ./rag/
COPY --chown=cybersentinel:cybersentinel security/ ./security/
COPY --chown=cybersentinel:cybersentinel tools/ ./tools/
COPY --chown=cybersentinel:cybersentinel data/demo.csv ./data/demo.csv
COPY --chown=cybersentinel:cybersentinel data/knowledge.json ./data/knowledge.json

RUN mkdir -p /app/data_store /app/vector_db/chromadb /app/models /app/reports /app/backups /app/logs /app/data/metadata /app/data/processed /home/cybersentinel/.cache/huggingface \
    && chown -R cybersentinel:cybersentinel /app /home/cybersentinel

USER cybersentinel

EXPOSE 8012

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8012/healthz || exit 1

CMD ["sh", "-c", "python deploy/scripts/init_artifacts.py && exec uvicorn app:app --host 0.0.0.0 --port 8012 --workers 1"]
