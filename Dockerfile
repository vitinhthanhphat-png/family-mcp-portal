# SPDX-License-Identifier: AGPL-3.0-or-later
# Multi-arch friendly (linux/amd64, linux/arm64) image for NAS, Raspberry Pi, Docker Desktop & VPS.
FROM python:3.12-slim

ARG APP_VERSION=0.1.0

LABEL org.opencontainers.image.title="Family MCP Portal" \
      org.opencontainers.image.description="Self-hosted Docker Family MCP Portal for xiaozhi.me, Gemini Live, Standard MCP & TechshareVN R1 Music Server" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/vitinhthanhphat-png/family-mcp-portal"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8090 \
    DATA_DIR=/data \
    GITHUB_REPO=vitinhthanhphat-png/family-mcp-portal \
    TZ=Asia/Ho_Chi_Minh

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY supervisor.py ./supervisor.py

RUN APP_VERSION="${APP_VERSION}" python -c 'import os; from pathlib import Path; v = os.environ["APP_VERSION"]; Path("app/__init__.py").write_text(f"# SPDX-License-Identifier: AGPL-3.0-or-later\n\"\"\"Family MCP Portal — Modular Monolith.\"\"\"\n__version__ = {v!r}\n", encoding="utf-8")' \
    && python -m app.selftest \
    && useradd -m -u 10001 appuser \
    && mkdir -p /data \
    && chown -R root:root /app \
    && chmod -R a+rX /app \
    && chmod -R a-w /app \
    && chown -R appuser:appuser /data \
    && chmod 0700 /data

USER appuser

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8090\")}/health', timeout=3)" || exit 1

CMD ["python", "supervisor.py"]
