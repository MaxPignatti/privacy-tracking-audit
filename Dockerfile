# Scan API: Python + Playwright (Chromium). Use with scripts/dev_server.py.
FROM mcr.microsoft.com/playwright/python:v1.43.0-jammy

WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
# pip may install a newer playwright than the base image browsers; install matching Chromium.
RUN pip install --no-cache-dir -r backend/requirements.txt \
    && python -m playwright install chromium

COPY backend backend
COPY scripts scripts
COPY frontend frontend

ENV HOST=0.0.0.0
ENV PORT=8080
ENV PYTHONUNBUFFERED=1
ENV PLAYWRIGHT_DOCKER=1
ENV TRACKING_AUDIT_SINGLE_PHASE=1
ENV TRACKING_AUDIT_TIMEOUT_MS=60000

EXPOSE 8080

CMD ["python", "scripts/dev_server.py"]
