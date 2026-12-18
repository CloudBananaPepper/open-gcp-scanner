FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCANNER_DATABASE=/data/scanner.db

WORKDIR /app
COPY pyproject.toml README.md ./
COPY open_gcp_scanner ./open_gcp_scanner
RUN pip install --no-cache-dir . \
    && addgroup --system --gid 10001 scanner \
    && adduser --system --uid 10001 --ingroup scanner scanner \
    && mkdir /data \
    && chown scanner:scanner /data

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/healthz', timeout=2).read()"]
ENTRYPOINT ["open-gcp-scanner", "serve", "--host", "0.0.0.0", "--port", "8000"]
