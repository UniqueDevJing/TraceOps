FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    TRACEOPS_DB_PATH=/data/traceops.db

RUN groupadd --gid 10001 traceops && \
    useradd --uid 10001 --gid 10001 --create-home traceops && \
    mkdir -p /app /data && \
    chown -R traceops:traceops /app /data

WORKDIR /app
COPY requirements.txt pyproject.toml README.md LICENSE ./
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r requirements.txt
COPY src ./src

USER traceops
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["python", "-m", "traceops.cli", "serve", "--host", "0.0.0.0", "--port", "8000"]
