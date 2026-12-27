FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRACEOPS_DB_PATH=/data/traceops.db

RUN groupadd --gid 10001 traceops && \
    useradd --uid 10001 --gid 10001 --create-home traceops && \
    mkdir -p /app /data && \
    chown -R traceops:traceops /app /data

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

USER traceops
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["traceops", "serve", "--host", "0.0.0.0", "--port", "8000"]
