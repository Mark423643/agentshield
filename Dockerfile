FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    AGENTSHIELD_MODEL_PATH=/app/data/model.joblib \
    AGENTSHIELD_BENCHMARK_PATH=/app/benchmarks/latest_benchmark.json \
    PORT=8000

WORKDIR /app

COPY pyproject.toml ./
COPY agentshield ./agentshield
COPY data ./data
COPY benchmarks ./benchmarks

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

EXPOSE 8000

CMD ["sh", "-c", "uvicorn agentshield.web.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
