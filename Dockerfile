# SCIRF Python hub (decision gateway, orchestrator).
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.12.10 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra erh
COPY integration ./integration
COPY experiments ./experiments
COPY research/pqc-benchmark ./research/pqc-benchmark
ENV SCIRF_ROOT=/app PATH="/app/.venv/bin:$PATH"
RUN useradd --uid 10001 scirf && chown -R scirf /app
USER scirf
EXPOSE 8085
ENTRYPOINT ["scirf"]
