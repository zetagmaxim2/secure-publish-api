# Cloud Run image: small, non-root, dependencies locked by uv.lock.
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

WORKDIR /app
# Dependencies first: this layer is cached until uv.lock changes.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --extra gcs --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --extra gcs
# Demo policy; in production mount the real one (e.g. from Secret Manager) and set POLICY_FILE.
COPY policy.example.yaml ./policy.yaml

RUN useradd --system --uid 10001 app
USER app

ENV PATH="/app/.venv/bin:$PATH" PORT=8080
# Set at deploy time: STORAGE=gs://<bucket>, OIDC_ISSUER, OIDC_AUDIENCE, OIDC_JWKS_URL.
EXPOSE 8080
# Shell form so Cloud Run's $PORT is used.
CMD exec uvicorn --factory publish_api.main:create_app --host 0.0.0.0 --port ${PORT} --proxy-headers
