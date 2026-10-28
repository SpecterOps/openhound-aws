FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    git \
 && rm -rf /var/lib/apt/lists/*

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy

# Omit development dependencies
ENV UV_NO_DEV=1

# Disable Python downloads, because we want to use the system interpreter
# across both images.
ENV UV_PYTHON_DOWNLOADS=0

WORKDIR /app
COPY Cargo.lock Cargo.toml LICENSE.md README.md extension.yaml pyproject.toml uv.lock /app/
COPY descriptions /app/descriptions
COPY extension /app/extension
COPY native /app/native
COPY src /app/src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --dev --frozen


FROM gcr.io/distroless/python3:nonroot AS base

# The collector version from extension.yaml (the wheel itself is versioned
# from Cargo.toml, which must match); the image workflow passes it.
ARG OPENHOUND_VERSION
LABEL org.opencontainers.image.version=${OPENHOUND_VERSION} \
      org.opencontainers.image.source="https://github.com/specterops/openhound-aws"

# Set the python path + additional Python runtime config
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app/src:/app/.venv/lib/python3.13/site-packages"

COPY --from=builder --chown=nonroot:nonroot /app /app
WORKDIR /app

# Create an image that exposes the CLI as default
FROM base AS cli

ENTRYPOINT ["python", "-m", "openhound"]
CMD ["--help"]

# Create an image that runs the scheduler by default
FROM base AS enterprise

ENTRYPOINT ["python", "src/scheduler.py"]
