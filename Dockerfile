# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.13.15 AS uv

# Build the Rust extension against the same Debian generation as the runtime.
FROM rust:1-trixie AS builder
COPY --from=uv /uv /usr/local/bin/uv

ARG PYTHON_VERSION=3.13.14
ENV UV_PYTHON=${PYTHON_VERSION} \
    UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1
RUN --mount=type=cache,target=/root/.cache/uv uv python install --no-bin
ENV UV_PYTHON_DOWNLOADS=never

WORKDIR /app
COPY Cargo.lock Cargo.toml LICENSE.md README.md extension.yaml pyproject.toml uv.lock /app/
COPY descriptions /app/descriptions
COPY extension /app/extension
COPY native /app/native
COPY src /app/src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen

FROM gcr.io/distroless/cc-debian13:nonroot AS base

# The image workflow supplies the collector version from extension.yaml.
ARG OPENHOUND_VERSION
LABEL org.opencontainers.image.version=${OPENHOUND_VERSION} \
      org.opencontainers.image.source="https://github.com/specterops/openhound-aws"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/app/.venv \
    PATH="/app/.venv/bin:${PATH}"

COPY --from=builder /opt/uv-python /opt/uv-python
COPY --from=builder --chown=nonroot:nonroot /app /app
WORKDIR /app

FROM base AS cli
ENTRYPOINT ["/app/.venv/bin/python", "-m", "openhound"]
CMD ["--help"]

FROM base AS enterprise
ENTRYPOINT ["/app/.venv/bin/python", "src/scheduler.py"]
