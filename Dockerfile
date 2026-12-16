# syntax=docker/dockerfile:1

# The layout follows the OpenHound core v0.6.1 Dockerfile: a uv-managed Python
# in a distroless cc image, and the interpreter of the virtual environment as
# the entry point. Python then reads the .pth file of meteorjson-orjson, which
# supplies the `orjson` import name that dlt needs. A base Python with
# PYTHONPATH does not read that file.

FROM ghcr.io/astral-sh/uv:0.13.15 AS uv

# Base of the runtime. It has no shell and no compiler.
FROM gcr.io/distroless/cc-debian13:nonroot AS runtime-base
USER 65532:65532

# The build stage. The native policy evaluator is a Rust module that maturin
# builds during `uv sync`, so this stage needs a Rust toolchain and a C linker,
# which the distroless image does not have. The Rust image is also Debian 13, as
# the runtime base is, so the module links to the same glibc that runs it. Each
# RUN uses the exec form, as in the OpenHound core Dockerfile.
FROM rust:1.100-trixie AS builder

COPY --from=uv /uv /usr/local/bin/uv

ARG PYTHON_VERSION=3.13.14

# The interpreter and the virtual environment must have the same paths in the
# runtime stage, because the environment links to the interpreter.
ENV UV_PYTHON=${PYTHON_VERSION} \
    UV_PYTHON_INSTALL_DIR=/home/nonroot/python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

# Omit development dependencies
ENV UV_NO_DEV=1

RUN --mount=type=cache,target=/root/.cache/uv \
    ["uv", "python", "install", "--no-bin"]

# From here on uv uses the interpreter above and downloads no other version.
ENV UV_PYTHON_DOWNLOADS=never

WORKDIR /app
COPY Cargo.lock Cargo.toml LICENSE.md README.md extension.yaml pyproject.toml uv.lock /app/
COPY descriptions /app/descriptions
COPY extension /app/extension
COPY native /app/native
COPY src /app/src
RUN --mount=type=cache,target=/root/.cache/uv \
    ["uv", "sync", "--dev", "--frozen"]


FROM runtime-base AS base

# The collector version from extension.yaml (the wheel itself is versioned
# from Cargo.toml, which must match); the image workflow passes it.
ARG OPENHOUND_VERSION
LABEL org.opencontainers.image.version=${OPENHOUND_VERSION} \
      org.opencontainers.image.source="https://github.com/specterops/openhound-aws"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/app/.venv \
    PATH="/app/.venv/bin:${PATH}"

# The interpreter and the application are owned by root, as in OpenHound core,
# so the runtime user can run and read them but cannot change them. The image
# writes by default only below /home/nonroot (the logs, the DLT data directory,
# and the survey output) and /tmp (the work directory), which the runtime user
# already owns, so no directory below /app is writable.
COPY --from=builder --chown=0:0 /home/nonroot/python /home/nonroot/python
COPY --from=builder --chown=0:0 /app /app
WORKDIR /app

# Create an image that exposes the CLI as default
FROM base AS cli

ENTRYPOINT ["/app/.venv/bin/python", "-m", "openhound"]
CMD ["--help"]

# Create an image that runs the scheduler by default
FROM base AS enterprise

ENTRYPOINT ["/app/.venv/bin/python", "/app/src/scheduler.py"]
