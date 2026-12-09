# syntax=docker/dockerfile:1

FROM python:3.12-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir hatchling build \
    && python -m build --wheel --outdir /dist


FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DEPVERIDIAN_CACHE_DIR=/tmp/depveridian-cache

LABEL org.opencontainers.image.title="Depveridian" \
      org.opencontainers.image.description="Open-source software supply chain verification toolkit" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/jeromeprince777/depveridian"

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system depveridian \
    && useradd --system --gid depveridian --create-home --home-dir /home/depveridian depveridian

COPY --from=builder /dist/*.whl /tmp/wheels/
RUN pip install --no-cache-dir /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels

WORKDIR /workspace
USER depveridian

ENTRYPOINT ["depveridian"]
CMD ["--help"]
