# Stage 1: builder
FROM python:3.13-slim AS builder
ARG GO_VERSION=1.24.6
ARG TARGETARCH=amd64

ENV PYTHONUNBUFFERED=1

RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        git; \
    curl -fsSL https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz -o go.tar.gz; \
    tar -C /usr/local -xzf go.tar.gz; \
    rm go.tar.gz; \
    apt-get purge -y curl; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*


ENV PATH=$PATH:/usr/local/go/bin

RUN pip install --no-cache-dir uv

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY src/ ./src/
COPY knowledge_base/ ./knowledge_base/
COPY README.md .

RUN --mount=type=secret,id=github_token \
    TOKEN=$(cat /run/secrets/github_token) && \
    git config --global url."https://${TOKEN}@github.com/".insteadOf "https://github.com/" && \
    uv venv && \
    uv sync --frozen; \
    STATUS=$?; \
    rm -f /root/.gitconfig; \
    exit $STATUS

# Stage 2: runtime
FROM python:3.13-slim AS runtime

ENV PYTHONUNBUFFERED=1

RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends procps git; \
    rm -rf /var/lib/apt/lists/*

RUN groupadd -r appuser && useradd -r -g appuser -m appuser

WORKDIR /app

COPY --chown=appuser:appuser .claude/ /home/appuser/.claude/
COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --from=builder --chown=appuser:appuser /app/src /app/src
COPY --from=builder --chown=appuser:appuser /app/knowledge_base /app/knowledge_base
COPY --from=builder --chown=appuser:appuser /app/README.md /app/README.md
COPY --chown=appuser:appuser pyproject.toml uv.lock ./

# clone-tmp is created at runtime by git clone; pre-create it and chown so
# appuser (non-root) can write nested clone dirs under it.
RUN mkdir -p /app/clone-tmp && chown -R appuser:appuser /app/clone-tmp

USER appuser

CMD ["/app/.venv/bin/uvicorn", "ai_guardian_remediation.main:app", "--host", "0.0.0.0", "--port", "8588"]