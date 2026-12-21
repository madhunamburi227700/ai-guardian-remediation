# AI Guardian Remediation

AI-powered security remediation service for SSD (Secure Software Delivery). It clones repositories, runs Claude-based agents to propose fixes for CVE/SCA, SAST, CSPM, and BIR findings, streams progress over Server-Sent Events (SSE), and can open pull requests on approval.

---

## What it does

| Capability | Endpoint prefix | Generate | Apply / PR | Notes |
|------------|-----------------|----------|------------|-------|
| **CVE / SCA** | `/cve-remediation` | Yes | Yes | One CVE + one package per request |
| **SAST** | `/sast-remediation` | Yes | Yes | File/line/rule based |
| **CSPM** | `/cspm-remediation` | Yes | No | Cloud or code context; gated by `CSPM_ENABLED` |
| **BIR** | `/bir-remediation` | Yes | No | Base Image Remediation from Dockerfile content |
| **False Positive** | `/trigger`, `/status` | Async job | N/A | SAST FP analysis with S3 findings + git clone |

Health check: `GET /healthz`

---

## Quick start

### Prerequisites

- Python **3.11+** (Docker image uses **3.13**)
- [uv](https://github.com/astral-sh/uv)
- Claude Code CLI / Anthropic credentials available to the process (`ANTHROPIC_API_KEY` or equivalent Claude auth)
- Optional: PostgreSQL if `DB_ENABLED=true`
- Optional: access to CSPM MCP (`CSPM_MCP_BASE_URL`) when using CSPM cloud/networkmap context

### Local run

```bash
# Install dependencies
uv sync

# Optional: copy and edit environment
cp .env.example .env   # if present; otherwise export vars directly

# Start API (default port matches Docker/K8s)
uv run uvicorn ai_guardian_remediation.main:app --host 0.0.0.0 --port 8588 --reload
```

Open interactive docs: [http://localhost:8588/docs](http://localhost:8588/docs)

### Docker

```bash
docker build -t kuldeepbishno/ai-guardian-remediation:v0.0.37 .
docker run -p 8588:8588 \
  -e ANTHROPIC_API_KEY=... \
  -e CLAUDE_CODE_MODEL=claude-sonnet-4-6 \
  kuldeepbishno/ai-guardian-remediation:v0.0.37
```

### Kubernetes

Manifests live under [`manifests/`](manifests/):

- `deployment.yaml` — Deployment; env from secret `ai-guardian-remediation-secret`
- `service.yaml` — ClusterIP Service on port **8588**

---

## Architecture (high level)

```text
Client (SSD UI / API)
        │  POST .../v1/fix?mode=generate|apply
        │  Accept: text/event-stream
        ▼
┌───────────────────────────────────────┐
│  FastAPI (main.py :8588)              │
│  routers → services → agents          │
└───────────────┬───────────────────────┘
                │
     ┌──────────┼──────────┬────────────┐
     ▼          ▼          ▼            ▼
  Git clone   Claude     CSPM MCP    PostgreSQL
  (GitHub /   Agent SDK  (optional)  (optional)
   Bitbucket)                        + S3 (FP)
                │
                ▼
         SSE stream (diff / content / progress / done)
                │
         mode=apply → commit + PR
```

**Deeper docs:**

| Doc | Contents |
|-----|----------|
| [docs/architecture.md](docs/architecture.md) | Layers, components, agents, storage, telemetry |
| [docs/flows.md](docs/flows.md) | Generate → apply, CSPM/BIR/FP sequences |
| [docs/api.md](docs/api.md) | Endpoint contracts, SSE event shapes, examples |

---

## Configuration

Settings are loaded from environment / `.env` via `src/ai_guardian_remediation/config.py`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `DATABASE_URL` | unset | PostgreSQL connection string |
| `DB_ENABLED` | `false` | Persist remediations / conversations |
| `REMEDIATION_AGENT` | `claude_code` | Agent provider (only `claude_code` today) |
| `CLAUDE_CODE_MODEL` | `claude-sonnet-4-6` | Model passed to Claude Agent SDK |
| `CSPM_ENABLED` | `false` | Enable `/cspm-remediation` |
| `CSPM_RAG_ENABLED` | `false` | Optional CSPM RAG context |
| `CSPM_MCP_BASE_URL` | `http://localhost:8082` | CSPM MCP HTTP base (no API key in client) |
| `CSPM_MCP_TIMEOUT_SECONDS` | `30` | MCP HTTP timeout |
| `SEND_EMAIL_NOTIFICATIONS` | `false` | Email on PR approval |
| `SMTP_SERVER` / `SMTP_PORT` / `SMTP_USERNAME` / `SMTP_PASSWORD` | — | SMTP when email enabled |
| `TRACE_TO_LANGFUSE` | `false` | Langfuse tracing for agents |
| `TELEMETRY_ENABLED` | `false` | OTEL metrics only (JSON logging is always on) |
| `LOG_LEVEL` | `INFO` | Root log level (`DEBUG` also logs the agent prompt and every agent message, each cut to 4000 characters. These can contain customer source code and tool output, so do not enable `DEBUG` against a shared Elasticsearch index) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://otel-collector:4317` | OTLP gRPC endpoint |
| `OTEL_METRIC_EXPORT_INTERVAL` | `15000` | Metric export interval (ms) |
| `FP_ALLOWED_GIT_HOSTS` | empty | Comma-separated allowlist for FP clone URLs |
| `REMEDIATION_HEARTBEAT_INTERVAL` | `30` | Seconds of agent silence before a `progress` heartbeat is streamed; may be fractional, must be greater than 0 (invalid values stop startup) |

Claude authentication is **not** defined in `config.py`; the Claude CLI / Agent SDK reads process environment (for example `ANTHROPIC_API_KEY`).

---

## Typical remediation interaction

1. **Generate** — `POST /{type}-remediation/v1/fix?mode=generate` with `message_type=start_generate`  
   Service clones the repo (if needed), runs the agent, streams chat + optional `diff`, ends with `done`. Clone stays on disk for follow-ups / apply.

2. **Follow-up** (optional) — same endpoint with `message_type=followup`, `session_id` from prior `result` event, and `user_message`.

3. **Apply** (CVE / SAST only) — `?mode=apply`  
   Creates a fix branch, commits working-tree changes, pushes, opens a PR, updates DB, optionally emails, then cleans up the clone.

> CSPM and BIR are **generate-only** (guidance / in-place analysis; no PR apply path).

---

## Project layout

```text
src/ai_guardian_remediation/
  main.py                 # FastAPI app, lifespan, routers
  config.py               # Settings from env
  api/                    # HTTP routers (CVE, SAST, CSPM, BIR, FP)
  services/               # Orchestration (clone, agent, PR, DB)
  core/agents/            # Claude agents + factories per domain
  common/                 # git, SSE, MCP client, SCM, email, scheduler
  storage/db/             # db.py: engine, session, schema helpers (shared)
  storage/db/v1/          # SQLAlchemy models of v1 (remediations, FP)
  telemetry/              # Logging, OTEL metrics
manifests/                # K8s Deployment + Service
docs/                     # Architecture, flows, API reference
Dockerfile
```

---

## Development

```bash
# Run tests
uv run pytest

# Dev dependencies (pytest, etc.)
uv sync --group dev
```

CI builds and pushes an image on version tags `vX.Y.Z*` to `quay.io/opsmxpublic/ai-guardian-remediation` (see `.github/workflows/build-image.yml`).

---

## Important constraints

- **CVE/SCA:** one `cve_id` + one `package` per request (not multi-vuln batch).
- **BIR:** accepts a **list** of vulnerabilities for one Dockerfile component.
- **Agents must not run git operations** during generate; apply owns branch/commit/PR.
- **CSPM MCP** is called with plain HTTP (Accept/Content-Type JSON only) — no app-level API key.
- Remediations that need apply must keep the same clone identity (repo + finding keys) and preferably `session_id` between generate and apply.

---

## License / authors

See `pyproject.toml` for package metadata. Maintained as part of the OpsMx / AI Guardian platform.

