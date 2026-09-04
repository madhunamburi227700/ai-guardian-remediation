# Architecture

This document describes how **ai-guardian-remediation** is structured: layers, components, data stores, and runtime concerns.

For request/response contracts see [api.md](api.md). For step-by-step lifecycles see [flows.md](flows.md).

---

## 1. System context

```text
┌────────────────────┐     HTTPS / SSE      ┌──────────────────────────────┐
│  SSD / Hub UI      │ ──────────────────►  │  ai-guardian-remediation     │
│  (caller)          │ ◄──────────────────  │  FastAPI :8588               │
└────────────────────┘     event stream     └──────────────┬───────────────┘
                                                           │
                     ┌─────────────────────────────────────┼────────────────┐
                     │                                     │                │
                     ▼                                     ▼                ▼
              ┌─────────────┐                      ┌─────────────┐   ┌──────────┐
              │ GitHub /    │                      │ Claude      │   │ Postgres │
              │ Bitbucket   │                      │ Agent SDK   │   │ (opt)    │
              └─────────────┘                      └─────────────┘   └──────────┘
                     ▲                                     │
                     │                             ┌───────┴────────┐
              ┌──────┴──────┐                      ▼                ▼
              │ Object store │               ┌────────────┐   ┌────────────┐
              │ (S3 — FP)   │               │ CSPM MCP   │   │ Langfuse / │
              └─────────────┘               │ HTTP API   │   │ OTEL (opt) │
                                            └────────────┘   └────────────┘
```

The service is **stateless at the HTTP layer** except for:

- On-disk clones under `clone-tmp/` (and `/tmp/fp-analysis/` for FP)
- Optional PostgreSQL rows for remediations and false-positive runs
- In-memory background tasks for FP analysis

---

## 2. Layered design

```text
┌─────────────────────────────────────────────────────────────┐
│  api/          HTTP adapters: validate body, route modes,   │
│                return StreamingResponse / JSON              │
├─────────────────────────────────────────────────────────────┤
│  services/     Orchestration: clone, DB status, call agent, │
│                emit SSE, commit/PR, email, cleanup          │
├─────────────────────────────────────────────────────────────┤
│  core/agents/  Domain agents (Claude) + factory registries  │
├─────────────────────────────────────────────────────────────┤
│  common/       Cross-cutting: Git, SSE, MCP, SCM PRs,       │
│                email, DB facade, scheduler, utils           │
├─────────────────────────────────────────────────────────────┤
│  storage/db/   SQLAlchemy models & schema helpers           │
│  telemetry/    Logging, OTEL metrics, FastAPI middleware    │
└─────────────────────────────────────────────────────────────┘
```

### Entry point

[`src/ai_guardian_remediation/main.py`](../src/ai_guardian_remediation/main.py)

- Creates the FastAPI app with a **lifespan** that:
  - Optionally initializes OTEL
  - Ensures FP-related DB schemas exist (when `DATABASE_URL` is set)
  - Starts the cleanup **scheduler**
- Registers routers (no extra path prefix on include — each router owns its prefix):
  - `sast_remediation`, `cve_remediation`, `cspm_remediation`, `bir_remediation`, `false_positive`
- Exposes `GET /healthz`

---

## 3. Domain modules

| Domain | API | Service | Agent factory | PR apply? |
|--------|-----|---------|---------------|-----------|
| CVE / SCA | `api/cve_remediation.py` | `services/cve_remediation.py` | `get_cve_agent` | Yes |
| SAST | `api/sast_remediation.py` | `services/sast_remediation.py` | `get_sast_agent` | Yes (`process_approval`) |
| CSPM | `api/cspm_remediation.py` | `services/cspm_remediation.py` | `get_cspm_agent` | No |
| BIR | `api/bir_remediation.py` | `services/bir_remediation.py` | `get_bir_agent` | No |
| False positive | `api/false_positive.py` | `services/false_positive.py` | `get_false_positive_agent` | N/A |

### Agent factory pattern

Each domain keeps a small registry, e.g.:

```text
_cve_remediators = {"claude_code": "ClaudeCode"}
```

`settings.REMEDIATION_AGENT` selects the provider (default `claude_code`). Factories dynamically import `core/agents/<domain>/<provider>/agent.py` and instantiate the class.

Today **only `claude_code`** is registered for every domain.

### Claude agent runtime

- Uses **Claude Agent SDK** (`ClaudeSDKClient` / transport) with `CLAUDE_CODE_MODEL`
- `session_id` / `resume` supports multi-turn follow-ups
- Tool sets vary by domain (typically Read/Bash/Web*; Write often restricted for CVE)
- System prompts live under each agent’s `prompts.py`
- Agents are instructed **not** to perform git operations; the service owns apply/PR

---

## 4. Shared components

### Git (`common/git_manager.py`)

`GitRepoManager`:

- Shallow clone with SCM token (GitHub / Bitbucket auth patterns)
- Working-tree diff vs base branch (for SSE `diff`)
- Create fix branch, commit, push
- Cleanup of local clone

Clone directories are hashed from repo + finding identity under:

| Domain | Root |
|--------|------|
| CVE | `clone-tmp/cve-remediation/<hash>` |
| SAST | `clone-tmp/sast-remediation/<hash>` |
| CSPM | `clone-tmp/cspm-remediation/<hash>` |
| FP | `/tmp/fp-analysis/<track_id>` |

### SSE (`common/event_streamer.py`)

`EventStreamer.emit(...)` builds JSON events, stores them for DB conversation history, and returns SSE frames:

```text
data: {"type":"...","..."}\n\n
```

### SCM PR providers (`common/scm_providers/`)

`get_git_provider(platform)` → GitHub or Bitbucket client with `create_pull_request`.

### CSPM MCP client (`common/cspm_mcp_client.py`)

HTTP GET client to `CSPM_MCP_BASE_URL` with only `Accept` / `Content-Type: application/json`. **No API key or Bearer token** is attached by this service. Typical paths:

- `/api/v1/networkmap`
- `/api/v1/cspm/resources`
- `/api/v1/cspm/resources/summary`
- `/api/v1/cspm/resources/blast-radius`

Auth is assumed to be network-level (cluster service access).

### Database facade (`common/db_manager.py`)

- `DatabaseManager` when `DB_ENABLED=true`
- `NoOpDatabaseManager` otherwise

### Email (`common/email_manager.py`)

Optional SMTP notification after PR raise when `SEND_EMAIL_NOTIFICATIONS=true`.

### Scheduler (`common/scheduler/`)

Background daemon task (~every 2 hours) that deletes stale `clone-tmp` directories older than ~3 days.

---

## 5. Persistence model

Engine: PostgreSQL via `DATABASE_URL` (`storage/db/db.py`). If unset, `Session` may be `None` and DB features no-op or skip schema ensure carefully.

### Remediations — table `remediations`

Status progression:

```text
STARTED → FIX_PENDING | FIX_GENERATED → PR_RAISED → COMPLETED
```

Key fields: `id`, `vulnerability_id`, `team_id`, `org_id`, `status`, `fix_commit_sha`, `fix_branch`, `pr_link`, `conversation` (array of SSE JSON strings), `agent_name`, `tokens_used`, timestamps, `is_active`.

### Findings — tables `vulnerabilities`, `scans`, `projects`

A remediation's finding is normalised across three tables, populated together by `DatabaseManager.save_vulnerability` (parents first, so the foreign keys resolve):

- `projects` — `project_id` (PK), `project_name`
- `scans` — `scan_id` (PK), `project_id` → `projects.project_id`
- `vulnerabilities` — `id` (= `vulnerability_id`, PK), `scan_id` → `scans.scan_id`, `rule_name` (rule / cve_id / purl), `rule_message` (rule_message / package / component), `severity`, `vulnerability_details` (JSON — per-domain finding data plus `platform` / `organization` / `repository` / `branch` where the domain has a repo), `vulnerability_description` (human-readable finding description), `type` (= `scan_type`), `created_at`

`remediations` additionally carries `context_type` and `started_by`, both supplied on the fix request and set when the remediation row is created.

The `remediations.vulnerability_id` foreign key points at `vulnerabilities.id`, so `/history` joins remediations → vulnerabilities → scans → projects, matching on both `team_id` **and** `org_id`, and returns `project_id`, `project_name`, `scan_id`, `scan_type`, `rule_name`, `rule_message`, `vulnerability_description`, `status`, `severity`, `conversation`, `vulnerability_id`, `context_type`, `started_by`.

`ensure_vulnerabilities_schema` adds the `rule_name` / `rule_message` / `vulnerability_description` / `type` columns to pre-existing databases at startup; `ensure_remediation_schema` likewise adds `context_type` / `started_by`; `scans` and `projects` are created by `create_all`.

### False-positive analysis — `fp_analysis`

Statuses: `pending` → `in_progress` → `completed` | `failed`  
Keyed by `track_id`.

### False-positive detections — `fp_detection`

Per-finding rows linked to `track_id` with `false_positive`, reasoning, confidence, metadata.

Schemas for FP tables are ensured at app startup when a DB engine is available.

---

## 6. Telemetry

When `TELEMETRY_ENABLED=true`:

| Piece | Role |
|-------|------|
| `telemetry/logging.py` | JSON logs to stdout |
| `telemetry/provider.py` | OTLP/gRPC meter provider |
| `telemetry/metrics.py` | HTTP request/error/duration metrics; streaming-safe middleware |

`/healthz` (and `/metrics` if present) are excluded from request metrics. SSE responses are not fully buffered by the middleware.

Optional agent tracing: `TRACE_TO_LANGFUSE=true` (credentials via Langfuse env vars).

---

## 7. Runtime packaging

| Artifact | Notes |
|----------|-------|
| `Dockerfile` | Python 3.13-slim, Go toolchain, `uv`, non-root `appuser`, uvicorn on **8588** |
| `manifests/` | K8s Deployment (Recreate) + Service; secrets via `ai-guardian-remediation-secret` |
| CI | Tag `vX.Y.Z*` → build/push `quay.io/opsmxpublic/ai-guardian-remediation:<tag>` |

---

## 8. Design principles

1. **Generate is interactive** — stream agent output and diffs; keep clone for follow-up.
2. **Apply is mechanical** — no second LLM pass; commit existing edits and open PR.
3. **Agents are domain-specialized** — prompts and tools differ; shared orchestration pattern.
4. **DB and telemetry are optional** — service can run without Postgres/OTEL for local/dev.
5. **Security boundaries** — FP clone URLs restricted (HTTPS + optional host allowlist); secrets `repr=False` on FP request models; agents forbidden from git during generate.

---

## 9. Extension points

To add a new remediation type:

1. Define `api/<domain>.py` router + Pydantic request model  
2. Implement `services/<domain>.py` orchestration  
3. Add `core/agents/<domain>/` with `base.py`, `factory.py`, `claude_code/agent.py` + `prompts.py`  
4. Register the router in `main.py`  
5. Document the contract in [api.md](api.md) and flow in [flows.md](flows.md)

To add a new agent provider (non–Claude Code): register another key in the domain factory and implement the abstract agent interface.
