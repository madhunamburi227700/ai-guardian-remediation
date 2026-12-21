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
| CVE / SCA | `api/v1/cve_remediation.py` | `services/v1/cve_remediation.py` | `get_cve_agent` | Yes |
| SAST | `api/v1/sast_remediation.py` | `services/v1/sast_remediation.py` | `get_sast_agent` | Yes (`process_approval`) |
| CSPM | `api/v1/cspm_remediation.py` | `services/v1/cspm_remediation.py` | `get_cspm_agent` | No |
| BIR | `api/v1/bir_remediation.py` | `services/v1/bir_remediation.py` | `get_bir_agent` | No |
| False positive | `api/v1/false_positive.py` | `services/v1/false_positive.py` | `get_false_positive_agent` | N/A |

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

Key fields: `id`, `vulnerability_id`, `team_id`, `org_id`, `status`, `fix_commit_sha`, `fix_branch`, `pr_link`, `session_id` (the Claude Agent SDK session id for the fix conversation, captured off the `result` message once the agent stream completes), `conversation` (array of SSE JSON strings), `agent_name`, `tokens_used`, timestamps, `is_active`.

`POST /feedback/v1/remediation` takes a `remediation_id` field that, despite the name, is actually this `session_id` (it's the id the caller was given for the fix conversation) — `SQLRemediation.update_feedback` looks the row up by `session_id`, not the `id` primary key.

### Findings — tables `vulnerabilities`, `scans`, `projects`

A remediation's finding is normalised across three tables, populated together by `DatabaseManager.save_vulnerability` (parents first, so the foreign keys resolve):

- `projects` — `project_id` (PK), `project_name`
- `scans` — `scan_id` (PK), `project_id` → `projects.project_id`
- `vulnerabilities` — `id` (surrogate UUID PK), `vulnerability_id` (the finding id from the request; **not unique** — a fresh row is written per remediation attempt), `scan_id` → `scans.scan_id`, `rule_name` (rule / cve_id / purl), `rule_message` (rule_message / package / component), `severity`, `vulnerability_details` (JSON — per-domain finding data plus `platform` / `organization` / `repository` / `branch` where the domain has a repo), `vulnerability_description` (human-readable finding description), `type` (= `scan_type`), `created_at`

`remediations.vulnerability_id` is a foreign key into `vulnerabilities.id` (the surrogate PK) and holds the generated id of the `vulnerabilities` row written immediately before it. `save_remediation` resolves the request's finding id to that surrogate via `SQLVulnerabilities.get_latest_id` (most recent row for the finding id); lookups that start from a finding id (`get_remediations_by_vulnerability_id`) join back through `vulnerabilities`. `remediations` also carries `context_type` and `started_by`, both supplied on the fix request and set when the remediation row is created.

`/history` joins remediations → vulnerabilities (`Remediation.vulnerability_id == Vulnerabilities.id`) → scans → projects, filtering on `remediations.team_id`, and returns `project_name`, `project_id` (from `projects`, falling back to `scans.project_id`), `vulnerability_id` (the finding id), `scan_type`, `rule_name`, `rule_message`, `vulnerability_description`, `status`, `severity`, `conversation`, `context_type`, `started_by`, `start_time`, `pr_link` (from `remediations`), and `platform` / `organization` / `repository` / `branch` (pulled from `vulnerabilities.vulnerability_details` JSON when present).

At startup `main.py` runs `ensure_projects_schema` → `ensure_scans_schema` → `ensure_vulnerabilities_schema` → `ensure_remediation_schema` (foreign-key order), then `create_all` as a final safety net. Each `ensure_*_schema` delegates to `db.ensure_table_schema(engine, table)`, which creates the table if missing and then `ALTER TABLE … ADD COLUMN`s any column defined on the model but absent from the live table (additive only — it never drops or retypes a column, and a new `NOT NULL` column without a server default can't be added to a populated table). `ensure_vulnerabilities_schema` additionally migrates a pre-existing table off the old finding-id primary key: renames `id` → `vulnerability_id`, adds a surrogate `id` PK, repoints `remediations.vulnerability_id` from the finding id to the matching surrogate id, and re-creates the `remediations.vulnerability_id` → `vulnerabilities.id` foreign key.

### False-positive analysis — `fp_analysis`

Statuses: `pending` → `in_progress` → `completed` | `failed`  
Keyed by `track_id`.

### False-positive detections — `fp_detection`

Per-finding rows linked to `track_id` with `false_positive`, reasoning, confidence, metadata.

Schemas for FP tables are ensured at app startup when a DB engine is available.

---

## 6. Logging and telemetry

### Logging (always on)

Every stdout line is one JSON object in Elastic Common Schema (ECS) shape. This does **not** depend on `TELEMETRY_ENABLED`.

| Piece | Role |
|-------|------|
| `telemetry/logging.py` | `RunIdFilter` + `ScrubFilter` + `JSONFormatter` on the root handler; re-routes uvicorn's loggers through it |
| `telemetry/run_context.py` | `run_id` / `track_id` ContextVars (`bind_track_id()` is called by each API handler); `RunContextMiddleware` binds it per request (always generates the ID; the caller's valid `X-Request-ID` is kept separately as `http.request.id`) and returns it as `X-Run-ID` |
| `telemetry/scrub.py` | Secret redaction (`LOG_SCRUB_EXTRA_KEYS` / `LOG_SCRUB_EXTRA_PATTERNS`) |

Logging is configured in the package `__init__`, so import-time lines are JSON too.
Two IDs are on every line:

| Field | Meaning | Search it to see |
|-------|---------|------------------|
| `run_id` | one per HTTP request, always generated by the service (the `X-Run-ID` response header) | exactly one request, start to result |
| `track_id` | the `vulnerability_id` for CVE/SAST/CBOM/BIR/CSPM/HBOM; the `trackID` for false-positive | generate + every followup + PR raise together |

If the same vulnerability is remediated twice, both attempts share a `track_id`; separate them with the time range. Scheduler jobs get their own `job-<name>-<id>` run id.

**Field schema.** Extras passed as `logger.info("msg", extra={...})` are mapped to fixed, typed fields so Elasticsearch never sees one field with two types:

| `extra` key | ECS field | Type |
|-------------|-----------|------|
| `status` | `http.response.status_code` | long |
| `method`, `request_id`, `resp_body` | `http.request.method`, `http.request.id`, `http.response.body.content` | keyword |
| `path`, `query` | `url.path`, `url.query` | keyword |
| `user_agent`, `remote_addr` | `user_agent.original`, `source.address` | keyword |
| `duration_ms` / `latency_ms` | `event.duration` (converted to **nanoseconds**) | long |
| `event`, `outcome` | `event.action`, `event.outcome` (`success`/`failure`) | keyword |
| `total_tokens`, `num_turns`, `cost_usd` | `ai_guardian.*` | long / long / float |
| `provider` | `labels.provider` | keyword |
| anything else | `labels.<key>` (stringified) | keyword |

A known key whose value has the wrong type (e.g. `status="failed"`) is moved to `labels.<key>` instead of being dropped. Add new typed fields to `FIELD_SCHEMA` and to the index template together.

Levels: `ERROR` = a human must look; `WARNING` = handled (retry/fallback); `INFO` = business milestones; `DEBUG` = investigation only (off by default).

### Telemetry (metrics)

When `TELEMETRY_ENABLED=true`:

| Piece | Role |
|-------|------|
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

1. Define `api/v1/<domain>.py` router + Pydantic request model  
2. Implement `services/v1/<domain>.py` orchestration  
3. Add `core/agents/<domain>/` with `base.py`, `factory.py`, `claude_code/agent.py` + `prompts.py`  
4. Register the router in `main.py`  
5. Document the contract in [api.md](api.md) and flow in [flows.md](flows.md)

To add a new agent provider (non–Claude Code): register another key in the domain factory and implement the abstract agent interface.

### Log schema change (migration note)

Log lines changed shape. Anything that reads them (Loki/Grafana queries, alerts, Promtail pipelines) must be updated:

| Before | Now |
|---|---|
| `timestamp` | `@timestamp` |
| `level` (e.g. `INFO`) | `log.level` (lower-case, e.g. `info`) |
| `logger` | `log.logger` |
| `exception` | `error.type`, `error.message`, `error.stack_trace` |
| plain text when `TELEMETRY_ENABLED=false` | JSON always |

