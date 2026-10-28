# API reference

Base URL (local/Docker/K8s): `http://<host>:8588`

Interactive OpenAPI: `GET /docs` · ReDoc: `GET /redoc`

Unless noted, remediation fix endpoints return **`text/event-stream`** (SSE).

---

## Health

### `GET /healthz`

```json
{ "status": "ok", "message": "Service is up and running" }
```

---

## SSE event shapes

Frames are emitted as:

```text
data: <compact-json>\n\n
```

| `type` | Fields | When |
|--------|--------|------|
| `debug` | `data` | Progress (clone, fetch, etc.) |
| `user` | `data` | Echo / user-side markers |
| `content` | `content` | Agent text (from Claude) |
| `system` | `subtype`, `data` | Agent system messages |
| `result` | `session_id`, `cost_usd`, `duration_ms`, `num_turns`, `is_error` | End of agent turn — **keep `session_id` for follow-ups** |
| `diff` | `content` | Unified / textual working-tree diff |
| `error` | `error` | Failure message |
| `done` | — | Stream finished |
| `progress` | `stage`, `data` | Heartbeat sent when the agent is silent for `REMEDIATION_HEARTBEAT_INTERVAL` seconds (default 30). Stages: `analyzing`, `cloning`, `generating_diff`. Not saved in the conversation; clients can ignore it. |

Frames are UTF-8 JSON (`ensure_ascii=False`): non-ASCII characters are sent as-is, not as `\uXXXX` escapes.

Heartbeat texts are fixed per stage. If the client disconnects, the streaming agent task is cancelled, but an in-flight git clone/diff thread cannot be interrupted and finishes in the background.

Agent payloads may also be passed through as raw JSON via `EventStreamer.emit(raw_data=...)`.

---

## CVE / SCA remediation

### `POST /cve-remediation/v1/fix`

**Query**

| Param | Values | Required |
|-------|--------|----------|
| `mode` | `generate` \| `apply` | Yes |

**Body (`FixRequest`)**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `token` | string | yes | SCM access token |
| `platform` | string | yes | `github` or `bitbucket` |
| `organization` | string | yes | Org / workspace |
| `repository` | string | yes | Repo name |
| `cve_id` | string | yes | Single CVE id |
| `package` | string | yes | Affected package |
| `message_type` | string | yes | `start_generate` \| `start_apply` \| `followup` |
| `branch` | string | no | Defaults via remote HEAD if omitted |
| `session_id` | string | no | Resume prior agent session |
| `user_message` | string | no | Required for meaningful follow-ups |
| `user_email` | string | no | Approval email recipient |
| `id` | string | no | Remediation id |
| `vulnerability_id` | string | no | Finding id |
| `team_id` | string | no | Team correlation id |
| `org_id` | string | no | Org correlation id |
| `scan_id` | string | no | Scan id |
| `scan_type` | string | no | Scan type |
| `project_id` | string | no | Project id |
| `project_name` | string | no | Project name |
| `vulnerability_description` | string | no | Human-readable finding description (stored on `vulnerabilities`) |
| `context_type` | string | no | Caller-supplied context tag (stored on `remediations`) |
| `started_by` | string | no | Identity that initiated the remediation (stored on `remediations`) |

**Example — generate**

```bash
curl -N -X POST 'http://localhost:8588/cve-remediation/v1/fix?mode=generate' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "payments",
    "branch": "main",
    "cve_id": "CVE-2024-1234",
    "package": "lodash",
    "message_type": "start_generate",
    "vulnerability_id": "vuln-1"
  }'
```

**Example — apply**

```bash
curl -N -X POST 'http://localhost:8588/cve-remediation/v1/fix?mode=apply' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "payments",
    "branch": "main",
    "cve_id": "CVE-2024-1234",
    "package": "lodash",
    "message_type": "start_apply",
    "user_email": "dev@acme.com",
    "vulnerability_id": "vuln-1"
  }'
```

> This endpoint takes a single `cve_id`. To remediate multiple CVE/GHSA ids against one package in a single agent session, use `/v1/fix-bulk` below.

---

### `POST /cve-remediation/v1/fix-bulk`

Same generate/apply model as `/v1/fix`, but accepts **multiple** CVE/GHSA ids for one package and resolves them together in a single agent session. Service: `CVEBulkRemediationService` (subclass of `CVERemediationService` — `generate_fix` is shared/unmodified; `apply_fix` is overridden for bulk branch/PR naming). Accepts and persists the same tracking/finding fields as `/v1/fix` (`scan_id`, `scan_type`, `project_id`, `project_name`, `severity`, `vulnerability_description`, `context_type`, `started_by`, `azure_organization`); `rule_name` on the stored `vulnerabilities` row is the comma-joined `cve_ids`.

**Query**

| Param | Values | Required |
|-------|--------|----------|
| `mode` | `generate` \| `apply` | Yes |

**Body (`BulkFixRequest`)**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `token` | string | yes | SCM access token |
| `platform` | string | yes | `github` or `bitbucket` |
| `organization` | string | yes | Org / workspace |
| `repository` | string | yes | Repo name |
| `cve_ids` | string[] | yes | One or more CVE/GHSA ids, must be non-empty |
| `package` | string | yes | Affected package (shared by all `cve_ids`) |
| `message_type` | string | yes | `start_generate` \| `start_apply` \| `followup` |
| `branch` | string | no | Defaults via remote HEAD if omitted |
| `session_id` | string | no | Resume prior agent session (required for `followup`) |
| `user_message` | string | no | Required for meaningful follow-ups |
| `user_email` | string | no | Approval email recipient |
| `vulnerability_id` | string | yes | Finding id — without it nothing is persisted (`save_vulnerability` / `save_remediation` short-circuit on a falsy value) |
| `team_id` | string | yes | Team correlation id (alias: `teamId`); `/history` filters on it |
| `id` | string | no | Remediation id |
| `scan_id` | string | no | Scan id |
| `scan_type` | string | no | Scan type, stored as `vulnerabilities.type` |
| `project_id` | string | no | Project id |
| `project_name` | string | no | Project name |
| `severity` | string | no | Free-form severity label, stored as-is |
| `vulnerability_description` | string | no | Human-readable finding description |
| `context_type` | string | no | Caller-supplied context tag (stored on `remediations`) |
| `started_by` | string | no | Who initiated the remediation (stored on `remediations`) |
| `azure_organization` | string | no | Azure DevOps organization (when `platform` is Azure DevOps) |

`message_type` only affects behavior when `mode=generate`; `apply_fix` (`mode=apply`) ignores it and always runs the same commit/PR flow.

**Example — generate (start_generate)**

```bash
curl -N -X POST 'http://localhost:8588/cve-remediation/v1/fix-bulk?mode=generate' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "payments",
    "branch": "main",
    "cve_ids": ["CVE-2024-1234", "CVE-2024-5678"],
    "package": "lodash",
    "message_type": "start_generate",
    "vulnerability_id": "vuln-1"
  }'
```

**Example — generate (followup)**

```bash
curl -N -X POST 'http://localhost:8588/cve-remediation/v1/fix-bulk?mode=generate' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "payments",
    "branch": "main",
    "cve_ids": ["CVE-2024-1234", "CVE-2024-5678"],
    "package": "lodash",
    "message_type": "followup",
    "session_id": "<session_id-from-prior-result-event>",
    "user_message": "Yes, please go ahead and apply the recommended upgrade."
  }'
```

**Example — apply**

```bash
curl -N -X POST 'http://localhost:8588/cve-remediation/v1/fix-bulk?mode=apply' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "payments",
    "branch": "main",
    "cve_ids": ["CVE-2024-1234", "CVE-2024-5678"],
    "package": "lodash",
    "message_type": "start_apply",
    "user_email": "dev@acme.com",
    "vulnerability_id": "vuln-1"
  }'
```

PR branch/commit are keyed off `cve_ids[0]`; PR title is `fix: cve-remediation-<package>` (not tied to one id) and the PR body lists all `cve_ids`.

---

## SAST remediation

### `POST /sast-remediation/v1/fix`

**Query:** `mode=generate|apply` (required)

**Body (`SASTFixRequest`)**

| Field | Type | Required |
|-------|------|----------|
| `token`, `platform`, `organization`, `repository`, `branch` | string | yes |
| `rule`, `rule_message`, `file_path` | string | yes |
| `line_no` | int | yes |
| `message_type` | `start_generate` \| `start_apply` \| `followup` | yes |
| `id`, `vulnerability_id`, `team_id`, `org_id`, `scan_id`, `scan_type`, `project_id`, `project_name`, `vulnerability_description`, `context_type`, `started_by`, `session_id`, `user_message`, `user_email` | optional | |

**Example — generate**

```bash
curl -N -X POST 'http://localhost:8588/sast-remediation/v1/fix?mode=generate' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "payments",
    "branch": "main",
    "rule": "python.lang.security.audit.sqli",
    "rule_message": "Possible SQL injection",
    "file_path": "app/db.py",
    "line_no": 42,
    "message_type": "start_generate"
  }'
```

Apply uses the same body with `mode=apply` (service method: `process_approval`).

---

## CSPM remediation

### `POST /cspm-remediation/v1/fix`

**Query**

| Param | Values | Required |
|-------|--------|----------|
| `context` | `cloud` \| `code` | no |

**Gate:** `CSPM_ENABLED` must be `true` or response is **403**.

**No apply mode** — always generate/stream.

**Body (`CSPMRemediationRequest`)** — most fields optional; provide what the context needs:

| Field | Purpose |
|-------|---------|
| `token`, `platform`, `organization`, `repository`, `branch` | Code/IaC clone |
| `rule`, `rule_message`, `file_path`, `line_no` | Finding location |
| `artifact_sha`, `commit_sha` | Networkmap / deployment linkage |
| `item_id`, `cloud_provider`, `cloud_name`, `affected_resource`, `details` | Cloud / blast-radius |
| `message_type` | default `start_generate` |
| `session_id`, `user_message`, `id`, `team_id`, `org_id`, `scan_id`, `scan_type`, `project_id`, `project_name`, `vulnerability_id`, `vulnerability_description`, `context_type`, `started_by`, `user_email` | Session & tracking |

**Example**

```bash
curl -N -X POST 'http://localhost:8588/cspm-remediation/v1/fix?context=code' \
  -H 'Content-Type: application/json' \
  -d '{
    "token": "<scm-token>",
    "platform": "github",
    "organization": "acme",
    "repository": "infra",
    "branch": "main",
    "rule": "CKV_AWS_1",
    "rule_message": "S3 bucket is public",
    "file_path": "terraform/s3.tf",
    "line_no": 10,
    "artifact_sha": "sha256:...",
    "message_type": "start_generate"
  }'
```

---

## BIR (Base Image Remediation)

### `POST /bir-remediation/v1/fix`

**Query:** `mode=generate` only (default)

**Body (`FixRequest`)**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `dockerfile` | string | yes | Full Dockerfile contents |
| `component` | string | yes | Image / package component |
| `version` | string | yes | Current version |
| `purl` | string | yes | Package URL |
| `category` | string | yes | Component category |
| `vulnerabilities` | object[] | yes | **Multiple vulns supported** |
| `message_type` | string | yes | `start_generate` \| `start_apply` \| `followup` |
| `in_dockerfile` | bool | no | default `true` |
| `line_number`, `docker_instruction` | optional | | Location hints |
| `id`, `vulnerability_id`, `team_id`, `org_id`, `scan_id`, `scan_type`, `project_id`, `project_name`, `vulnerability_description`, `context_type`, `started_by`, `session_id`, `user_message`, `user_email` | optional | |

No git/PR apply path.

**Example**

```bash
curl -N -X POST 'http://localhost:8588/bir-remediation/v1/fix?mode=generate' \
  -H 'Content-Type: application/json' \
  -d '{
    "dockerfile": "FROM ubuntu:20.04\n...",
    "component": "ubuntu",
    "version": "20.04",
    "purl": "pkg:oci/ubuntu@20.04",
    "category": "os",
    "vulnerabilities": [
      {"id": "CVE-2024-1", "severity": "HIGH"},
      {"id": "CVE-2024-2", "severity": "MEDIUM"}
    ],
    "message_type": "start_generate"
  }'
```

---

## False-positive detection

Not SSE. Uses async create + poll.

### `POST /trigger`

Creates a run and starts background analysis.

**Body (`TriggerRequest`)**

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `repositoryUrl` | string | yes | **https only**; SSRF checks; optional `FP_ALLOWED_GIT_HOSTS` |
| `branch` | string | yes | |
| `trackID` | string | yes | Unique run id |
| `filePath` | string | yes | S3 `bucket/key` for findings JSON |
| `AWS_ACCESS_KEY_ID` | string | yes | |
| `AWS_SECRET_ACCESS_KEY` | string | yes | |
| `S3_ENDPOINT_URL` | string | yes | |
| `commit` | string | no | Prefer full 40-char SHA |
| `token` | string | no | Git clone token |
| `scan_type` | string | no | default `sast` |

| Status | Meaning |
|--------|---------|
| **201** | Created / started |
| **409** | Duplicate `trackID` |
| **500** | Failed to create |

### `GET /status?trackID=<id>`

| Status | Meaning |
|--------|---------|
| **200** | Completed (includes progress counts) |
| **208** | Pending / in progress |
| **404** | Unknown track |
| **500** | Failed run |

---

## Capability matrix

| API | Generate SSE | Apply / PR | Git clone | DB remediations | Multi-vuln body |
|-----|--------------|------------|-----------|-----------------|-----------------|
| CVE (`/v1/fix`) | Yes | Yes | Yes | If enabled | No |
| CVE (`/v1/fix-bulk`) | Yes | Yes | Yes | If enabled | **Yes** (`cve_ids[]`) |
| SAST | Yes | Yes | Yes | If enabled | No |
| CSPM | Yes | No | Code context | No | N/A |
| BIR | Yes | No | No | If enabled | **Yes** (`vulnerabilities[]`) |
| FP | No (poll) | N/A | Yes | FP tables | N/A |

---

## Auth notes

| Hop | Auth in this service |
|-----|----------------------|
| Caller → remediation API | No API-key middleware (rely on network / gateway) |
| Remediation → Git SCM | Request body `token` |
| Remediation → CSPM MCP | None (HTTP JSON headers only) |
| Remediation → Claude | Process env / Claude CLI credentials |
| FP → S3 | AWS keys in trigger body |
| FP → Git | Optional `token` in trigger body |
