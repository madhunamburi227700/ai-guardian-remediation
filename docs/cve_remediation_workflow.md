# CVE Remediation Workflow

The flow has two distinct phases: **Generate** (interactive, streamed) and **Apply** (mechanical, one-shot). They map to the same endpoint with a `?mode=` query param.

---

## Endpoint

```
POST /cve-remediation/v1/fix?mode=generate   # Phase 1
POST /cve-remediation/v1/fix?mode=apply      # Phase 2
```

**Key request fields:** `cve_id`, `package`, `token` (SCM token), `platform`, `organization`, `repository`, `branch`, `message_type` (`start_generate` | `followup` | `start_apply`)

---

## Phase 1 — Generate Fix (SSE stream)

```
Caller                     API                  Service               Agent (Claude)            Git
  │                          │                      │                       │                    │
  │ POST ?mode=generate       │                      │                       │                    │
  │ message_type=start_generate                      │                       │                    │
  │──────────────────────────►│                      │                       │                    │
  │                          │ CVERemediationService │                       │                    │
  │                          │─────────────────────►│                       │                    │
  │                          │                      │ emit audit: REQUESTED │                    │
  │                          │                      │ emit SSE: debug       │                    │
  │◄──────────────────────────────────────────────── clone_repo()───────────────────────────────►│
  │ data: {"type":"debug"...} │                      │◄────────────── clone success ─────────────│
  │                          │                      │ emit audit: STARTED   │                    │
  │                          │                      │ emit SSE: debug       │                    │
  │                          │                      │ agent.solutionize()──►│                    │
  │                          │                      │     ClaudeSDKClient   │                    │
  │                          │                      │     (cwd=clone_path)  │ reads dependency   │
  │                          │                      │     query: "CVE-X in  │ files, checks OSV  │
  │                          │                      │      package Y"       │ DB via WebSearch/  │
  │                          │                      │                       │ WebFetch, edits    │
  │◄── data: {"type":"content","content":"..."} ─────────────────────────── SSE stream ──────────│
  │     (agent advisory text, streaming)             │                       │                    │
  │◄── data: {"type":"result",...,"session_id":"X"} ─│                       │                    │
  │                          │                      │ save_remediation(DB)  │                    │
  │                          │                      │ calculate_branch_diff │                    │
  │◄── data: {"type":"diff","content":"..."}          │                       │                    │
  │◄── data: {"type":"done"}  │                      │                       │                    │
```

### What Claude does during `solutionize()`

1. Reads dependency manifests from the cloned repo (`Read`, `Bash`, `Glob`, `Grep`)
2. Queries the OSV database via `WebSearch`/`WebFetch` to determine fixed versions, severity, and transitive vs. direct dependency status
3. Presents an **Advisory** to the user — explains the CVE, which packages are affected, and proposes remediation options (always upgrading the *direct* parent dependency, not the transitive one)
4. On user approval (follow-up message), edits the dependency files in-place (`permission_mode=acceptEdits`) — no `Write` tool allowed, only `Edit`-style changes via Bash/Read
5. Explains what changed and why, with a confidence rating

### Multi-turn follow-up

The caller sends subsequent POSTs with `message_type=followup` and the same `session_id` returned in the `result` event. Claude resumes the same session via `resume=session_id`.

### DB status after generate

```
STARTED → FIX_GENERATED   (if diff exists)
STARTED → FIX_PENDING     (if no changes were made)
```

---

## Phase 2 — Apply Fix (SSE stream)

```
Caller                     API                  Service              Git / SCM
  │                          │                      │                    │
  │ POST ?mode=apply          │                      │                    │
  │ message_type=start_apply  │                      │                    │
  │──────────────────────────►│                      │                    │
  │                          │─────────────────────►│                    │
  │                          │                      │ emit SSE: debug     │
  │                          │                      │ create fix branch   │
  │                          │                      │ commit_to_branch()─►│ git checkout -b
  │                          │                      │                     │ git commit
  │                          │                      │                     │ git push
  │                          │                      │ create_pull_request()►│ GitHub/Bitbucket API
  │◄── data: {"type":"debug","data":"PR <url> created"}                   │
  │                          │                      │ emit audit: COMPLETED + PR_RAISED
  │                          │                      │ save_remediation(PR_RAISED, pr_link, fix_branch)
  │                          │                      │ send_approval_notification() (email, optional)
  │                          │                      │ cleanup_repo() (delete clone)
  │◄── data: {"type":"done"}  │                      │                    │
```

**Fix branch naming:** `fix/cve-<CVE_ID>-<package>` (generated by `create_branch_name_for_cve_remediation`)

**DB status after apply:** `PR_RAISED` with `pr_link` and `fix_branch` stored

---

## Bulk Endpoint — `/v1/fix-bulk`

```
POST /cve-remediation/v1/fix-bulk?mode=generate   # Phase 1
POST /cve-remediation/v1/fix-bulk?mode=apply      # Phase 2
```

Same two-phase generate/apply model as `/v1/fix`, but for **N** CVE/GHSA IDs against **one** package, handled in a single agent session. Implemented by `CVEBulkRemediationService`, which subclasses `CVERemediationService` and only overrides `apply_fix`, `_get_cloned_path`, and `_audit_details` — `generate_fix` is inherited unmodified.

**Key request fields:** `cve_ids` (list, not `cve_id`), `package`, `token`, `platform`, `organization`, `repository`, `branch`, `message_type` (`start_generate` | `followup` | `start_apply`)

### Differences from `/v1/fix`

| Aspect | Single (`/v1/fix`) | Bulk (`/v1/fix-bulk`) |
|---|---|---|
| Initial agent query | `"The vulnerability is CVE-X in package Y"` | `"The vulnerability is CVE-A, CVE-B, ... in package Y"` (all `cve_ids` joined) |
| Clone directory | keyed off `cve_id` | keyed off `cve_ids[0]` only (kept short/stable) |
| Audit details | `vulnerability_id` (single) | `vulnerability_ids` (list) |
| PR branch/commit | keyed off `cve_id` | keyed off `cve_ids[0]` |
| PR title | `fix: cve-<cve_id>-<package>` | `fix: cve-remediation-<package>` (not tied to one ID) |
| PR body | `pr_template` (one CVE) | `pr_bulk_template` (all `cve_ids` listed) |

### `message_type` behavior — only affects `mode=generate`

`message_type` is read solely inside `generate_fix` (shared with `/v1/fix`). When `mode=apply`, `apply_fix` never reads `message_type` — it's present in the request body only for schema symmetry and runs the same deterministic commit/PR flow regardless of its value.

| `message_type` | Effect in `generate_fix` |
|---|---|
| `start_generate` | Emits `REMEDIATION_REQUESTED` → clones repo → emits `REMEDIATION_STARTED` → sends the joined-CVE query to a **new** Claude session |
| `followup` | Skips clone/`REQUESTED`/`STARTED` steps → streams `user_message` → **resumes** the existing session via `session_id` |
| `start_apply` | Falls through both checks in `generate_fix` unhandled — this value is meant to pair with `mode=apply`, not `mode=generate` |

### Phase 1 sequence — `mode=generate`, `message_type=start_generate`

```
Caller                     API                  Service (Bulk)         Agent (Claude)            Git
  │                          │                      │                       │                    │
  │ POST ?mode=generate       │                      │                       │                    │
  │ cve_ids=[A,B], message_type=start_generate       │                       │                    │
  │──────────────────────────►│                      │                       │                    │
  │                          │ CVEBulkRemediationService                     │                    │
  │                          │─────────────────────►│                       │                    │
  │                          │                      │ emit audit: REQUESTED │                    │
  │                          │                      │  (vulnerability_ids=[A,B])                  │
  │                          │                      │ emit SSE: debug       │                    │
  │◄──────────────────────────────────────────────── clone_repo()───────────────────────────────►│
  │ data: {"type":"debug"...} │                      │◄────────────── clone success ─────────────│
  │                          │                      │ emit audit: STARTED   │                    │
  │                          │                      │ agent.solutionize()──►│                    │
  │                          │                      │     query: "CVE-A,    │ reads dependency   │
  │                          │                      │      CVE-B in Y"      │ files, checks OSV  │
  │                          │                      │                       │ DB for all IDs,    │
  │                          │                      │                       │ resolves one fix   │
  │◄── data: {"type":"content","content":"..."} ─────────────────────────── SSE stream ──────────│
  │◄── data: {"type":"result",...,"session_id":"X"} │                       │                    │
  │                          │                      │ save_remediation(DB, STARTED)                │
  │                          │                      │ calculate_branch_diff│                    │
  │◄── data: {"type":"diff","content":"..."}          │                       │                    │
  │◄── data: {"type":"done"}  │                      │                       │                    │
```

### Phase 1 sequence — `mode=generate`, `message_type=followup`

```
Caller                     API                  Service (Bulk)          Agent (Claude)
  │ POST ?mode=generate       │                      │                       │
  │ session_id=X, message_type=followup, user_message│                       │
  │──────────────────────────►│                      │                       │
  │                          │─────────────────────►│                       │
  │                          │                      │ (no clone, no REQUESTED/STARTED audit)      │
  │◄── data: {"type":"user","content":"..."} ────────│                       │
  │                          │                      │ agent.solutionize(resume=X, followup)──────►│
  │                          │                      │                       │ resumes SAME session
  │◄── data: {"type":"content","content":"..."} ─────────────────────────── SSE stream ──────────│
  │◄── data: {"type":"result",...,"session_id":"X"} │                       │
  │                          │                      │ calculate_branch_diff → SSE diff (if any)   │
  │◄── data: {"type":"done"}  │                      │                       │
```

### Phase 2 sequence — `mode=apply` (`message_type` ignored)

```
Caller                     API                  Service (Bulk)              Git / SCM
  │                          │                      │                            │
  │ POST ?mode=apply          │                      │                            │
  │ message_type=start_apply (unused)                │                            │
  │──────────────────────────►│                      │                            │
  │                          │─────────────────────►│                            │
  │                          │                      │ emit SSE: debug             │
  │                          │                      │ commit_to_branch(           │
  │                          │                      │   fix/cve-<cve_ids[0]>-<pkg>)──► git commit
  │                          │                      │ create_pull_request(         │
  │                          │                      │   title="fix: cve-remediation-<pkg>",
  │                          │                      │   body=pr_bulk_template(all cve_ids))──► SCM API
  │◄── data: {"type":"debug","data":"PR <url> created"}                          │
  │                          │                      │ emit audit: COMPLETED + PR_RAISED           │
  │                          │                      │ save_remediation(PR_RAISED, pr_link)        │
  │                          │                      │ send_approval_notification()                │
  │                          │                      │ cleanup_repo()               │
  │◄── data: {"type":"done"}  │                      │                            │
```

---

## DB Status Progression

```
(none) → STARTED → FIX_PENDING | FIX_GENERATED → PR_RAISED
```

---

## Agent Tool Permissions (CVE vs SAST)

| Tool | CVE agent | SAST agent |
|------|-----------|------------|
| Read | allowed | allowed |
| Bash | allowed | allowed |
| WebSearch | **allowed** | blocked |
| WebFetch | **allowed** | blocked |
| Write | blocked | blocked |
| Git ops | forbidden by system prompt | forbidden by system prompt |

CVE gets web access so it can look up the OSV database and check patched versions. SAST does not need it since all context is local.

---

## Audit Events Emitted

| Event | When |
|-------|------|
| `REMEDIATION_REQUESTED` | `start_generate` received |
| `REMEDIATION_STARTED` | repo cloned successfully |
| `REMEDIATION_FAILED` | agent error or exception |
| `REMEDIATION_COMPLETED` | PR successfully created |
| `PR_RAISED` | PR URL confirmed |
| `PR_RAISED_FAILED` | PR creation threw an exception |
