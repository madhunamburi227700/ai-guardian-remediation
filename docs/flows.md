# Remediation flows

End-to-end sequences for each capability. Event shapes are detailed in [api.md](api.md).

---

## 1. Shared generate → apply pattern (CVE & SAST)

```text
┌──────────┐   mode=generate          ┌────────────┐   clone / resume   ┌────────────┐
│  Client  │ ───────────────────────► │  Service   │ ─────────────────► │  Git repo  │
└──────────┘   start_generate|followup└─────┬──────┘                    └────────────┘
                                            │
                                            │  stream prompts / tools
                                            ▼
                                      ┌────────────┐
                                      │ Claude     │
                                      │ Agent      │
                                      └─────┬──────┘
                                            │  SSE: content / system / result / diff / done
                                            ▼
                                      ┌──────────┐
                                      │  Client  │  (reviews diff / chat)
                                      └────┬─────┘
                                           │  mode=apply
                                           ▼
                                      ┌────────────┐  branch+commit+push  ┌──────────┐
                                      │  Service   │ ───────────────────► │   SCM    │
                                      └─────┬──────┘  create_pull_request └──────────┘
                                            │
                                            ▼
                                      SSE: debug / done (+ email, DB PR_RAISED)
```

### Generate (`mode=generate`)

| Step | Action |
|------|--------|
| 1 | Validate request; construct domain service |
| 2 | If `message_type=start_generate`: clone (or reuse clone path), optionally mark DB `STARTED` |
| 3 | Run agent (`start_generate` builds domain prompt; `followup` uses `user_message` + `session_id`) |
| 4 | Stream agent events via `EventStreamer` |
| 5 | Compute working-tree diff; emit `diff` if non-empty |
| 6 | Persist conversation; set `FIX_GENERATED` or `FIX_PENDING` when DB enabled |
| 7 | Emit `done` — **clone remains on disk** |

### Apply (`mode=apply`)

| Step | Action |
|------|--------|
| 1 | Reopen the same clone path (identity = repo + finding keys) |
| 2 | Create fix branch (e.g. `fix/{cve}-{package}-{rand}` or SAST equivalent) |
| 3 | Commit all changes and push |
| 4 | Create PR targeting the original branch |
| 5 | Update DB to `PR_RAISED`; optional approval email |
| 6 | Cleanup local clone; emit `done` |

**Important:** Apply does **not** re-run the LLM. The working tree must already contain the approved edits from generate/follow-up.

### Follow-up turns

```text
Client keeps session_id from last "result" event
  → POST again with message_type=followup & user_message
  → Agent resumes Claude session against the same cwd/clone
```

---

## 2. CVE / SCA flow

**Endpoint:** `POST /cve-remediation/v1/fix?mode=generate|apply`

**Identity keys:** `cve_id` + `package` (+ repo / branch / vulnerability_id for clone hash)

```text
start_generate
    → clone repo
    → agent.solutionize(cve_id, package)
    → suggest dependency upgrades (direct preferred over transitive pin)
    → stream advisory + optional file edits
    → emit diff

followup
    → refine plan / adjust versions with user_message

apply
    → PR titled/described with CVE + package
```

**Constraint:** One vulnerability per request (`cve_id: str`, not a list). Multiple CVEs on the same package require separate remediation sessions.

Agent constraints (from prompts): no git operations; prefer upgrading the **direct** dependency that pulls in a vulnerable transitive package.

---

## 3. SAST flow

**Endpoint:** `POST /sast-remediation/v1/fix?mode=generate|apply`

**Identity keys:** `rule`, `file_path`, `line_no` (+ repo / branch)

```text
start_generate
    → clone
    → agent.generate_fix(file, line, rule, rule_message)
    → edit source to fix finding
    → emit diff

apply → process_approval()
    → fix branch + PR + cleanup
```

File paths may be normalized (strip SSD unzip prefixes such as `/tools/scanResult/unzipped-<id>/`).

---

## 4. CSPM flow (generate only)

**Endpoint:** `POST /cspm-remediation/v1/fix?context=cloud|code`  
**Gate:** `CSPM_ENABLED=true` or API returns **403**.

```text
                    ┌─────────────────┐
                    │ CSPM request    │
                    └────────┬────────┘
                             │
              context=code   │   context=cloud
              (or unset)     │
                   ┌─────────┴─────────┐
                   ▼                   ▼
         Clone IaC / source     Skip clone
         Fetch networkmap       Fetch blast-radius
         via MCP (artifact_sha) via MCP (item_id / cloud fields)
                   │                   │
                   └─────────┬─────────┘
                             ▼
                   Claude CSPM agent
                   (code vs cloud prompts)
                             │
                             ▼
                   SSE guidance / edits (no apply/PR)
```

There is **no** `mode=apply` for CSPM. MCP calls are unauthenticated HTTP GETs to `CSPM_MCP_BASE_URL`.

Optional: `CSPM_RAG_ENABLED` enriches agent context from the knowledge base.

---

## 5. BIR flow (generate only)

**Endpoint:** `POST /bir-remediation/v1/fix?mode=generate`

```text
Client sends Dockerfile text + component metadata
  + vulnerabilities: [ { ... }, { ... } ]   ← multi-vuln supported here
        │
        ▼
BIRRemediationService (no git clone)
        │
        ▼
Claude BIR agent analyzes Dockerfile / base image
        │
        ▼
SSE recommendations (no PR apply path)
```

Unlike CVE remediation, BIR accepts **`vulnerabilities: List[dict]`** for a single component/Dockerfile context.

---

## 6. False-positive detection flow

**Endpoints:** `POST /trigger` → `GET /status?trackID=...`

```text
POST /trigger
  │  validate HTTPS repo URL (SSRF guards, optional FP_ALLOWED_GIT_HOSTS)
  │  create fp_analysis row (trackID unique → 409 if duplicate)
  │  return immediately (201) with trackID
  │
  └─► background task
        1. status → in_progress
        2. download findings JSON from S3 (filePath + AWS creds / endpoint)
        3. clone repository (optional token, optional commit)
        4. group findings by file; Claude FP agent per group
        5. write fp_detection rows; update S3 findings (affects / reasoning)
        6. status → completed | failed

GET /status?trackID=
  → pending / in_progress (208)
  → completed (200) with counts
  → failed (500)
  → missing (404)
```

This path is **not** SSE-based; clients poll `/status`.

---

## 7. Database status timelines

### Remediation (CVE / SAST / BIR when `DB_ENABLED`)

```text
STARTED ──► FIX_GENERATED ──► PR_RAISED ──► COMPLETED
              │
              └── FIX_PENDING (no usable diff)
```

Conversation JSON strings from `EventStreamer.all()` are stored on the remediation row after generate.

### False positive

```text
pending → in_progress → completed
                      ↘ failed
```

---

## 8. Cleanup & retention

| Mechanism | Behavior |
|-----------|----------|
| Apply success | Deletes that remediation’s clone |
| Scheduler | Periodically removes old dirs under `clone-tmp/` (~3 days) |
| Abandoned generate | Clone may linger until scheduler or later apply |

For multi-turn UX, clients must call apply (or accept eventual cleanup) before the clone is purged.

---

## 9. Failure modes (summary)

| Symptom | Likely cause |
|---------|----------------|
| 403 on CSPM | `CSPM_ENABLED` false |
| 404 on route | Wrong path / duplicated router prefix (check `main` vs router `prefix`) |
| Empty apply PR | Generate never wrote files / wrong clone identity |
| MCP fetch warnings | MCP unreachable; CSPM continues with reduced context |
| FP 409 | Reused `trackID` |
| Agent auth errors | Missing Anthropic/Claude credentials in environment |
