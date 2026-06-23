# Authz Model, Ledger & Attestation Schemas

> Load this when you are **writing or validating `authz/authz-model.yaml`** (Phase 0/1),
> **appending to `authz/authz-ledger.jsonl`**, or **emitting `authz/ATTESTATION.md`** (Phase 7).
> These three files are the spine of the skill: the model is what Phase 0/1 *decides*, the ledger
> is what every phase *records*, and the attestation is what Phase 7 *proves*. Every gate in
> `SKILL.md` §3 keys off the canonical event names defined here. If a file does not match these
> schemas, the corresponding gate is not satisfied — no exceptions, no "close enough".

This is the **authoritative definition**. The build scripts (`build_policy_matrix.py`,
`check_authz_coverage.py`) and the validation rules in §2 below assume exactly the field names and
enums in this document. Do not invent fields; if you need one, add it here first.

---

## 0. The three files at a glance

| File | Written in phase | Owner | Format | Consumed by |
|---|---|---|---|---|
| `authz/authz-model.yaml` | 0 (drafted), 1 (decided) | the skill (with user input) | YAML | `build_policy_matrix.py`, humans |
| `authz/authz-ledger.jsonl` | every phase | scripts + the skill | JSON Lines (append-only) | gate logic, attestation, audit |
| `authz/ATTESTATION.md` | 7 | the skill (ledger-gated) | Markdown | humans, auditors, the user |

**Dependency:** `authz-model.yaml` → drives the matrix → drives the coverage gate → recorded in
the ledger → gates the attestation. Get the model right and everything downstream is well-defined.

---

## 1. `authz-model.yaml` schema

The model is the human-and-machine-readable answer to: *what are we protecting, who are the
actors, how are tenants isolated, and how is access enforced?* It is small on purpose — the
**matrix** holds the per-cell decisions; the model holds the structural facts they derive from.

> **Parser note:** `build_policy_matrix.py` ships a tiny YAML-subset parser (no PyYAML
> dependency). It supports maps, lists (block `- item` and inline `[a, b, c]`), and scalars
> (string/int/float/bool/null), but **not** YAML block scalars (`>` folded or `|` literal). Keep
> multi-line prose fields like `justification` on a **single line** (plain or quoted). Or author
> the model as `authz-model.json` instead, which is parsed with `json.load`.

### 1.1 Top-level shape

```yaml
version: 1                      # int, schema version of THIS file format. Currently 1.
app:                            # human context, not load-bearing for gates
  name: string                  # e.g. "acme-invoicing"
  description: string           # one line
  primary_stack: enum           # express | nest | next | fastapi | django | other
                                #   "other" REQUIRES an adapter note (see §1.7)

tenancy:                        # REQUIRED, non-empty (Phase 0 exit gate)
  strategy: enum                # shared-db-rls | schema-per-tenant | db-per-tenant | custom
  tenant_key: string           # the column/identifier that scopes a tenant, e.g. "org_id"
  context_source: enum          # session | jwt-claim | header-verified | subdomain-verified
                                #   NEVER "request-body" or "query-param" — see §2 rule T3
  context_path: string          # where the value lives, e.g. "session.org_id" or "jwt.org"
  notes: string                 # REQUIRED if strategy == custom

roles:                          # REQUIRED, non-empty (Phase 0 exit gate)
  - name: string                # canonical role id, e.g. "owner", "admin", "member", "viewer"
    description: string
    scope: enum                 # tenant | global    (tenant-admin is NOT a super-admin)
    inherits: [string]          # optional role-hierarchy parents (must reference defined roles)

resources:                      # REQUIRED, non-empty (Phase 0 exit gate)
  - name: string                # canonical resource id, e.g. "invoice"
    owned: bool                 # does an instance belong to a specific subject?
    tenant_scoped: bool         # does an instance belong to a specific tenant?
    owner_field: string         # REQUIRED if owned: true, e.g. "user_id"
    tenant_field: string        # REQUIRED if tenant_scoped: true, e.g. "org_id"
    actions: [enum]             # REQUIRED, non-empty. create | read | update | delete | list | <custom>
    sensitivity: enum           # low | medium | high | critical   (feeds the severity rubric)
    object_level_required: bool # Phase 1 decision: MUST an object-level check exist?
                                #   For owned OR tenant_scoped resources this is true by default.
    sharing: enum               # none | membership | public-read   (membership ⇒ ReBAC predicate)
    notes: string

authz:                          # REQUIRED after Phase 1 (Phase 1 exit gate)
  model: enum                   # rbac | abac | rebac | hybrid
  justification: string         # REQUIRED, prose: WHY this model fits (see rbac-abac-rebac ref)
  enforcement:
    layer: enum                 # middleware | policy-engine | rls | orm-scope | hybrid
    engine: enum                # none | cerbos | opa | oso | permit | spicedb | custom
    central_module: string      # path to the single enforcement entry point, e.g. "src/authz/authorize.ts"
    fail_mode: enum             # fail-closed | fail-open   (MUST be fail-closed — rule E2)

trust_boundaries:               # REQUIRED, non-empty (Phase 0 exit gate)
  - name: string                # e.g. "browser → API", "API → DB", "webhook → handler"
    from: string
    to: string
    crosses_tenant: bool        # does data cross a tenant boundary here? (e.g. support tooling)
    controls: [string]          # what enforces the boundary, e.g. ["jwt-verify", "rls-session-guc"]

assumptions:                    # may be empty; the skill records inferences here AND in the ledger
  - text: string                # e.g. "No super-admin role exists; admin is tenant-scoped."
    confidence: enum            # high | medium | low
    source: enum                # repo | user | inferred

waiver_policy:                  # optional — references authz/waivers.json (see policy-matrix ref)
  allowed: bool                 # may the coverage gate accept waivers at all?
  approver: string              # who must sign a waiver, e.g. "security-lead"
```

### 1.2 The enums, fixed

| Field | Allowed values | Notes |
|---|---|---|
| `tenancy.strategy` | `shared-db-rls`, `schema-per-tenant`, `db-per-tenant`, `custom` | first three are first-class; `custom` REQUIRES `notes` |
| `tenancy.context_source` | `session`, `jwt-claim`, `header-verified`, `subdomain-verified` | all are server-verified; body/query are forbidden (rule T3) |
| `role.scope` | `tenant`, `global` | `global` is a deliberate, rare choice (super-admin) |
| `resource.actions[]` | `create`, `read`, `update`, `delete`, `list`, plus app-specific verbs (`approve`, `export`, …) | `list` and `read` are distinct (collection vs instance) |
| `resource.sensitivity` | `low`, `medium`, `high`, `critical` | drives severity rubric in the BAC catalog |
| `resource.sharing` | `none`, `membership`, `public-read` | `membership` implies a ReBAC predicate in the matrix |
| `authz.model` | `rbac`, `abac`, `rebac`, `hybrid` | `hybrid` REQUIRES `justification` naming the mix |
| `enforcement.layer` | `middleware`, `policy-engine`, `rls`, `orm-scope`, `hybrid` | RLS is the backstop, not the only layer |
| `enforcement.engine` | `none`, `cerbos`, `opa`, `oso`, `permit`, `spicedb`, `custom` | non-`none` ⇒ compose-and-verify (rule C1) |
| `enforcement.fail_mode` | `fail-closed`, `fail-open` | `fail-open` is INVALID and fails validation (rule E2) |

---

## 2. Validation rules (what makes a model VALID)

These mirror the Phase 0 and Phase 1 exit gates in `SKILL.md` §3. A model that breaks any
`MUST`-rule below is **invalid** and the gate does not pass. The skill should run this checklist
before writing `model.recorded` (structural rules) and `model.decided` (the `authz:` block).

### 2.1 Structural rules (Phase 0 — `model.recorded`)

- **S1.** `tenancy`, `roles`, `resources`, and `trust_boundaries` are all present and **non-empty**.
- **S2.** Every `resource` has a non-empty `actions` list. (A resource with no actions is noise.)
- **S3.** If `resource.owned == true`, `owner_field` is set. If `resource.tenant_scoped == true`,
  `tenant_field` is set.
- **S4.** `tenancy.strategy` is one of the four enum values. If `custom`, `notes` is non-empty.
- **S5.** Every `role.inherits[]` entry references a `role.name` defined in the same file
  (no dangling parents, no cycles).
- **S6.** `tenancy.context_source` is one of the four server-verified values.

### 2.2 Decision rules (Phase 1 — `model.decided`)

- **D1.** `authz.model` and `authz.enforcement.layer` are set, and `authz.justification` is
  non-empty prose (not a placeholder, not a single word).
- **D2.** `enforcement.central_module` names a real path the skill will own — copy-paste
  per-handler checks are not a "central module" (rule from SKILL.md §4.12).
- **D3.** For **every** resource where `owned == true` OR `tenant_scoped == true`,
  `object_level_required` is `true`. The skill MUST NOT set it `false` for an owned/tenant
  resource — that is the signature negative behavior the whole skill exists to prevent.
- **D4.** If `enforcement.engine != none`, an `enforcement-layers-and-centralization.md`
  compose-and-verify plan must exist (the engine is delegated to, but probed — rule C1).
- **D5.** `enforcement.fail_mode == fail-closed`. `fail-open` fails validation (rule E2).
- **D6.** If `resource.sharing == membership`, the chosen `authz.model` must support a relationship
  predicate (`rebac` or `hybrid`), or the `justification` must explain the membership encoding.

### 2.3 Hard prohibitions (always — fail validation if violated)

| ID | Rule | Why |
|---|---|---|
| **T3** | `tenancy.context_source` may never be `request-body` / `query-param` / unverified `header` | client-controlled tenant = trivial cross-tenant access (SKILL.md §4.7) |
| **E2** | `enforcement.fail_mode` may never be `fail-open` | a PDP outage must deny, not allow (SKILL.md §4.1, fail-closed) |
| **O1** | `object_level_required` may never be `false` for an owned/tenant-scoped resource | this is IDOR by design (SKILL.md §4.3) |
| **R1** | a `role` with `scope: global` requires an `assumptions` entry justifying the super-admin | super-admin sprawl is a top breach cause |

> When validation fails, the skill **records the failure in the ledger** (event with
> `status: "fail"`) and fixes the model — it does not advance the phase. A failing validation is a
> normal, recorded event, not a silent retry.

---

## 3. The ledger: `authz-ledger.jsonl`

The ledger is the **append-only audit trail of gate decisions**. It is JSON Lines: one JSON
object per line, never pretty-printed, never re-ordered, never edited in place. Scripts and the
skill **append**; nobody rewrites prior lines. The whole point is that the attestation can be
re-derived from the ledger alone.

### 3.1 Line shape

```json
{"ts":"2026-06-23T14:02:11Z","phase":2,"event":"matrix.built","status":"ok","details":{"rows":21,"cells":42,"object_level_cells":18},"confidence":"high"}
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `ts` | string (ISO-8601 UTC, `Z`) | yes | when the event was recorded |
| `phase` | int (0–7) | yes | the lifecycle phase that produced the event |
| `event` | string (canonical, §3.2) | yes | what happened — must be a known event name |
| `status` | enum `ok` / `warn` / `fail` / `info` | yes | gate outcome (`ok` = green/pass; `warn` = advisory; `info` for non-gate records) |
| `details` | object | yes | event-specific payload (may be `{}` but must be present) |
| `confidence` | enum `high` / `medium` / `low` | yes | the skill's confidence in this record |

**Rules:** one object per physical line; UTF-8; no trailing commas; `ts` strictly increasing per
append (clock-monotonic within a run). A malformed line invalidates the ledger — scripts should
refuse to attest if any line fails to parse.

### 3.2 Canonical events and required status

These are the **only** event names the gates recognize. They map 1:1 to `SKILL.md` §6.

| Event | Phase | Emitted by | `status: ok` means | Required `details` keys |
|---|---|---|---|---|
| `model.recorded` | 0 | skill | structural rules S1–S6 hold | `resources`, `roles`, `tenancy_strategy` |
| `model.decided` | 1 | skill | decision rules D1–D6 hold | `authz_model`, `enforcement_layer`, `engine` |
| `matrix.built` | 2 | `build_policy_matrix.py` | every cell explicit, no blanks | `rows`, `cells`, `object_level_cells` |
| `enforcement.applied` | 3 | skill | central module exists, changes mapped to cells | `central_module`, `cells_mapped` |
| `coverage.passed` | 4 | `check_authz_coverage.py` | **0** unwaived uncovered object-level/tenant cells | `covered`, `uncovered`, `waived` |
| `coverage.failed` | 4 | `check_authz_coverage.py` | (status is always `fail`) the gate blocked | `covered`, `uncovered`, `waived` |
| `probes.generated` | 5 | `generate_idor_probes.py` | probe files + manifest written | `probes`, `framework` |
| `redteam.run` | 5 | `run_redteam_suite.sh` | suite executed; findings recorded | `open_holes`, `executed`, `runner` |
| `redteam.green` | 6 | `run_redteam_suite.sh` | **all** probes pass AND each demonstrated a hole first | `all_probes_passed`, `executed` |
| `attested` | 7 | skill | attestation emitted (all preconditions green) | `attestation_path`, `matrix_hash` |

> `coverage.failed` and `redteam.run` with open findings are **normal, expected** entries. They
> are not errors; they are the proof that the loop is doing its job. The skill advances only when
> the *latest* relevant event is the green one.

### 3.3 How gates read the ledger

A gate is satisfied iff the **most recent** record for its event has `status: "ok"` AND no
later record reopens it. Concretely:

- **Phase 4 passes** iff the last `coverage.*` line is `coverage.passed`.
- **Phase 6 passes** iff the last `redteam.*` line is `redteam.green` AND it was preceded by at
  least one `redteam.run` whose `details.findings` was non-empty (the broken-probe guard: a probe
  that never failed first proves nothing — SKILL.md §3, §4.9).
- **Attestation is allowed** iff `model.decided`, `matrix.built`, `coverage.passed`, and
  `redteam.green` are all the current state, in order. Missing or stale ⇒ refuse (SKILL.md §4.10).

### 3.4 Append discipline (do not corrupt the ledger)

- **Append only.** Never edit, reorder, or delete a prior line. A correction is a *new* line.
- **Re-running a phase** appends a fresh event; it does not overwrite. History is the point.
- **No secrets.** `details` must never contain tokens, real PII, credentials, or full record
  bodies (SKILL.md §4.15). Record counts, ids of *test* fixtures, hashes — not payloads.
- **Confidence is honest.** Inferred facts get `medium`/`low`; confirmed facts get `high`.

---

## 4. `ATTESTATION.md` template

The attestation is the Phase 7 deliverable: a single, human-readable, auditor-ready document that
says *what was proven and how*. It is emitted **only** when §3.3 says attestation is allowed. If
the ledger is not fully green, the skill refuses and instead reports what remains.

### 4.1 Required sections

```markdown
# Authorization Attestation — <app.name>

- **Generated:** <ISO-8601 UTC>
- **Skill:** authz-architect v<version>
- **Status:** GREEN  (all gates passed)

## 1. Model summary
- Tenancy: <strategy> (tenant key: <tenant_key>, context: <context_source> @ <context_path>)
- Authz model: <rbac|abac|rebac|hybrid> — <one-line justification>
- Enforcement: <layer> via <engine|in-app> @ <central_module>, fail-mode: fail-closed
- Resources: <N> (<owned>/<tenant-scoped> object-level-required)
- Roles: <list>

## 2. Policy matrix
- Source: authz/policy-matrix.json
- Matrix hash (sha256): <hash>          # ties the attestation to an exact matrix version
- Cells: <total> (<object_level_cells> require object-level/tenant checks, 0 blank)

## 3. Coverage gate (Phase 4)
- Result: PASSED — 0 unwaived uncovered object-level/tenant cells
- Object-level cells audited: <N>
- Waivers: <count> (see §6); each justified and approved
- Report: authz/coverage-report.md

## 4. Adversarial red-team (Phase 5/6)
- Probes: <count> across IDOR / horizontal+vertical priv-esc / cross-tenant / mass-assignment
- Each probe demonstrably FAILED on the unfixed code before remediation (broken-probe guard met)
- Final run: <passed>/<total> passing, 0 open holes
- Results: authz/probes/results.json

## 5. Regression suite
- Location: authz/probes/   (wired into <pytest|jest|vitest> as <name>)
- Re-runnable: `<command to run the suite>`
- Guarantee: a re-introduced IDOR / cross-tenant leak fails this suite.

## 6. Residual waivers & risks
- <each waiver: cell, reason, approver, expiry>  OR  "None."
- <residual risks not covered by first-class scope; manual-adapter notes>  OR  "None."

## 7. Ledger reference
- authz/authz-ledger.jsonl — events: model.decided, matrix.built, coverage.passed, redteam.green, attested
- This attestation is reproducible from the ledger + matrix hash above.
```

### 4.2 Attestation integrity rules

- **The matrix hash is mandatory.** It binds the attestation to one exact `policy-matrix.json`.
  If the matrix changes, the attestation is stale and Phase 7 must re-run. Compute it with
  `sha256` over the canonical (sorted-key) JSON.
- **`Status: GREEN` is earned, never asserted.** If any precondition is missing, the skill writes
  a `Status: BLOCKED` report listing the failing/absent ledger events and the next action — it
  does **not** produce a GREEN attestation (SKILL.md §4.10).
- **Residual risks are disclosed, not hidden.** Waivers and out-of-first-class-scope items go in
  §6 honestly; an attestation that hides a waiver is worse than no attestation.

---

## 5. Worked example — 2-role, 3-resource multi-tenant invoicing app

The scenario: orgs (tenants) contain users; users own invoices; an org has shared `clients`.
Roles are `admin` (tenant-scoped) and `member`. Shared Postgres ⇒ RLS backstop.

### 5.1 `authz-model.yaml` (complete, valid)

```yaml
version: 1
app:
  name: acme-invoicing
  description: Multi-tenant SaaS where orgs invoice their clients.
  primary_stack: fastapi

tenancy:
  strategy: shared-db-rls
  tenant_key: org_id
  context_source: jwt-claim
  context_path: jwt.org
  notes: ""

roles:
  - name: admin
    description: Manages the org and all its members' data.
    scope: tenant
    inherits: [member]
  - name: member
    description: Creates and manages their own invoices.
    scope: tenant
    inherits: []

resources:
  - name: invoice
    owned: true
    tenant_scoped: true
    owner_field: user_id
    tenant_field: org_id
    actions: [create, read, update, delete, list]
    sensitivity: high
    object_level_required: true
    sharing: none
    notes: A member may touch only their own invoices; an admin may touch any in the org.
  - name: client
    owned: false
    tenant_scoped: true
    owner_field: ""
    tenant_field: org_id
    actions: [create, read, update, delete, list]
    sensitivity: medium
    object_level_required: true
    sharing: membership
    notes: Shared across the org; tenant-scoped, not user-owned.
  - name: org
    owned: false
    tenant_scoped: true
    owner_field: ""
    tenant_field: id
    actions: [read, update]
    sensitivity: critical
    object_level_required: true
    sharing: none
    notes: Only an admin of THIS org may update it. Self-tenant only.

authz:
  model: rebac
  justification: Access is driven by relationships to the specific instance (owner of an invoice, admin-of-this-org, member-of-this-org), not just coarse roles, so ReBAC expresses the object-level predicates directly. RBAC alone cannot say 'admin of THIS org'.
  enforcement:
    layer: hybrid
    engine: none
    central_module: app/authz/authorize.py
    fail_mode: fail-closed

trust_boundaries:
  - name: browser-to-api
    from: browser
    to: fastapi
    crosses_tenant: false
    controls: [jwt-verify, derive-org-from-claim]
  - name: api-to-db
    from: fastapi
    to: postgres
    crosses_tenant: false
    controls: [rls-session-guc-app.current_org, set-local-in-txn]
  - name: support-tooling
    from: internal-admin-ui
    to: fastapi
    crosses_tenant: true
    controls: [break-glass-audit-log, scoped-impersonation-token]

assumptions:
  - text: No cross-org super-admin role exists; admin is strictly tenant-scoped.
    confidence: high
    source: repo
  - text: Clients are shared org-wide (any org member may read); inferred from schema FK.
    confidence: medium
    source: inferred

waiver_policy:
  allowed: true
  approver: security-lead
```

This model passes S1–S6 (all required blocks non-empty, owner/tenant fields present, inherits
resolves, server-verified context) and D1–D6 (model+layer+justification set, central module named,
`object_level_required: true` on all three resources, fail-closed, ReBAC supports the membership
sharing on `client`).

### 5.2 The ledger after a full green run

```
{"ts":"2026-06-23T14:00:02Z","phase":0,"event":"model.recorded","status":"ok","details":{"resources":3,"roles":2,"tenancy_strategy":"shared-db-rls"},"confidence":"high"}
{"ts":"2026-06-23T14:01:40Z","phase":1,"event":"model.decided","status":"ok","details":{"authz_model":"rebac","enforcement_layer":"hybrid","engine":"none"},"confidence":"high"}
{"ts":"2026-06-23T14:03:11Z","phase":2,"event":"matrix.built","status":"ok","details":{"rows":12,"cells":24,"object_level_cells":24},"confidence":"high"}
{"ts":"2026-06-23T14:12:55Z","phase":3,"event":"enforcement.applied","status":"ok","details":{"central_module":"app/authz/authorize.py","cells_mapped":24},"confidence":"high"}
{"ts":"2026-06-23T14:15:09Z","phase":4,"event":"coverage.failed","status":"fail","details":{"covered":22,"uncovered":2,"waived":0},"confidence":"high"}
{"ts":"2026-06-23T14:28:31Z","phase":4,"event":"coverage.passed","status":"ok","details":{"covered":24,"uncovered":0,"waived":0},"confidence":"high"}
{"ts":"2026-06-23T14:30:02Z","phase":5,"event":"probes.generated","status":"ok","details":{"probes":28,"framework":"pytest"},"confidence":"high"}
{"ts":"2026-06-23T14:31:18Z","phase":5,"event":"redteam.run","status":"warn","details":{"open_holes":6,"executed":28,"runner":"python-stdlib"},"confidence":"high"}
{"ts":"2026-06-23T14:47:50Z","phase":6,"event":"redteam.green","status":"ok","details":{"all_probes_passed":true,"executed":28},"confidence":"high"}
{"ts":"2026-06-23T14:48:30Z","phase":7,"event":"attested","status":"ok","details":{"attestation_path":"authz/ATTESTATION.md","matrix_hash":"sha256:9f1c…b4"},"confidence":"high"}
```

Note the **expected** red lines: `coverage.failed` at 14:15 (two invoice endpoints lacked the
object-level predicate) and `redteam.run` with six failures at 14:31 (the probes that
demonstrated real holes). These are the proof, not bugs in the process. The gates passed only once
the *latest* line for each event was green, in order — which is exactly what makes the attestation
trustworthy.

### 5.3 The resulting `ATTESTATION.md` (filled §1–§3 excerpt)

```markdown
# Authorization Attestation — acme-invoicing

- **Generated:** 2026-06-23T14:48:30Z
- **Skill:** authz-architect v1.0.0
- **Status:** GREEN  (all gates passed)

## 1. Model summary
- Tenancy: shared-db-rls (tenant key: org_id, context: jwt-claim @ jwt.org)
- Authz model: rebac — relationships to the instance (owner/admin-of-this-org) drive access
- Enforcement: hybrid via in-app @ app/authz/authorize.py + Postgres RLS, fail-mode: fail-closed
- Resources: 3 (invoice owned+tenant; client tenant+membership; org tenant) — all object-level-required
- Roles: admin (tenant), member (tenant)

## 2. Policy matrix
- Source: authz/policy-matrix.json
- Matrix hash (sha256): 9f1c…b4
- Cells: 24 (24 require object-level/tenant checks, 0 blank)

## 3. Coverage gate (Phase 4)
- Result: PASSED — 0 unwaived uncovered object-level/tenant cells
- Object-level cells audited: 24
- Waivers: 0
- Report: authz/coverage-report.md
```

---

## 6. Quick validation checklist (run before each gate)

Before `model.recorded` (Phase 0):

- [ ] `tenancy`, `roles`, `resources`, `trust_boundaries` all present and non-empty (S1)
- [ ] every resource has ≥1 action (S2)
- [ ] owned ⇒ `owner_field`; tenant_scoped ⇒ `tenant_field` (S3)
- [ ] `tenancy.strategy` valid; `custom` ⇒ `notes` (S4)
- [ ] every `inherits` resolves, no cycles (S5)
- [ ] `context_source` is server-verified, never body/query (S6, T3)

Before `model.decided` (Phase 1):

- [ ] `authz.model`, `enforcement.layer`, real `justification` set (D1)
- [ ] `central_module` is a real single path, not copy-paste checks (D2)
- [ ] **`object_level_required: true` on every owned/tenant-scoped resource** (D3, O1) ← signature
- [ ] `engine != none` ⇒ compose-and-verify plan exists (D4, C1)
- [ ] `fail_mode == fail-closed` (D5, E2)
- [ ] membership sharing ⇒ ReBAC/hybrid or justified encoding (D6)

Before `attested` (Phase 7):

- [ ] ledger current state = `model.decided` + `matrix.built` + `coverage.passed` + `redteam.green`
- [ ] at least one prior `redteam.run` had non-empty findings (broken-probe guard, §3.3)
- [ ] matrix hash computed and embedded; residual waivers/risks disclosed in §6
- [ ] if any precondition is missing → emit `Status: BLOCKED`, NOT a GREEN attestation

> If any box is unchecked, the gate is not satisfied. Record the failure in the ledger as a new
> line with `status: "fail"`, fix the cause, and re-run — never hand-wave a gate to green.
