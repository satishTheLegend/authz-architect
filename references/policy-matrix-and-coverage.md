# Policy Matrix & Coverage Gate

> **Load this when:** you are in **Phase 2** (author the policy-as-data matrix) or **Phase 4**
> (run the coverage gate). This file defines the *single artifact that drives everything* — the
> matrix is both the contract enforcement is built against (Phase 3) and the yardstick the gate
> measures coverage against (Phase 4). It is the skill's defensible whitespace: no competing tool
> links **matrix → coverage gate → adversarial proof** through one source of truth.
>
> **The one idea:** every `(resource, action, role)` triple is one **cell** with an explicit value
> from a fixed vocabulary. A cell that says "this needs an object-level/tenant check" creates an
> **obligation**. The coverage gate's whole job is to prove that *every* obligation is discharged by
> a real predicate in a real query — or is an explicitly recorded, justified **waiver**. Anything
> else is a hard block.

---

## 1. Why a matrix at all (and why "as data")

Authorization logic that lives only in scattered `if` statements cannot be audited, cannot be
diffed for review, and cannot drive a deterministic gate. The matrix is the cure:

- **Single source of truth.** One file answers "who may do what to which resources, and under what
  scope." Enforcement (Phase 3) and the gate (Phase 4) both derive from it. They never disagree
  because they read the same file.
- **Reviewable as a diff.** A widening of access is a one-line change to a cell value — visible,
  attributable, and reviewable. Compare to spotting a missing `&& owner_id === user.id` buried in a
  500-line handler.
- **Machine-checkable.** Because it is data, `build_policy_matrix.py` can reject blanks and
  ambiguity, and `check_authz_coverage.py` can join it against the route inventory and compute an
  exact, non-negotiable coverage number.
- **Engine-agnostic.** The same matrix is correct whether you enforce with a scoped repository,
  Postgres RLS, Cerbos, OPA, or SpiceDB. The model decides *how a cell is implemented*; the matrix
  decides *what the cell means*. (See `authz-models-rbac-abac-rebac.md` §4.)

> **Non-negotiable:** the matrix is authored *before* enforcement is audited. You cannot gate
> coverage against a contract that does not exist. Phase 2 always precedes Phase 4.

---

## 2. The cell vocabulary (exact — used by every script and probe)

A cell is the intersection of one `(resource, action)` row and one `role` column. Its value MUST be
one of these five tokens. Keep this vocabulary **exact** — `build_policy_matrix.py`,
`check_authz_coverage.py`, and the probe generator all key on these literal strings (see
`CELL_VALUES` in `build_policy_matrix.py`).

| Cell value | Meaning | Object-level obligation? | Tenant obligation? | Bare role-check sufficient? |
|---|---|---|---|---|
| `deny` | This role may never perform this action on this resource. | n/a (must be unreachable) | n/a | Yes — route guard must reject. |
| `allow` | Any subject in this role may perform the action on **any** instance. **Reserved for genuinely global/type-level data** (public catalog, signup). | **No** | No | Yes. |
| `owns` | Only the subject who **owns** the instance (`owner_id = subject.id` or a membership row). | **Yes** | No (single-tenant resource) | **No.** |
| `same-tenant` | Any subject in this role, but only for instances **in the subject's tenant** (`tenant_id = subject.tenant_id`). Typical for tenant-admins. | No | **Yes** | **No.** |
| `owns+same-tenant` | Both: owner **and** same tenant. **The default for owned data in a multi-tenant app.** | **Yes** | **Yes** | **No.** |

> **Conditional / ABAC cells.** Break-glass support access, MFA-gated destructive actions, and
> plan-gated features are NOT a distinct cell token. Author them with their **base** value
> (`owns` / `same-tenant` / `owns+same-tenant` / `deny`) so the object-level and tenant obligations
> are still enforced, then record the server-side condition and its audit requirement as a **waiver**
> in `authz/waivers.json` (§7). Keeping the vocabulary to the five literal tokens above is what lets
> the builder validate every cell deterministically.

**The cardinal rule restated:** a resource flagged `owned` or `tenant_scoped` in `authz-model.yaml`
may **never** carry a bare `allow` cell. The matrix builder rejects this. A bare `allow` on owned
data is IDOR / cross-tenant leak *by construction* (see `authz-models-rbac-abac-rebac.md` §7, the
tenant-admin trap).

**Why no blanks are permitted:** a blank cell is an *undecided* authorization decision. Undecided
means a human will eventually guess, and guesses default to "allow" under deadline pressure.
Deny-by-default requires that every cell be *explicitly* `deny` or an explicit grant. The builder
exits nonzero on any blank.

---

## 3. Matrix file format (JSON canonical + CSV mirror)

`build_policy_matrix.py` emits two synchronized files. **JSON is canonical** (machine source of
truth, hashed into the attestation). **CSV is a human/spreadsheet mirror** — never hand-edited as
the authority.

### 3.1 `authz/policy-matrix.json` (canonical)

`build_policy_matrix.py` emits a **row-per-`(resource, action)`** shape. Each row carries a single
`object_level` boolean (the obligation flag for that resource) and a `cells` map keyed by role whose
values are the vocabulary tokens from §2. The top-level object also echoes `roles`, the `tenancy`
block, and the `enforcement` block from the model, plus a numeric `version`:

```json
{
  "version": 1,
  "roles": ["member", "admin"],
  "rows": [
    {
      "resource": "invoice",
      "action": "read",
      "object_level": true,
      "cells": { "member": "owns+same-tenant", "admin": "same-tenant" }
    },
    {
      "resource": "invoice",
      "action": "delete",
      "object_level": true,
      "cells": { "member": "owns+same-tenant", "admin": "deny" }
    },
    {
      "resource": "catalog",
      "action": "list",
      "object_level": false,
      "cells": { "member": "allow", "admin": "allow" }
    }
  ],
  "tenancy": { "strategy": "shared-db-rls", "context_source": "jwt.tenant_id" },
  "enforcement": {}
}
```

**Row + cell fields:**

| Field | Required | Meaning |
|---|---|---|
| `resource`, `action` | yes | The `(resource, action)` pair identifying the row. |
| `object_level` | yes (derived) | `true` ⟺ the resource is `owned` OR `tenant_scoped` in `authz-model.yaml`. This is the obligation flag the coverage gate keys on (`check_authz_coverage.py` reads `row.object_level`). |
| `cells` | yes | Map of `role → value`; every role in the top-level `roles[]` is present, and every value is one of the five vocabulary tokens (§2). No blanks — the builder exits nonzero on any cell outside the vocabulary. |
| `roles`, `tenancy`, `enforcement` (top level) | yes | `roles[]` is the column order; `tenancy`/`enforcement` are echoed verbatim from the model. |

> `object_level` is **derived** from the resource's `owned` / `tenant_scoped` flags by the builder
> (`object_level = owned or tenant_scoped`); it is written into the file so the gate is a pure data
> join and does not re-derive semantics. Conditional/ABAC access is expressed via the base cell value
> plus a waiver (see §2 and §7), not a distinct cell token.

### 3.2 `authz/policy-matrix.csv` (human mirror)

The CSV header is `resource,action,object_level,<one column per role>` (the builder's `write_csv`),
with `object_level` rendered as lowercase `true`/`false`. One row per `(resource, action)`:

```csv
resource,action,object_level,member,admin
invoice,read,true,owns+same-tenant,same-tenant
invoice,delete,true,owns+same-tenant,deny
catalog,list,false,allow,allow
```

> The CSV is what you put in front of a non-engineer (a founder, a security reviewer, an auditor).
> The grid makes "who can delete invoices" answerable at a glance. The JSON is what the gate reads.

---

## 4. Authoring the matrix (Phase 2 procedure)

1. **Start from the model.** `authz-model.yaml` (see `authz-model-schema.md`) already lists every
   `resource` with `owned` / `tenant_scoped` flags and its `actions`, plus the `roles`. The matrix
   is the full **Cartesian product** `resources × actions × roles` — every cell exists.
2. **Run the builder to scaffold.**
   `python3 scripts/build_policy_matrix.py --model authz/authz-model.yaml`
   It emits the full grid with **blanks** for any cell you have not decided, and **exits nonzero**
   so it cannot be mistaken for a finished matrix.
3. **Fill every cell with the most restrictive correct value.** Walk role by role:
   - Default each cell to `deny`. Only widen with a reason.
   - For an **owned + tenant-scoped** resource, the owner-role cell is almost always
     `owns+same-tenant`; a tenant-admin cell is `same-tenant`; anything cross-tenant is `deny` or a
     base cell value plus a waiver.
   - Reserve `allow` **only** for resources whose `owned` and `tenant_scoped` are both `false`.
4. **Record conditions as waivers, not as a cell token.** Break-glass support access,
   plan-gated features, MFA-required destructive actions — keep the cell's **base** value
   (`owns` / `same-tenant` / `owns+same-tenant` / `deny`) so its obligations still hold, and add a
   waiver entry (§7) carrying the server-side rule and audit requirement.
5. **Re-run the builder to validate + emit.** When every cell is filled and consistent,
   `build_policy_matrix.py` exits 0, writes `policy-matrix.json` + `.csv`, and appends ledger
   `matrix.built`.

### Phase-2 exit gate (deterministic)

`matrix.built` is recorded **only** when `build_policy_matrix.py` exits 0, which requires **all** of:

- [ ] No blank cells — every `(resource, action, role)` has an explicit value.
- [ ] Every value is in the vocabulary `{deny, allow, owns, same-tenant, owns+same-tenant}`.
- [ ] No `owned` or `tenant_scoped` resource has any bare `allow` cell.
- [ ] Conditional access is expressed via a base value + a waiver (§7), not a distinct cell token.
- [ ] Each row's `object_level` flag agrees with the resource's `owned`/`tenant_scoped` flags.
- [ ] JSON and CSV are byte-consistent (same cells, same values).

---

## 5. The coverage model — how the gate joins matrix to reality

The matrix says what *should* be true. The route inventory says what *is* implemented. The gate is
the join between them. **It never decides by assertion — only by data.**

### 5.1 Inputs

| Input | Produced by | Shape |
|---|---|---|
| `authz/policy-matrix.json` | `build_policy_matrix.py` (Phase 2) | rows with a per-row `object_level` obligation flag and a `cells{role:value}` map. |
| `authz/routes-inventory.json` | `enumerate_routes_and_queries.sh` (Phase 4 prep) | a flat array of `query`/`route` records, each with `file`/`line`/`predicates`/`suspect`/`snippet` (predicates **statically detected**). |
| `authz/waivers.json` (optional) | human, recorded | justified exceptions (§7). |

### 5.2 `routes-inventory.json` (the ground truth side)

`enumerate_routes_and_queries.sh` emits a **flat JSON array** (not a `{"routes":[...]}` wrapper) of
records. Each record is either a `route` (an HTTP handler) or a `query` (a DB access site). The
coverage gate consumes the **`query`** records; it maps each one to a matrix resource by substring
match on `file`/`snippet`, then checks `predicates` / `suspect`:

```json
[
  {
    "kind": "query", "stack": "express",
    "file": "routes/invoices.js", "line": 14,
    "predicates": ["owner_id", "tenant_id"],
    "suspect": false,
    "snippet": "db.invoice.findFirst({ where: { id, owner_id: user.id, tenant_id: user.org } })"
  },
  {
    "kind": "query", "stack": "express",
    "file": "routes/invoices.js", "line": 22,
    "predicates": [],
    "suspect": true,
    "snippet": "db.invoice.delete({ where: { id } })"
  },
  {
    "kind": "route", "stack": "express",
    "file": "routes/catalog.js", "line": 3,
    "predicates": [],
    "suspect": false,
    "snippet": "router.get('/catalog', listCatalog)"
  }
]
```

**Record fields (per `enumerate_routes_and_queries.sh`):**

| Field | Meaning |
|---|---|
| `kind` | `"query"` (a DB access site — what the coverage gate joins) or `"route"` (an HTTP handler, advisory). |
| `stack` | detected stack: `express` / `nest` / `next` / `fastapi` / `django`. |
| `file`, `line` | location of the match (the gate maps `file`+`snippet` to a matrix resource by substring). |
| `predicates` | statically detected ownership/tenant predicate tokens (e.g. `owner_id`, `tenant_id`). |
| `suspect` | `true` when a query against an object-level resource has **no** detected predicate. |
| `snippet` | the matched source line (used for resource mapping and the report). |

> `enumerate_routes_and_queries.sh` is a **static** detector (ripgrep patterns per stack). Exit 0
> always — enumeration is advisory, not a gate. It is deliberately conservative: it flags
> `suspect: true` on a `query` that has **no** detected ownership/tenant predicate. False positives
> are expected and are resolved by either (a) the predicate genuinely being present but undetected —
> fix by routing through the centralized scoped repository so detection is reliable, or (b) a
> recorded waiver. False *negatives* (it failed to flag a real hole) are caught by Phase 5 red-team
> probes — the static gate and the dynamic probes are defense in depth, not substitutes.

### 5.3 The join algorithm (what `check_authz_coverage.py` does)

The gate first collects the **object-level resources** from the matrix — every resource that appears
in any row with `object_level == true`. Then, for each `query` record in `routes-inventory.json`:

```
1. Skip records whose kind != "query" (routes are advisory; only queries gate coverage).
2. Map the query to a matrix resource by substring match of each resource name in
   (file + " " + snippet); longest matching resource name wins.
3. has_predicate = (query.predicates is non-empty) AND NOT query.suspect.
4. If has_predicate, OR the mapped resource is NOT an object-level resource:
      → COVERED.
5. Else (a gap): look for a waiver matching {resource?, file?, line?} that carries a "reason":
      → if found:        WAIVED.
6. Else, if the mapped resource IS object-level (or it is unmapped AND query.suspect):
      → UNCOVERED.
   Otherwise → COVERED.
```

> Notes: tenant coverage backed by Postgres RLS (`FORCE ROW LEVEL SECURITY`) is verified separately
> (see `postgres-rls-patterns.md §verification`) and surfaces as a detected predicate. A `deny` cell
> being reachable is caught by the Phase 5 vertical-priv-esc probe, not by this static join.

A cell's resource is **COVERED** when its gating query carries a detected predicate (and is not
`suspect`); **WAIVED** when an unmatched obligation
has a valid waiver; **UNCOVERED** otherwise.

### 5.4 The gate's exit code (the deterministic decision)

> **`check_authz_coverage.py` exit code = the number of UNCOVERED (unwaived) cells.**
> `0` ⟹ the gate **passes** and the ledger gets `coverage.passed`.
> Nonzero ⟹ the gate **fails**, the ledger gets `coverage.failed`, and **the skill must not advance
> past Phase 4.** This is a hard block — never widen the matrix or invent a waiver to make the number
> zero. Fix the enforcement (Phase 3) and re-run.

```
python3 scripts/check_authz_coverage.py \
  --matrix  authz/policy-matrix.json \
  --routes  authz/routes-inventory.json \
  --waivers authz/waivers.json        # optional
echo "exit=$?"   # 0 = pass; N = N uncovered cells
```

---

## 6. Coverage report template (`authz/coverage-report.md`)

`check_authz_coverage.py` emits a human report alongside its exit code (see `write_report`). It opens
with a header block — **Gate verdict** (`PASS`/`BLOCK`), the object-level resources, and the
covered/uncovered/waived counts — followed by three query-level tables: **Uncovered — MUST FIX (gate
blocks)**, **Waived (explicit, reasoned)**, and **Covered**. The report is **per query** (a row maps
to a `file:line` query site, not a per-role cell); when a table is empty it prints `_none_`.

The example below is the actual output for a small invoicing app where one `invoice` delete query is
unprotected, one is waived, and one query carries `owner_id, tenant_id` predicates:

```markdown
# Authz Coverage Report

**Gate verdict:** BLOCK

- Object-level resources: invoice
- Covered queries: 1
- Uncovered (BLOCK): 1
- Waived: 1

## Uncovered — MUST FIX (gate blocks)

| resource | file:line | predicates |
|---|---|---|
| invoice | invoices.js:30 | - |

## Waived (explicit, reasoned)

| resource | file:line | predicates  reason |
|---|---|------|
| invoice | invoices.js:22 | -  audited break-glass cross-tenant support |

## Covered

| resource | file:line | predicates |
|---|---|---|
| invoice | invoices.js:14 | owner_id, tenant_id |
```

> Notes on the exact shape (these are emitted verbatim by `write_report`, do not embellish them):
> the verdict is the literal `PASS` or `BLOCK`; an empty `predicates` list renders as `-`; the
> **Waived** table appends a `reason` column to the same `| resource | file:line | predicates |`
> header (so its header row reads `predicates  reason` and its separator gains one extra `---`).
> There is no `Generated:`/`Matrix:`/`Routes:` line, no per-role columns, no `action`/`cell value`/
> `obligation`/`expires` columns, and no Summary table — the gate keys on per-query records mapped to
> a resource, not on per-role matrix cells.

A passing run is identical but with `**Gate verdict:** PASS`, `Uncovered (BLOCK): 0`, and `_none_`
under the uncovered table. The report is what goes into code review and (when green) into the
attestation. The **Uncovered** section is the actionable work list for Phase 3 remediation.

---

## 7. The waiver mechanism (so the gate is honest, not gamed)

A waiver is the *only* sanctioned way for the gate to pass with an unmatched obligation. It exists so
legitimate exceptions (cross-tenant support, an admin tool with compensating controls, a legacy
endpoint mid-migration) are **visible, justified, attributed, and expiring** — never silently
green. Removing an obligation by lowering the matrix cell to `allow` to dodge the gate is forbidden
(the builder rejects it on owned/tenant resources anyway).

### `authz/waivers.json`

```json
{
  "waivers": [
    {
      "id": "W-001",
      "cell": { "resource": "invoice", "action": "read", "role": "support" },
      "reason": "Tier-2 support cross-tenant read for incident response.",
      "compensating_controls": [
        "server-derived context.break_glass required (never client header)",
        "every access writes an audit row: subject + reason + target + ts",
        "support role cannot delete or export"
      ],
      "approved_by": "security@acme.example",
      "created_at": "2026-06-23",
      "expires_at": "2026-12-31",
      "risk": "medium"
    }
  ]
}
```

**Rules for a valid waiver (the gate rejects waivers that violate these):**

- [ ] References a real cell in the matrix (`resource`, `action`, `role` all exist).
- [ ] Has a non-empty `reason` and at least one `compensating_control`.
- [ ] Has `approved_by` and an `expires_at` in the future. **An expired waiver is treated as
      UNCOVERED** — waivers rot on purpose, forcing periodic re-justification.
- [ ] Is recorded in `authz/waivers.json` and matches the gap by `resource` / `file` / `line`. The
      gate matches a waiver to a gap on those fields and requires a non-empty `reason`
      (`check_authz_coverage.py: waiver_matches`); an un-reasoned waiver never counts.

> A break-glass / cross-tenant support path must **still be probed** in Phase 5 — the probe asserts
> that without the server-side `break_glass` context the access is denied, and that with it the
> access is audited. A waiver suppresses the *coverage* block, never the *adversarial proof*. See
> `redteam-probe-playbook.md` and `authz-models-rbac-abac-rebac.md` §6.

---

## 8. How the matrix drives BOTH enforcement and the gate (the defensible linkage)

This bidirectional flow is the part no competing tool owns. Internalize it.

```
                       authz-model.yaml  (Phase 0/1: resources, roles, tenancy, flags)
                                 │
                                 ▼  build_policy_matrix.py
                       policy-matrix.json   ◄────── THE SINGLE SOURCE OF TRUTH
                          │              │
              drives ─────┘              └───── measures
                 │                                  │
                 ▼  (Phase 3)                       ▼  (Phase 4)
   Enforcement: each cell value tells you      Coverage gate: each row's
   what predicate the handler/query MUST       object_level flag is JOINED against
   carry —                                     routes-inventory.json query
     owns            → owner_id predicate         records' predicates / suspect.
     same-tenant     → tenant_id predicate      An object-level resource whose
     owns+same-tenant→ both                     query has no predicate (suspect)
     deny            → route guard rejects     and no waiver
     allow           → (global, no predicate)  ⟹ UNCOVERED ⟹ gate exit != 0 ⟹ HARD BLOCK.
                 │                                  │
                 └──────────────┬───────────────────┘
                                ▼  (Phase 5/6)
              generate_idor_probes.py reads the SAME matrix:
              every owns / same-tenant / owns+same-tenant cell
              becomes an IDOR / cross-tenant / priv-esc probe that
              must FAIL on unfixed code and go GREEN after the fix.
```

| Matrix cell value | Phase 3 — what enforcement must implement | Phase 4 — what the gate checks | Phase 5 — what probe the matrix generates |
|---|---|---|---|
| `deny` | Route guard rejects this role before the handler. | No reachable handler grants it for this role. | Vertical priv-esc: role attempts the action → expect 403. |
| `allow` | No object/tenant predicate (global data). | No obligation; covered by definition. | (Optional) sanity: action succeeds for the role. |
| `owns` | `owner_id = subject.id` (or membership) in the query. | Ownership predicate detected on the handler. | Horizontal IDOR: user B requests user A's instance → expect 404. |
| `same-tenant` | `tenant_id = subject.tenant_id` in the query / RLS GUC set. | Tenant predicate detected, or RLS forced+verified. | Cross-tenant: tenant-T2 subject hits T1 instance → expect 404/0 rows. |
| `owns+same-tenant` | Both predicates (or membership + tenant). | Both obligations matched. | Both IDOR **and** cross-tenant probes generated. |

> Conditional access (break-glass, MFA, plan-gating) rides on the **base** value above plus a
> waiver: enforce the server-side condition, keep the base predicate, and record the waiver so the
> coverage block is suppressed while the path is still probed in Phase 5.

> **The closed loop:** widen a cell in the matrix and the gate immediately demands a new predicate
> *and* the probe generator immediately writes a new failing probe. Tighten a handler and the gate
> turns that cell green. The matrix is the hub; enforcement, the gate, and the proof are spokes that
> can never drift from it. That linkage — and the ledger that records each transition — is what makes
> the attestation trustworthy. (Ledger events: `matrix.built` → `coverage.passed` → `redteam.green`
> → `attested`; see `authz-model-schema.md`.)

---

## 9. Worked example — small matrix, a routes list, the pass and the fail reports

A complete end-to-end pass through Phase 2 → Phase 4 on a tiny multi-tenant invoicing app.

### 9.1 The model (abbreviated `authz-model.yaml`)

```yaml
roles:
  - member
  - admin
tenancy:
  strategy: shared-db-rls
  context_source: jwt.tenant_id
resources:
  - name: invoice
    owned: true
    tenant_scoped: true
    actions: [read, delete]
  - name: catalog
    owned: false
    tenant_scoped: false
    actions: [list]
```

> The bundled YAML-subset parser supports inline **flow lists** (`[read, delete]`) but **not**
> inline flow maps (`{ ... }`), so list items and the `tenancy` block are written as indented
> block maps above. See `authz-model-schema.md` §1.1 (parser note).

### 9.2 The scaffolded matrix (built by `build_policy_matrix.py`)

The builder emits the row-per-`(resource, action)` shape from §3.1, filling each cell with its
**restrictive default** (`default_cell`): `owns+same-tenant` for an owned+tenant resource,
`same-tenant` for tenant-only, `owns` for owned-only, and `deny` for a global resource. From the
§9.1 model the CSV mirror (`policy-matrix.csv`) — note the `object_level` column the builder always
writes — is:

```csv
resource,action,object_level,member,admin
invoice,read,true,owns+same-tenant,owns+same-tenant
invoice,delete,true,owns+same-tenant,owns+same-tenant
catalog,list,false,deny,deny
```

and the run prints `matrix built: rows=3 roles=2 cells=6 object_level_cells=4`. These are the
deny-by-default starting values; per §4 you then refine cells (e.g. set `admin`'s `invoice/delete`
to `deny`, or widen the global `catalog/list` to `allow`) and re-run with `--in` to preserve those
decisions.

Derived obligations: the `invoice` rows have `object_level: true` (owned + tenant-scoped), so any
query against `invoice` must carry a predicate; `catalog` has `object_level: false` (global, no
obligation). The gate keys on the per-row `object_level` flag, not on per-role cell values.

### 9.3 The routes inventory (Phase 4 prep — the BEFORE state)

`enumerate_routes_and_queries.sh` emits a flat array of `query`/`route` records (§5.2). The gate
joins the **query** records; here the `DELETE` query is `suspect` (no predicate detected):

```json
[
  { "kind":"query", "stack":"express", "file":"invoices.js", "line":14,
    "predicates":["owner_id","tenant_id"], "suspect":false,
    "snippet":"db.invoice.findFirst({ where: { id, owner_id, tenant_id } })" },
  { "kind":"query", "stack":"express", "file":"invoices.js", "line":22,
    "predicates":[], "suspect":true,
    "snippet":"db.invoice.delete({ where: { id } })" },
  { "kind":"query", "stack":"express", "file":"catalog.js", "line":3,
    "predicates":[], "suspect":false,
    "snippet":"db.catalog.findMany({})" }
]
```

### 9.4 First gate run — **FAIL**

The join (the gate iterates query records, maps each to a matrix resource, checks predicate/suspect):

| query | mapped resource | object-level? | predicate detected | result |
|---|---|---|---|---|
| invoices.js:14 (`owner_id, tenant_id`) | invoice | yes | yes | **COVERED** |
| invoices.js:22 (`[]`, suspect) | invoice | yes | no | **UNCOVERED** |
| catalog.js:3 (`[]`) | catalog | no | n/a | **COVERED** |

```
$ python3 scripts/check_authz_coverage.py --matrix authz/policy-matrix.json --routes authz/routes-inventory.json --no-ledger
coverage: covered=2 uncovered=1 waived=0 -> authz/coverage-report.md
GATE BLOCKED: 1 unwaived object-level/tenant gap(s). Phase 4 fails.
$ echo $?
1
```

Ledger gets `coverage.failed`. **Phase 4 hard-blocks.** The skill does **not** generate the
attestation, does **not** advance — it remediates the delete handler (Phase 3) per
`object-level-and-ownership-checks.md` §9, scoping the `DELETE` query to
`owner_id = req.user.id AND tenant_id = req.user.tenantId`.

### 9.5 The routes inventory after remediation (the AFTER state)

The `DELETE` query now scopes by owner + tenant, so it carries predicates and is no longer suspect:

```json
{ "kind":"query", "stack":"express", "file":"invoices.js", "line":22,
  "predicates":["owner_id","tenant_id"], "suspect":false,
  "snippet":"db.invoice.delete({ where: { id, owner_id, tenant_id } })" }
```

### 9.6 Second gate run — **PASS**

```
$ python3 scripts/check_authz_coverage.py --matrix authz/policy-matrix.json --routes authz/routes-inventory.json --no-ledger
coverage: covered=3 uncovered=0 waived=0 -> authz/coverage-report.md
$ echo $?
0
```

Ledger gets `coverage.passed`. Now — and only now — Phase 5 may begin: `generate_idor_probes.py`
reads the same matrix and writes the IDOR probe for `invoice/delete/member` (user B deletes user A's
invoice → expect 404) and the cross-tenant probe for `invoice/read/admin` (admin of T2 reads a T1
invoice → expect 404). Those probes must **fail on the unfixed code** to be valid (see
`redteam-probe-playbook.md`), then go green, then become regression tests. Attestation
(`ATTESTATION.md`) is emitted only after the ledger shows `matrix.built` + `coverage.passed` +
`redteam.green` (see `authz-model-schema.md`).

---

## 10. Common matrix/coverage pitfalls (reject on sight)

| Pitfall | Why it breaks the gate's integrity | Correct move |
|---|---|---|
| Lowering a cell to `allow` to clear an UNCOVERED block | Gaming the gate; reintroduces IDOR/cross-tenant by construction. The builder rejects `allow` on owned/tenant resources, but never try it. | Fix the handler's predicate (Phase 3), then re-run. |
| Adding a waiver with a vague reason / no compensating control | A waiver without controls is just an exception with paperwork — the hole is still open. | Waivers need controls, an approver, and an expiry, and the path must still be probed. |
| Treating a green **static** gate as proof of safety | The static detector has false negatives; a predicate string can be present but wired to attacker-controlled input. | The static gate is necessary, not sufficient — Phase 5 dynamic probes are the proof. |
| Counting RLS as "tenant covered" without verifying it | RLS that is enabled but not `FORCE`d, or bypassed by the table owner/migration role, silently fails open. | Verify `FORCE ROW LEVEL SECURITY` per table (`postgres-rls-patterns.md` §verification) before marking RLS-backed tenant cells covered. |
| A matrix cell with no enforcement point (no route serves it) | Either dead grant or — worse — an unlisted handler the inventory missed. | Investigate; the gate flags it as MISSING ENFORCEMENT (uncovered). |
| Editing `policy-matrix.json` by hand and skipping the builder | Bypasses validation; a row's `object_level` flag can disagree with the resource's model flags; JSON/CSV drift. | Edit the model, re-run `build_policy_matrix.py`, let it validate and re-emit. |
| Forgetting that one HTTP verb can be several logical actions | `PUT /invoice/:id` may be both `update` and (via a `status` field) `approve`; only one is scoped. | Map handlers to *logical* actions in `routes-inventory.json`; the gate checks per action. |

---

## 11. Quick reference

- The **matrix** is the single source of truth: `(resource, action, role) → cell`. JSON canonical,
  CSV mirror. Built and validated by `build_policy_matrix.py`; no blanks, no bare `allow` on owned
  data, exits nonzero otherwise. Ledger: `matrix.built`.
- **Cell vocabulary (exact, five tokens):** `deny | allow | owns | same-tenant | owns+same-tenant`.
  `owns*` ⟹ object-level obligation; `same-tenant`/`owns+same-tenant` ⟹ tenant obligation.
- The **coverage gate** (`check_authz_coverage.py`) joins the matrix's obligations against
  `routes-inventory.json`'s detected predicates. **Exit code = number of uncovered unwaived cells.**
  `0` ⟹ `coverage.passed`; nonzero ⟹ `coverage.failed` and a **hard block** on Phase 4.
- **Waivers** (`waivers.json`) are the only honest way to pass with an unmatched obligation —
  justified, controlled, approved, expiring, and still probed.
- The matrix **drives enforcement** (what predicate each handler needs) **and the gate** (what the
  audit measures) **and the probes** (what to attack) — the linkage no competing tool owns.
- Never widen the matrix or fake a waiver to make the gate pass. Fix the enforcement and re-run.
