# Enforcement Layers & Centralization

> **Load this when:** you are in Phase 3 (Enforce consistently) and must decide *where* the
> authorization check actually runs, how to centralize it so no handler can drift, and whether to
> compose with an external policy engine (Cerbos / OPA / Oso / Permit.io / SpiceDB) or an existing
> red-team skill instead of reimplementing one.
>
> **The single most important takeaway:** the policy matrix is *what* is allowed; the enforcement
> layer is *where that decision is computed and applied*. Centralization is the discipline that
> makes the answer to "where is the check?" a single, greppable place — so the coverage gate
> (Phase 4) can mechanically prove every owned/tenant data path goes through it. **Copy-pasted
> per-handler checks are the root cause of broken-access-control drift; one forgotten paste is a
> production IDOR.** This file's job is to make that impossible by construction.

---

## 1. The four enforcement layers (and where each check belongs)

A request to act on an owned/tenant resource passes through up to four places where authorization
*could* be enforced. Each layer answers a different question; the strongest systems use several
because each fails differently.

| Layer | Where it runs | Question it answers | Stops | Fails when… |
|---|---|---|---|---|
| **1. Edge / route guard** (middleware, decorator, route handler) | Before the handler body, in app code | "Can a subject with this role reach this *action* at all?" (vertical / function-level) | Vertical priv-esc, missing-function-level-access-control | The guard is route-level only and the resource is owned → IDOR passes straight through |
| **2. Service / domain layer** (`authorize(subject, action, resource)` gateway) | Inside business logic, after the subject is known, often before/around the data load | "May *this subject* perform *this action* on *this instance*?" (object-level / horizontal) | IDOR, horizontal priv-esc, cross-tenant | A handler bypasses the gateway and calls the model/ORM directly |
| **3. Data-access layer** (scoped repository, ORM global scope, query builder) | Where queries are constructed | "Does every query carry the tenant + owner predicate?" | Forgotten-filter cross-tenant reads, IDOR-by-query | A handler reaches *under* the repository to the raw ORM/SQL |
| **4. Database backstop** (Postgres RLS) | In the engine, on every statement | "Even if app code forgot, does the row belong to this tenant?" | The class of "forgot the filter entirely" — default-deny at the engine | RLS not `FORCE`d; pooled connection leaks the session tenant var; migration runs as table owner |

> **Layering principle (defense in depth, not redundancy theater):** put the *vertical* check at
> layer 1, the *object-level* check at layer 2 **or** push it into layer 3 (scoped repo) so it is
> automatic, and make layer 4 (RLS) the **default-deny backstop** for any code that slips past
> 1–3. The matrix cell value tells you which layers a given (role, resource, action) needs:
> `allow`/`deny` → layer 1 only; `owns` / `same-tenant` / `owns+same-tenant` → layer 1 **plus**
> layer 2 or 3, **plus** layer 4 if the data lives in Postgres.

**Do not enforce the same object-level check in two app layers and call it defense in depth.** Two
hand-written checks are two things to forget and two things to drift. Pick *one* authoritative
object-level layer (the scoped repository is usually best because it is automatic) and let RLS be
the independent backstop at a *different* trust boundary (the DB), not a second copy of the same
app code.

---

## 2. Centralization patterns (ranked, with pros/cons)

These are the concrete shapes the object-level enforcement can take. Ranked roughly from
"hardest to bypass" to "easiest to drift."

| Pattern | What it is | Pros | Cons | Bypass risk |
|---|---|---|---|---|
| **DB-layer RLS** (Postgres) | Engine enforces tenant predicate on every statement | Default-deny; survives forgotten app filters; one place; language-agnostic | Postgres-only; pooling/`SET LOCAL` discipline; owner/superuser bypass; harder for complex object-level (owner vs viewer) | **Lowest** if `FORCE`d and pooling is correct |
| **Scoped repository / data-gateway** | All reads/writes go through a repo that *always* injects `tenant_id`/`owner_id` | Object-level made automatic; one module to audit; works across DBs; testable | Only works if raw model access is *banned* (needs a lint/grep guard); developer can reach under it | **Low** with a forbidden-raw-query lint rule |
| **ORM global scope / default filter** | Framework hook injects a tenant predicate into the base query (Django manager, SQLAlchemy event, Prisma extension) | Transparent; little call-site change | Easy to bypass with `.objects.all()` / raw SQL / `unscoped`; global mutable tenant state is fragile in async | **Medium** — bypass methods exist by design |
| **Central `authorize(subject, action, resource)` gateway** | One function/PEP every handler calls before acting | Single decision point; pairs naturally with a PDP; explicit and auditable | Requires *discipline* — a handler can simply not call it; must be paired with a "no data access without authorize" rule | **Medium-high** — relies on every call site |
| **Policy middleware / route decorators** | Declarative guard per route (`@RequirePermission`) | Visible at the route; good for vertical checks | Route-level by nature; struggles with object-level (the instance isn't loaded yet) | **High for object-level** — this is exactly the route-only trap |
| **Per-handler inline `if` checks** | Hand-written `if (resource.owner_id !== user.id) throw 403` in each handler | None worth keeping | Copy-paste drift; impossible to audit; one omission = IDOR | **Highest** — the thing this skill exists to eliminate |

### The recommended default for a typical multi-tenant SaaS

A **layered hybrid**, in this order of authority:

1. **Route guard** for the vertical/role check (layer 1) — cheap, declarative, kills vertical
   priv-esc.
2. **Scoped repository** as the single object-level + tenant-scoping authority (layer 3) — every
   read/write/delete of an owned/tenant resource goes through it; raw model access is banned by
   lint.
3. **A `authorize()` PEP** only where the decision is richer than "owner + tenant" (sharing,
   conditions) — typically backed by a PDP (§4).
4. **Postgres RLS `FORCE`d** as the independent default-deny backstop (layer 4) — see
   `postgres-rls-patterns.md`.

This gives you *one* app-layer authority for object-level (the repo), *one* DB-layer backstop
(RLS) at a different trust boundary, and a single greppable surface for the coverage gate.

---

## 3. The `authorize()` gateway contract (the policy enforcement point)

When you do centralize on a service-layer gateway (a PEP — Policy Enforcement Point), it MUST
satisfy this contract. The matrix and the probes are written against exactly this shape.

```
authorize(subject, action, resource) -> ALLOW | raise Forbidden

Inputs (all server-derived, never client-supplied):
  subject   : { id, tenant_id, roles[], attrs... }   // from verified session/token (§7 of authz-models ref)
  action    : "read" | "list" | "create" | "update" | "delete" | "share" | "export" | ...
  resource  : the loaded instance OR (type + id) — see "load-under-predicate" below

Behavior:
  - Deny by default. Returns ALLOW only if the matrix cell + predicate evaluate true.
  - Evaluates BOTH the vertical (role→action reachable?) and the object-level
    (owns / same-tenant / owns+same-tenant) parts of the matrix cell.
  - Throws a single typed Forbidden/NotFound — never a silent skip, never a boolean the
    caller can forget to check.
  - On any internal error (PDP unreachable, relationship store down, missing policy) →
    FAIL CLOSED (deny). Never fail open. (§6)
  - Emits a structured decision log: {subject_id, action, resource_type, resource_id,
    decision, reason/path, tenant_id} — NO secrets, NO PII payloads. (Golden rule 15.)
```

### Two correct call shapes — and why "load-under-predicate" is preferred

There are two legitimate ways to wire object-level enforcement through the gateway:

**Shape A — load-under-predicate (preferred for owner/tenant resources).** The data-access layer
does the check *as part of the query*; the gateway/repo never returns a row the subject may not
touch. "No row" → 404.

```python
# FastAPI + SQLAlchemy, via a scoped repository — the predicate IS the authorization
def get_invoice(self, invoice_id: int, subject: Subject) -> Invoice:
    inv = (
        self.session.query(Invoice)
        .filter(
            Invoice.id == invoice_id,
            Invoice.tenant_id == subject.tenant_id,     # tenant scope
            Invoice.owner_id == subject.id,             # object-level ownership
        )
        .one_or_none()
    )
    if inv is None:
        raise NotFound()        # 404, not 403 — do not confirm existence (see authz-models §3)
    return inv
```

**Shape B — load-then-authorize (required for ReBAC / sharing / conditions).** When the decision
depends on the row's attributes or a relationship graph, you must load first, then call the PEP.
The *first* load must itself be at least tenant-scoped so you never pull a foreign-tenant row into
memory.

```python
# Sharing model: owner OR collaborator OR tenant-admin — needs the row + a relationship/PDP check
inv = repo.get_in_tenant(invoice_id, subject.tenant_id)   # tenant-scoped load (never global!)
if inv is None:
    raise NotFound()
authorize(subject, action="read", resource=inv)           # PEP decides owner/collaborator/admin
```

> **Rule:** never `db.query(Invoice).get(id)` with no predicate and then `if inv.owner_id != ...`.
> That is fetch-then-check across the tenant boundary and is one forgotten `if` from a leak. If you
> must load before deciding (Shape B), the load is *tenant-scoped*; only the finer owner/share
> decision is deferred to the PEP.

---

## 4. COMPOSE WITH EXISTING TOOLS — delegate enforcement, retain ownership

This is the skill's winning angle made concrete. Where a vendor PDP or relationship store already
exists, **delegate the policy evaluation to it and do not reimplement it.** `authz-architect`
still owns the four things no engine owns: **the matrix, the coverage gate, the ledger, and the
adversarial proof.** The engine is a pluggable layer-2 enforcement backend.

### 4.1 What each engine is, and what it does NOT give you

| Engine | Model strength | What it gives you | What it does NOT give you (you still own) |
|---|---|---|---|
| **Cerbos** | RBAC + ABAC (PBAC), derived roles, resource policies | A PDP that evaluates `check(principal, resource, action)` against versioned YAML policies; deny-tests vs its compiler | Coverage that *every endpoint* calls it; cross-tenant probing; the matrix→gate linkage |
| **OPA / Rego** | General policy (ABAC, any logic) | A decision engine you query with input JSON; bundles/versioning | The same — OPA answers questions; it does not ensure you *asked* about every data path |
| **Oso / Polar** | RBAC + ReBAC + ABAC, in-process or cloud | A policy library you embed; `authorize()` API | Coverage gate, IDOR probes, ledger attestation |
| **Permit.io** | RBAC/ABAC/ReBAC SaaS over OPA/OPAL | Hosted PDP + UI + sync | Same — proof that your app routes every check through it |
| **SpiceDB / OpenFGA** | ReBAC (Zanzibar) relationship graph | `Check`/`Expand`/`LookupResources` over relationship tuples | That tuples are *in sync* with your domain; that every object-level cell has a call site; cross-tenant proof |

> **The gap nobody owns:** a PDP can *answer* an authorization question flawlessly and your app can
> still be wide open — because a handler never *asked*. The coverage gate exists precisely to prove
> the question is asked at every owned/tenant data path. That is `authz-architect`'s job whether or
> not you adopt an engine.

### 4.2 Mapping: matrix cell → engine policy construct

This is how you translate the single source of truth into each engine. Keep the matrix
engine-agnostic; generate (or hand-map) the engine policy *from* it.

| Matrix cell | Cerbos (resource policy) | OPA / Rego | Oso (Polar) | SpiceDB / OpenFGA |
|---|---|---|---|---|
| `allow` (role→action, global) | `actions: [read]`, `roles: [member]`, `effect: EFFECT_ALLOW` | `allow { input.subject.roles[_] == "member" }` | `allow(_, "read", _: Catalog);` | n/a (no per-object relation) |
| `deny` | omit / explicit `EFFECT_DENY` | no matching rule (default deny) | no matching rule | no tuple |
| `same-tenant` | condition: `request.principal.attr.tenant == request.resource.attr.tenant` | `input.subject.tenant_id == input.resource.tenant_id` | `resource.tenant = actor.tenant` | tenant relation: `resource#parent@tenant`, check via parent |
| `owns` | condition: `request.principal.id == request.resource.attr.owner_id` | `input.subject.id == input.resource.owner_id` | `resource.owner = actor` | `resource#owner@user` tuple; `check(user, owner, resource)` |
| `owns+same-tenant` | both conditions AND-ed | both clauses AND-ed | both rules conjoined | owner relation **and** parent-tenant relation both required |
| ABAC condition (time/IP/tier/MFA) | `condition.match.expr` | `input.context.*` clauses | rule over `actor`/`resource`/`context` | not native — keep ABAC in a PDP, ReBAC in the graph |

Record in `authz-model.yaml` under `enforcement: { layer, engine }` which engine each cell is
delegated to. The matrix cell stays the source of truth; the engine policy is the *implementation*.

### 4.3 TRUST BUT VERIFY — never mark a cell covered because an engine "should" deny

A misconfigured PDP that fails open is **worse** than no PDP, because it manufactures false
confidence. Composing does not lower the proof bar — it *raises* it, because now you must prove the
engine is wired in *and* actually denies.

The verification protocol for any composed engine:

1. **Wire-in coverage.** Every object-level/tenant matrix cell that delegates to the engine must
   have a *detected call site* (`check(...)` / `authorize(...)` / `IsAllowed(...)`) on its data
   path. The coverage gate (Phase 4) treats "delegates to engine but no call site found" exactly
   like a missing predicate → **block**.
2. **Deny-proof via probes.** Phase 5 probes the engine through the real app: user B requests user
   A's resource; the assertion is `403/404`, *not* `200`. A green deny here is the only thing that
   marks the cell covered — never the engine's own unit tests, never the policy compiler passing.
3. **Fail-closed proof.** Probe the engine-down path: with the PDP unreachable (point the app at a
   dead PDP URL on a local/test target), the app must deny, not allow. Record the result.
4. **Tuple-sync proof (ReBAC).** For SpiceDB/OpenFGA, probe a *stale tuple* case: revoke a share in
   the domain but leave the tuple, or vice versa — confirm the app's effective decision matches the
   domain truth. Out-of-sync relationship data is the signature ReBAC bug.

> Ledger discipline: a composed engine does not get a free `coverage.passed`. The gate records
> `coverage.passed` only when call sites are detected for delegated cells, and `redteam.green` only
> when probes prove the engine denies. "We use Cerbos" is not an attestation.

---

## 5. Killing copy-paste drift (the lint/grep guard)

Centralization is only real if reaching *around* the central path is *detectably forbidden*. The
single most effective control is a **forbidden-raw-query rule**: ban direct model/ORM/SQL access
outside the scoped repository, so every data path must go through the place that injects the
tenant/owner predicate.

### Per-stack "ban raw access" patterns

These are the patterns `enumerate_routes_and_queries.sh` flags as *suspects* and that you should
enforce with a lint rule or CI grep. A hit outside the approved repository/data layer is a finding.

| Stack | Forbidden outside the repo (grep/lint target) | Approved path |
|---|---|---|
| **Express / Node** | `db.query(`, `knex('`, `.findByPk(`, `.findOne({ where:` in route files | calls into `repositories/*.ts` that inject `tenant_id`/`owner_id` |
| **NestJS** | `@InjectRepository` used directly in controllers; `this.repo.findOne(` in controllers | a `*.service.ts` / scoped repository that takes `subject` |
| **Next.js route handlers** | `prisma.<model>.findUnique(`/`findFirst(` in `route.ts` without a `where: { tenantId }` | a server-side data module / Prisma extension that injects tenant scope |
| **FastAPI + SQLAlchemy** | `session.query(Model).get(`, `session.get(Model,` in routers; `.filter(Model.id ==` with no tenant clause | a repository class whose every method takes `subject` and filters on `tenant_id`/`owner_id` |
| **Django / DRF** | `Model.objects.all()`, `Model.objects.get(pk=`, `.objects.filter(` without a tenant clause in views | a tenant-scoped manager/queryset (`Model.scoped(request.tenant)`) or `get_queryset` that filters |

### A minimal CI guard (illustrative — adapt the regex per repo)

```bash
# Fail CI if a router/controller reaches the ORM directly instead of the scoped repo.
# Tune the path globs and patterns to the project; record the exact rule in authz-model.yaml.
git grep -nE 'session\.(query|get)\(|\.objects\.(all|get|filter)\(|prisma\.[a-zA-Z]+\.(findUnique|findFirst)\(' \
  -- 'app/routers/*' 'src/controllers/*' 'app/**/route.ts' \
  && { echo "FORBIDDEN: raw model access outside the scoped repository"; exit 1; } \
  || echo "OK: no raw model access in handler layer"
```

> The point is not the exact regex — it is that "did this handler bypass the scoped repo?" becomes
> a *mechanical, CI-enforced* question instead of a code-review hope. Pair this with the coverage
> gate: the lint rule prevents *new* drift; the gate proves *existing* paths are covered.

### Other drift sources to forbid

- **`unscoped` / `.all()` / `BYPASSRLS` escape hatches** used casually. Allowed only in an
  audited, commented, waivered location (background jobs that legitimately span tenants — see §6
  and `tenant-isolation-strategies.md`).
- **New endpoints added without a matrix cell.** A route in `routes-inventory.json` with no
  corresponding matrix entry is an uncovered cell → gate block. The matrix and the routes inventory
  are joined in Phase 4; a route that "appeared" between runs is caught.
- **`isAdmin` boolean sprawl.** Dozens of ad-hoc `if (user.isAdmin)` are N places to drift.
  Replace with one matrix-derived `authorize()`/scoped-repo path.

---

## 6. Fail-closed design (what happens when enforcement is unavailable)

Every centralized enforcement layer has a failure mode. The non-negotiable rule: **failure denies.**

| Failure | Wrong (fail-open) behavior | Correct (fail-closed) behavior |
|---|---|---|
| PDP (Cerbos/OPA/Permit) unreachable / timeout | Skip the check, allow the request | Deny; surface 503 or a typed Forbidden; alert; the request does not touch data |
| Policy bundle missing / fails to load | Default to allow / last-known | Refuse to start serving, or deny all protected actions until policy loads |
| Relationship store (SpiceDB/OpenFGA) down | Treat absence of a tuple as "probably fine" | Absence of an allowing tuple = deny (the model is already deny-by-default — keep it) |
| Scoped repo throws while building the predicate | Fall back to an unscoped query | Propagate the error; never run the unscoped query |
| RLS session var (`app.current_tenant`) not set | Query runs with no tenant context | RLS policy must yield **zero rows** when the GUC is unset (default-deny); never `OR current_setting(...) IS NULL` to "be lenient" |
| Subject/tenant cannot be derived from token | Proceed as anonymous-with-access | Reject as unauthenticated; no data path runs |

> **Probe the fail-closed path (Phase 5).** Fail-open-on-error is invisible until the day the PDP
> hiccups and the whole app silently authorizes everything. A probe that points the app at a dead
> PDP / unset tenant context and asserts *deny* is a first-class red-team case. Record it; a system
> that fails open on error is not attestable.

---

## 7. Background jobs, async, webhooks, and admin tooling

Authorization that only lives on the request path leaks the moment data is touched *off* that
path. These are recurring blind spots; handle each explicitly and record any cross-tenant access as
a waiver.

| Off-request path | The trap | Correct pattern |
|---|---|---|
| **Background / queued jobs** | The job runs with no subject/tenant, so the scoped repo or RLS has no context → either fails open or queries unscoped | Re-establish tenant context inside the job from the *job payload's trusted tenant id* (persisted when the job was enqueued by an authorized request), set the RLS GUC / pass `subject` to the repo; never accept a tenant id from an untrusted job source |
| **Cross-tenant batch jobs** (billing rollups, analytics) | Legitimately span tenants, so they *must* bypass per-tenant scope | Run under an explicit, audited, **waivered** service identity with `BYPASSRLS`/unscoped access confined to that one job; record the waiver in `waivers.json` so the coverage gate stays honest |
| **Webhooks (inbound)** | The external caller asserts which tenant/resource the event is for | Derive the tenant from *your* mapping of the webhook source (e.g. the connected-account id you stored), never from the webhook body; verify the signature first |
| **Admin / internal tooling** | "It's internal, skip authz" | Internal endpoints get the *same* object-level + tenant checks; cross-tenant admin/support access is deny-by-default + break-glass + audit (see `tenant-isolation-strategies.md`) and recorded as a waiver |
| **Server-to-server / service accounts** | A service token treated as omnipotent | Scope the service identity to specific tenants/actions in the matrix; a stolen all-powerful service token is a single catastrophic breach |

> Every one of these is enumerated as a data path and must appear in the coverage analysis. "It's a
> background job" is not an exemption from the gate — it is either covered (re-established context)
> or an explicit, justified waiver.

---

## 8. Decision tree — middleware vs scoped repo vs PDP vs RLS

Use this to record, per resource/data path, *which layer enforces the object-level check* in
`authz-model.yaml`. This maps directly onto the matrix cells and the coverage gate.

```
START: what does this data path touch?
│
├─ Global / public data (no owner, no tenant) ────────────► Route guard (middleware) only.
│     Matrix cell = allow/deny by role. No object-level layer needed.
│
└─ Owned and/or tenant-scoped data ───────────────────────────────────────────────────────────────┐
   │                                                                                               │
   ├─ Is the decision just "owner + same tenant" (no sharing, no conditions)?                      │
   │     └─ YES ──► SCOPED REPOSITORY injects tenant_id + owner_id into every query (layer 3).     │
   │                Ban raw model access via lint (§5). Add RLS backstop if Postgres (layer 4).    │
   │                                                                                               │
   ├─ Is there genuine SHARING / HIERARCHY (owner→editor→viewer, nested orgs, folders→files)?      │
   │     └─ YES ──► ReBAC: SpiceDB/OpenFGA/Oso relationship store + check() at a service-layer     │
   │                PEP (layer 2). Keep a tenant-scoped load before the finer check. Probe stale   │
   │                tuples. Add RLS backstop for the tenant boundary.                              │
   │                                                                                               │
   ├─ Are there rich CONDITIONS (clearance/region/time/IP/plan-tier/MFA-required)?                 │
   │     └─ YES ──► ABAC policy engine (Cerbos/OPA) behind the authorize() PEP (layer 2).          │
   │                Keep RBAC at layer 1 and tenant scope at layer 3/4.                            │
   │                                                                                               │
   ├─ Is the data in Postgres and you control the schema? (orthogonal — answer regardless above)   │
   │     └─ YES ──► Make RLS the FORCE'd default-deny BACKSTOP (layer 4) no matter what else you   │
   │                chose. It catches the one bug app code can't: forgetting the filter entirely.  │
   │                                                                                               │
   └─ DEFAULT for a typical multi-tenant SaaS ──────────────► Layered hybrid:                      │
         (1) route guard (vertical),                                                               │
         (2) scoped repository as the object-level authority (horizontal),                          │
         (3) optional PDP only where sharing/conditions exist,                                      │
         (4) Postgres RLS FORCE'd as the default-deny backstop,                                     │
         + a forbidden-raw-query lint rule so nothing bypasses (2).                                 │
```

### How the chosen layer maps to the gate and the probes

| Object-level layer chosen | Phase 4 coverage gate detects… | Phase 5 probe asserts… |
|---|---|---|
| Scoped repository | every owned/tenant query routes through a repo method carrying the predicate; no raw model access in handlers | id-swap (IDOR) → 404/403; tenant-swap → 404/403 |
| ORM global scope | the scope hook is active and no `unscoped`/`.all()` in handler paths | same, plus a probe that tries the bypass method and confirms it is unreachable from a route |
| `authorize()` PEP + PDP | every delegated cell has a `check()`/`authorize()` call site; PDP fails closed | engine actually denies user B; PDP-down → deny; attribute tampering rejected |
| ReBAC store | every object-level cell has a `check()` call site; tuples sync with domain | id-swap → deny; transitive/stale-tuple access → deny |
| Postgres RLS | every tenant table has RLS `ENABLE`d **and** `FORCE`d; tenant column indexed | cross-tenant `SELECT` returns 0 rows; pooled-connection tenant leak → 0 rows |

---

## 9. Composing with existing red-team skills

The detection half of the loop (z-audit, Claude-BugHunter, idor-testing, or any IDOR/auth-bypass
scanner) may already be present. **Let it find — do not reimplement scanning.** `authz-architect`
contributes the linkage those tools lack: matrix → coverage gate → permanent regression suite,
with results recorded in the ledger.

How to compose:

1. **Run the existing skill/scanner** against the authorized local/test target to surface
   candidate findings (IDOR, role escalation, auth bypass).
2. **Map each finding back to a matrix cell.** A finding is "an object-level/tenant cell whose data
   path failed a deny check." If a finding has no matrix cell, the matrix is incomplete — add the
   cell and re-run the gate.
3. **Convert findings into deterministic probes** under `authz/probes/` (Phase 5/6 shape — see
   `redteam-probe-playbook.md`), each with `expected_fails_on_unfixed: true`, so the hole is proven
   before the fix and the probe becomes a *permanent regression test* after.
4. **Record results in the ledger** (`redteam.run` with findings; `redteam.green` only when the
   converted probes pass). An external scanner's "looks clean" is not `redteam.green` — only your
   committed, fail-first-then-green probes are.

> The division of labor: the scanner is a *finder*; `authz-architect` is the *system of record*. A
> finding that isn't mapped to a cell and frozen as a regression test will recur. The ledger and
> the regression suite are what make "we fixed the IDOR" durable rather than a one-time patch.

---

## 10. Phase-3 output contract (what this reference feeds forward)

When you finish enforcement, the following must be true before Phase 4 can run — record it in
`authz-model.yaml` (`enforcement` block) and the ledger event `enforcement.applied`:

1. **One authoritative object-level layer is chosen per data path** (§8) and named in the model:
   scoped repository, ORM scope, `authorize()` PEP + engine, or RLS — not a scatter of inline
   `if`s.
2. **Raw data access is banned outside that layer**, with a concrete lint/grep rule recorded (§5)
   so new drift fails CI.
3. **Every owned/tenant matrix cell maps to a real enforcement call site** (a repo method, a
   `check()`/`authorize()` call, or an RLS-covered table) — this is exactly what the coverage gate
   will join against `routes-inventory.json` in Phase 4. "Delegates to engine" requires a *detected
   call site*, not a promise.
4. **Fail-closed is implemented and probeable** (§6): PDP-down, policy-missing, unset-tenant-GUC,
   and predicate-build-error all deny.
5. **Off-request paths are accounted for** (§7): jobs re-establish context; cross-tenant
   jobs/admin/support access is an explicit waiver in `waivers.json`, not a silent bypass.
6. **Composed engines are recorded** (§4) with the matrix-cell→construct mapping, and flagged for
   trust-but-verify probing in Phase 5.

> **Hand-off:** with enforcement centralized and bannable bypasses closed, go to
> `policy-matrix-and-coverage.md` to run the coverage gate (Phase 4 — `check_authz_coverage.py`),
> then `redteam-probe-playbook.md` to prove it (Phase 5/6). If you delegated to a PDP or ReBAC
> store, the trust-but-verify probes from §4.3 are mandatory — the gate does not grant
> `coverage.passed` to an engine on faith, and attestation requires the probes to prove the engine
> actually denies.
