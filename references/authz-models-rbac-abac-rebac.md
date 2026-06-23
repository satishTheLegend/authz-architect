# Authorization Models — RBAC vs ABAC vs ReBAC

> **Load this when:** you are in Phase 1 (Choose the authorization model) and must pick + justify
> RBAC / ABAC / ReBAC and the enforcement layer, OR whenever you need the canonical
> subject/resource/action/context vocabulary that the policy matrix and every probe key on.
>
> **The single most important takeaway:** the model you pick decides *how you express a policy*,
> but it does **not** by itself decide *where the check runs*. A coarse RBAC role check in
> middleware and a fine-grained `owner_id = subject.id` predicate in the query are **both
> required** the moment a resource has an owner or a tenant. Picking "RBAC" is never a license to
> skip the object-level check. This file exists to stop that exact mistake.

---

## 1. The canonical vocabulary (used by the matrix, the gate, and every probe)

Every authorization decision in this skill is expressed as a function of these five things. The
policy matrix, `check_authz_coverage.py`, and the red-team probes all use this exact vocabulary —
keep it consistent.

| Term | Definition | Trusted source (where it MUST come from) | Never trust |
|---|---|---|---|
| **Subject** (principal) | The authenticated actor making the request — a user, service account, or API key. | The verified session/token *after* signature + expiry validation, server-side. | A `userId`/`sub` in a request body or query param. |
| **Subject attributes** | Facts about the subject: roles, tenant/org id, group memberships, plan tier, MFA state, department. | Derived server-side from the session/token or looked up from the DB by the verified subject id. | A `role`, `org_id`, `isAdmin`, or `tier` field sent by the client. |
| **Resource** | The thing being acted on — an *instance* (`invoice#4192`) or a *type* (`invoice`). | The persisted record loaded under an ownership/tenant predicate. | The shape the client claims it is. |
| **Resource attributes** | Facts about the resource: `owner_id`, `tenant_id`, `status`, `visibility`, `assignee_id`, `parent_org`. | The row as stored in the DB. | Fields echoed back from the request. |
| **Action** | The operation: `read`, `list`, `create`, `update`, `delete`, `share`, `export`, `approve`. | The route/handler mapping; one HTTP verb may map to several logical actions. | — |
| **Context / environment** | Request-time facts not intrinsic to subject or resource: time-of-day, source IP, request risk score, break-glass flag, API vs UI. | The server's view of the request. | Client-asserted context (e.g. a `X-Break-Glass: true` header with no audit). |

**The authorization predicate** is therefore:
`allow(action) ⟺ f(subject, subjectAttrs, resource, resourceAttrs, action, context)` evaluated
**server-side**, **deny-by-default**. RBAC, ABAC, and ReBAC are just three different shapes of
`f`.

---

## 2. The three models in one decision table

| | **RBAC** (Role-Based) | **ABAC** (Attribute-Based) | **ReBAC** (Relationship-Based) |
|---|---|---|---|
| **Core idea** | Permissions attach to *roles*; subjects are assigned roles. | A boolean rule over *attributes* of subject/resource/context. | Access is derived from a *graph of relationships* between subject and resource. |
| **Policy shape** | `role → {resource: [actions]}` | `allow if subject.dept == resource.dept and context.time in hours` | `allow if subject is owner/editor/viewer of resource (possibly transitively)` |
| **Fits when** | Coarse, stable job functions; small fixed set of roles; "what can an *admin* do." | Access depends on *data values* / context: clearance levels, region, plan tier, ownership-by-attribute, time/IP rules. | Per-object sharing, hierarchies, "owner/member/viewer of *this* doc," folders inheriting to files, org→team→project nesting, social graphs. |
| **Fails / strains when** | Role explosion (`editor_us_finance_readonly`), per-object sharing, "only the owner," anything that needs a resource attribute. RBAC alone **cannot** express "user A can edit *their own* invoices but not others'." | Policies sprawl into unauditable boolean soup; hard to answer "who can access X?" (reverse queries); attribute drift; testing combinatorial blowup. | Overkill for flat coarse roles; needs a relationship store / graph engine; "list everything subject can see" can be expensive; relationship data must be kept in sync with the domain. |
| **"Who can access resource X?" (reverse query)** | Easy (enumerate roles). | Hard (must evaluate rules over all subjects). | Easy with a proper engine (graph reverse-expand). |
| **"What can subject S access?" (forward)** | Easy. | Medium. | Easy with an engine; expensive naively. |
| **Enforcement cost** | Cheapest: a role set in the token + a check. **But still needs object-level predicates.** | Medium: a rule evaluator (often a policy engine: OPA/Cerbos). | Highest: a relationship store + check API (SpiceDB/OpenFGA/Oso) OR a careful join/ReBAC-in-SQL. |
| **Audit story** | Strong & simple: "role X grants Y." Regulators love it. | Weaker: must reason over rules + attribute values at a point in time. | Strong *if* the engine logs the relationship path that granted access ("granted via team#eng→project#42 editor"). |
| **Typical home** | Internal admin tooling, coarse SaaS tiers, the *vertical* (function-level) layer. | Regulated/clearance systems, plan-gating, region/time rules, the *attribute* layer on top of RBAC. | Collaboration apps (docs, repos, drives), nested orgs, sharing, the *object-level* layer. |

### How to read this table in practice
Real systems are almost never one model. The common, correct pattern is a **layered hybrid**:

- **RBAC for the vertical/function-level layer** — "can a `viewer` role even reach the `delete`
  action?" (cheap gate, kills vertical privilege escalation).
- **ReBAC or ownership-ABAC for the object-level/horizontal layer** — "may *this* subject act on
  *this* instance?" (`owner_id`/membership predicate, kills IDOR and horizontal priv-esc).
- **ABAC for context/conditions on top** — time windows, IP allowlists, plan tiers, MFA-required
  actions, break-glass.

> **Rule of thumb:** Use the *simplest* model that can express your hardest real policy without
> role explosion or unauditable rule soup. Start RBAC; add an ownership/tenant predicate (this is
> ABAC-lite or ReBAC) the instant a resource is owned; reach for a full ReBAC engine only when you
> have genuine *sharing graphs* or *nested hierarchies*.

---

## 3. Object-level vs route-level — the contract that defines this skill

This is the distinction the whole skill is built to enforce. Internalize it.

| | **Route-level (function-level) check** | **Object-level (instance-level) check** |
|---|---|---|
| **Question answered** | "Can a subject with this role hit this *endpoint/action* at all?" | "May *this specific subject* touch *this specific instance*?" |
| **Vuln it stops** | Vertical privilege escalation, missing-function-level-access-control. | IDOR, horizontal privilege escalation, cross-tenant reads. |
| **Where it lives** | Middleware / guard / route decorator. | The query/read itself (`WHERE owner_id = :subject AND tenant_id = :tenant`) or a per-instance `authorize(subject, action, instance)` call after load-under-predicate. |
| **Typical implementation** | `requireRole('member')` | `SELECT ... WHERE id = :id AND tenant_id = :tenant AND owner_id = :subject` |

**The non-negotiable contract:**

> A resource that has an **owner** or a **tenant** requires **BOTH** a route-level check **AND**
> an object-level check. A route-level role check alone is **NEVER** sufficient for such a
> resource. If you only assert "the user has the `member` role before hitting
> `GET /invoices/:id`," any `member` can read another member's invoice by changing `:id`. That is
> textbook IDOR and the skill must refuse to sign off on it.

Concretely, the matrix cell for an owned resource must be `owns` / `owns+same-tenant` /
`same-tenant`, **not** a bare `allow`. A bare `allow` is only correct for genuinely
type-level/global resources (e.g. "list the public product catalog").

### The "fetch then check" anti-pattern (and why to scope the query instead)
There are two ways to do an object-level check:

1. **Fetch then check** — load by id, then compare `row.owner_id == subject.id`, else 403.
2. **Scope the query** — `WHERE id = :id AND owner_id = :subject` and treat "no row" as 404.

**Prefer scoping the query (option 2).** Fetch-then-check is acceptable only when you genuinely
need the row's attributes to decide (e.g. ReBAC membership lookups), and even then the *secondary*
fetch must itself be authorized. Reasons to scope:

- A scoped query that returns nothing is a clean **404**, which avoids leaking *existence* of
  another tenant's/owner's record (403 confirms "it exists, you just can't have it").
- Fetch-then-check is one forgotten `if` away from a leak, and the forgotten `if` is invisible in
  a diff. A missing predicate in the `WHERE` clause is at least co-located with the data access.
- Timing/error-shape differences between "not found" and "found but forbidden" are themselves an
  enumeration oracle.

See `object-level-and-ownership-checks.md` for the per-stack vulnerable→fixed snippets and the
403-vs-404 decision table.

---

## 4. Worked example — "view invoice" in all three models

One use case, three models, so you can see the *exact predicate each produces for the matrix*.

**Domain:** A multi-tenant invoicing SaaS. `invoice` has `id`, `tenant_id` (the org), `owner_id`
(the user who created it). Roles: `member`, `admin` (tenant-admin), `support` (cross-tenant,
break-glass). Use case: **subject wants to `read` invoice `:id`.**

### 4a. RBAC expression
RBAC alone can only say *which role may perform the read action*. It cannot express "only your
own" — so RBAC must be **combined** with an ownership predicate.

```
# RBAC layer (route-level): may this role reach `read invoice` at all?
member  -> invoice:read = allowed
admin   -> invoice:read = allowed
support -> invoice:read = allowed (break-glass)

# THIS IS NOT ENOUGH. RBAC says nothing about WHICH invoice.
# Object-level predicate still required below.
```
**Matrix cell produced:** `member → invoice → read = owns+same-tenant` (not `allow`!).
The RBAC part fills the "is the action reachable" column; the predicate fills the cell value.

### 4b. ABAC expression (ownership-as-attribute)
ABAC pushes the ownership rule into an attribute predicate evaluated per request:

```
allow read on invoice if
    subject.tenant_id == resource.tenant_id        # tenant isolation
    AND (
        subject.id == resource.owner_id             # owner can read own
        OR subject.role == "admin"                  # tenant-admin reads any in-tenant
        OR (subject.role == "support"               # cross-tenant only with break-glass...
            AND context.break_glass == true)        # ...and it is audited (see §6)
    )
```
**Matrix cell produced:** the cell is `owns+same-tenant` for `member`, `same-tenant` for `admin`,
and a waived/conditional cell for `support` (recorded with its break-glass justification). The
ABAC rule above is the *implementation* of those cells.

### 4c. ReBAC expression (relationship graph)
ReBAC models the same thing as edges in a graph (shown in Zanzibar/OpenFGA-style tuples):

```
# Relationship tuples (the data):
invoice:4192#owner@user:alice
tenant:acme#member@user:alice
tenant:acme#admin@user:bob
invoice:4192#parent@tenant:acme        # invoice belongs to tenant acme

# Schema / userset rewrite (the policy):
relation owner:  user
relation parent: tenant
relation viewer: owner OR parent->admin   # owner, OR an admin of the parent tenant

# Check:
check(user:alice, viewer, invoice:4192) -> true  (via owner edge)
check(user:bob,   viewer, invoice:4192) -> true  (via parent->admin)
check(user:carol, viewer, invoice:4192) -> false (no path)  # carol is in another tenant
```
**Matrix cell produced:** still `owns+same-tenant` for `member` / `same-tenant` for `admin`, but
the *enforcement* is a `check(subject, viewer, invoice:id)` call to the relationship engine
instead of a SQL predicate. The matrix stays engine-agnostic; only the enforcement layer changes.

> **Notice:** all three produce the **same matrix semantics** (`owns+same-tenant`, `same-tenant`).
> The matrix is the source of truth; the model is just *how you implement each cell*. This is why
> the coverage gate works regardless of model — it checks that the *predicate exists*, not which
> engine evaluates it.

---

## 5. Choosing the enforcement layer (decision tree)

The model (RBAC/ABAC/ReBAC) is *what* you express. The **enforcement layer** is *where the check
runs*. Both go into `authz-model.yaml`. Choose deliberately — this choice maps directly to the
coverage gate and the probes.

```
START: does the data path read/write tenant- or owner-scoped rows?
│
├─ NO (truly global/public data) ─────────────────► Route-level RBAC in middleware is enough.
│                                                   Matrix cell = allow/deny by role.
│
└─ YES ─────────────────────────────────────────────────────────────────────────────────────────┐
   │                                                                                              │
   ├─ Is the data in Postgres AND you control the schema?                                         │
   │     └─ YES ──► Make Postgres RLS the BACKSTOP (FORCE ROW LEVEL SECURITY) regardless of       │
   │                what else you add. RLS is default-deny at the engine; nothing reaches a       │
   │                forgotten-filter leak. See postgres-rls-patterns.md.                          │
   │                                                                                              │
   ├─ Is access mostly coarse roles + simple ownership (owner_id / tenant_id)?                    │
   │     └─ YES ──► RBAC route-guard + a scoped repository / ORM global scope that injects the    │
   │                tenant+owner predicate into EVERY query. Centralize so no handler builds       │
   │                raw queries. See enforcement-layers-and-centralization.md.                    │
   │                                                                                              │
   ├─ Do you have genuine SHARING / HIERARCHY (owner→editor→viewer of this object, nested orgs,   │
   │   folders→files, "members of the team that owns the project")?                               │
   │     └─ YES ──► Adopt a ReBAC engine (SpiceDB/OpenFGA/Oso) OR model relationships explicitly  │
   │                in SQL with membership joins. Enforce via check(subject,action,instance).      │
   │                                                                                              │
   ├─ Do you have rich CONDITIONS (clearance/region/time/IP/plan-tier/MFA-required)?              │
   │     └─ YES ──► Adopt a policy engine (OPA-Rego / Cerbos) for the ABAC rules; keep RBAC for   │
   │                the role layer and RLS/scoped-repo for the data layer.                        │
   │                                                                                              │
   └─ DEFAULT for a typical multi-tenant SaaS ─────► Hybrid:                                       │
         (1) RBAC route guard (vertical),                                                          │
         (2) scoped repository / ORM scope injecting tenant+owner predicate (horizontal),         │
         (3) Postgres RLS as the default-deny backstop,                                            │
         (4) optional policy engine only if conditions/sharing exist.                              │
```

**Mapping the choice to later phases:**

| Enforcement layer chosen | Phase 3 (Enforce) means… | Phase 4 (Coverage gate) checks… | Phase 5 (Red-team) probes… |
|---|---|---|---|
| Route RBAC only (global data) | Add `requireRole` guards | every action has a role guard | vertical priv-esc (role downgrade still reaches action) |
| Scoped repo / ORM scope | All reads/writes go through the scoped repo; ban raw model access | every owned/tenant query has a detected tenant/owner predicate | IDOR (id swap), cross-tenant (tenant swap) |
| Postgres RLS | `FORCE RLS` on every tenant table; session GUC set per txn | every tenant table has RLS enabled+forced | cross-tenant SELECT must return 0 rows |
| ReBAC engine | Replace ad-hoc checks with `check()` calls; keep tuples in sync | every object-level cell has a `check()` call site | IDOR, transitive-relationship leaks, stale-tuple access |
| Policy engine (OPA/Cerbos) | Move ABAC rules into the engine; app calls PDP | every conditional cell routes to the PDP; PDP fails closed | attribute tampering, condition bypass, PDP-down fail-open |

> **Trust but verify any external engine.** Composing with Cerbos/OPA/Oso/SpiceDB is encouraged
> (see `enforcement-layers-and-centralization.md`), but the skill still **probes** that the engine
> actually denies — a misconfigured PDP that fails open is worse than no PDP. Never mark a cell
> "covered" because an engine *should* deny; mark it covered when a probe *proves* it denies.

---

## 6. Derived roles, role hierarchies, and the tenant-admin trap

Role hierarchies are where most RBAC systems quietly grow privilege-escalation holes.

### Derived / hierarchical roles
A **derived role** is one computed from a relationship or attribute at request time (e.g. "owner"
derived from `resource.owner_id == subject.id`; "project-admin" derived from team membership).
Derived roles are good — they keep the static role set small — but they must be **derived
server-side from trusted data**, never read from a client claim.

### The tenant-admin trap (the most common hierarchy bug)
> **`admin` of a tenant is NOT a super-admin.** A tenant-admin's elevated powers MUST remain
> scoped to *their own tenant*. The bug: someone implements `admin → invoice:read = allow` (bare
> allow, no tenant predicate), so a tenant-admin of org A can read org B's invoices by id. The
> correct cell is `admin → invoice:read = same-tenant`, never bare `allow`.

Other hierarchy pitfalls to check during Phase 1:

- **Super-admin sprawl.** A global super-admin role bypassing all checks is a single catastrophic
  IDOR if its token is stolen. Gate it behind break-glass + audit, scope it as narrowly as
  possible, and **probe it** (a super-admin endpoint with no second factor is a finding).
- **Implied-permission inflation.** "`admin` inherits everything `member` can do, plus admin
  stuff" silently grants new member permissions to admins forever. Make inheritance explicit in
  the matrix; re-run the gate when roles change.
- **Break-glass / cross-tenant support.** Any cross-tenant access (`support` reading any tenant)
  must be (a) deny-by-default, (b) gated on an explicit server-derived `context.break_glass`,
  (c) **audited** with subject + reason + target, and (d) recorded as a **waiver** in the matrix
  so the coverage gate stays honest rather than silently passing it. See
  `tenant-isolation-strategies.md` for the controlled break-glass pattern.

---

## 7. Anti-patterns (reject these on sight)

These are the recurring failures the skill exists to catch. Each is a hard finding, not a style
nit.

| Anti-pattern | Why it's broken | Correct approach |
|---|---|---|
| **Trusting `role`/`org_id`/`isAdmin` from the request** body, query, or an *unverified* JWT | The client controls it → trivial privilege escalation / cross-tenant access. | Derive every subject attribute from the verified session/token *server-side*, or look it up from the DB by verified subject id. |
| **Route-level role check treated as full authorization** for an owned resource | IDOR: any in-role user reads/edits/deletes another user's instance by id. | Add the object-level predicate (`owner_id`/membership + `tenant_id`) to the *query*. |
| **`isAdmin` boolean sprawl** — dozens of ad-hoc `if (user.isAdmin)` scattered across handlers | Drift: one handler forgets the check; no single source of truth; impossible to audit. | Centralize to one `authorize(subject, action, resource)` and derive from the matrix. |
| **Bare `allow` for an owned/tenant resource** in the matrix | Encodes "anyone with the role, any instance" → IDOR / cross-tenant by construction. | Use `owns` / `same-tenant` / `owns+same-tenant`; reserve bare `allow` for truly global data. |
| **Security by obscurity** — UUIDs/opaque ids "so no one can guess them" used *instead of* a check | Not a control: ids leak via logs, referrers, shares, enumeration. | Opaque ids are fine *in addition to* an ownership check, never *instead of*. |
| **Mass-assignment** — binding the whole request body to the model | User sets `owner_id`/`role`/`tenant_id` and escalates or steals records. | Allowlist bindable fields; never let the client set ownership/tenant/role columns. |
| **Fetch-then-check with leaky 403** | Confirms existence of other tenants'/owners' records → enumeration oracle. | Scope the query; return 404 for not-found-under-predicate (see §3 and the 403/404 table). |
| **Checking authz only on the "main" verb** (read) but not write/delete/share/export | IDOR applies to *every* action, especially destructive ones. | Every action on an owned resource gets the predicate — read, list, update, delete, share, export. |
| **Allow-tests only, no deny-tests** | You prove the happy path works but never prove the *boundary* holds. | The probe suite must include negative tests: user B / tenant B must get 403/404, not 200. |
| **Fail-open on engine error** (PDP down → allow) | An outage becomes a full authz bypass. | Fail **closed**: PDP/relationship-store error ⇒ deny. |

---

## 8. Phase-1 output contract (what this reference feeds into `authz-model.yaml`)

When you finish using this file, Phase 1 must have recorded — in `authz/authz-model.yaml` and the
ledger event `model.decided` — the following, with a written justification:

1. **Chosen model(s)** per concern: the RBAC role layer, plus ABAC/ReBAC for object-level and
   conditions where applicable. State the hybrid explicitly; "RBAC" alone is rarely the full
   answer.
2. **Enforcement layer(s)** from §5's decision tree (route guard, scoped repo/ORM scope, Postgres
   RLS backstop, ReBAC engine, policy engine) — and *which layer enforces the object-level check*.
3. **Per-resource object-level requirement flag.** For every resource: is it owned? tenant-scoped?
   shared? This sets whether its matrix cells may be `allow` or must be `owns`/`same-tenant`/
   `owns+same-tenant`. **A resource flagged owned/tenant-scoped with any bare-`allow` cell is an
   error the matrix builder must reject.**
4. **Role hierarchy & break-glass decisions** from §6, including any cross-tenant/super-admin role
   recorded as an auditable waiver.
5. **A written justification** for the model + layer choice (why not the simpler/more complex
   option), so the attestation and any future auditor can follow the reasoning.

> **Hand-off:** with the model and layer chosen, go to `policy-matrix-and-coverage.md` to author
> the matrix (Phase 2), then `object-level-and-ownership-checks.md` and (if Postgres)
> `postgres-rls-patterns.md` to implement enforcement (Phase 3). The matrix you write here is what
> the coverage gate (Phase 4) and the probes (Phase 5/6) are measured against — keep the cell
> vocabulary (`allow | deny | owns | same-tenant | owns+same-tenant`) exact.
