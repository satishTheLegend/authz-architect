# IDOR & Broken Access Control — The Vulnerability Catalog (OWASP A01)

> **Load this when:** you need to know *exactly which holes you are closing* — the canonical
> sub-classes of broken access control, what each looks like in the wild, the root cause, the fix,
> and the **shape of the probe that proves it**. This is the reference that ties the vuln you find
> to a matrix cell (Phase 2), a probe generator (Phase 5), and a permanent regression test
> (Phase 6).
>
> **The single most important takeaway:** Broken access control is OWASP **A01 — the #1 web
> vulnerability** — and almost every instance in this catalog has the *same root cause*: the
> handler **authenticated the subject but never authorized the subject against the specific
> resource instance**. "I know who you are" is not "you may touch this row." Every fix in this
> file is some form of *attaching an ownership/tenant predicate to the data access and proving it
> with a deny-test.*

This catalog uses the skill's exact vocabulary throughout: **subject / resource / action /
context** (see `authz-models-rbac-abac-rebac.md` §1) and the matrix cell values
`allow | deny | owns | same-tenant | owns+same-tenant` (see `policy-matrix-and-coverage.md`).

---

## 1. The master map — vuln class → matrix cell → probe → regression test

This table is the spine of the catalog and the linkage that makes the skill defensible. Every row
connects a vulnerability class to the artifact that detects and prevents it. Read the per-class
detail in §3, then come back here to wire it into the loop.

| # | Vuln class (OWASP A01 sub-class) | Axis | Matrix cell that *prevents* it | Probe generator emits | Becomes regression test |
|---|---|---|---|---|---|
| 1 | **IDOR — read** (horizontal object access) | Horizontal | `owns` / `owns+same-tenant` | id-swap: user B requests user A's instance id, expect 403/404 not 200 | `test_idor_read_<resource>` |
| 2 | **IDOR — write/update** | Horizontal | `owns` / `owns+same-tenant` | id-swap on `PUT/PATCH`, expect deny + row unchanged | `test_idor_write_<resource>` |
| 3 | **IDOR — delete** | Horizontal | `owns` / `owns+same-tenant` | id-swap on `DELETE`, expect deny + row still exists | `test_idor_delete_<resource>` |
| 4 | **Horizontal privilege escalation** | Horizontal | `owns` (peer, same role) | same-role peer accesses peer's instance, expect deny | `test_horiz_privesc_<resource>` |
| 5 | **Vertical privilege escalation** | Vertical | `deny` for lower role / `allow` only for higher | lower-role subject invokes higher-role action, expect 403 | `test_vert_privesc_<action>` |
| 6 | **Missing function-level access control** | Vertical | `deny` for roles without the action | unauth/low-role hits admin/internal route directly, expect 401/403 | `test_function_level_<route>` |
| 7 | **Missing tenant filter / cross-tenant read** | Tenant | `same-tenant` / `owns+same-tenant` + RLS backstop | tenant-swap: tenant B requests tenant A's id, expect 0 rows / 404 | `test_cross_tenant_<resource>` |
| 8 | **Mass-assignment / over-posting** | Horizontal+Vertical | field allowlist (enforcement, not a cell) | POST/PATCH body sets `owner_id`/`tenant_id`/`role`, expect ignored or 400 | `test_mass_assign_<resource>` |
| 9 | **Forced browsing / unprotected static or "hidden" route** | Vertical | `deny` by default; route must be in inventory | request undisclosed path / next sequential id directly | `test_forced_browse_<route>` |
| 10 | **Insecure direct reference via metadata / CORS / referer** | Cross-origin | n/a (config) — never a control substitute | cross-origin credentialed read; reflected `Origin` | `test_cors_credentialed_<route>` |
| 11 | **JWT / session-claim tampering** | All | claims derived server-side, never trusted | forge/alter `role`/`tenant_id`/`sub` claim, expect rejected | `test_claim_tamper_<claim>` |
| 12 | **State-changing GET / CSRF-able mutation** | Vertical | mutating actions are non-GET + protected | cross-site GET that mutates, expect no effect | `test_state_changing_get_<route>` |

> **How to use this in the loop:** when `enumerate_routes_and_queries.sh` flags a suspect handler,
> classify it against this table, set the correct matrix cell (column 5), let
> `generate_idor_probes.py` emit the probe (column 6), and after remediation commit it under
> `authz/probes/` as the named regression test (column 7). The coverage gate
> (`check_authz_coverage.py`) blocks until every object-level/tenant cell has a detected predicate;
> the red-team gate (`run_redteam_suite.sh`) blocks until every probe is green.

---

## 2. The two axes of broken access control

Every class in §3 lives on one (or both) of two axes. Knowing the axis tells you which check
stops it.

| Axis | Question the attacker asks | What stops it | Primary matrix cell |
|---|---|---|---|
| **Horizontal** | "Can I, a legitimate user, reach a *peer's* instance of the same type?" | **Object-level ownership predicate** in the query (`owner_id`/membership). | `owns`, `owns+same-tenant` |
| **Vertical** | "Can I, a low-privilege user, reach a *higher-privilege* action?" | **Route/function-level role check** (RBAC guard). | `deny` (for the lower role) |
| **Tenant** (a special horizontal axis) | "Can I, in tenant A, reach tenant B's data?" | **Tenant predicate** in the query + **Postgres RLS backstop**. | `same-tenant`, `owns+same-tenant` |

> A resource that is owned *and* tenant-scoped needs **all three**: a role guard (vertical), an
> ownership predicate (horizontal), and a tenant predicate (tenant). The matrix cell
> `owns+same-tenant` plus a route guard encodes exactly that. A bare `allow` on such a resource is
> a vulnerability by construction.

---

## 3. The catalog (definition · attack · root cause · fix · probe shape)

### 3.1 IDOR — Insecure Direct Object Reference (read / write / delete)

**Definition.** The handler exposes a direct reference to an internal object (a DB id, filename,
key) and acts on it using the client-supplied reference **without verifying the subject is allowed
that specific instance**. This is the archetypal A01 bug and covers reads, writes, and deletes
alike.

**Canonical attack.** Alice (logged in) calls `GET /invoices/4192` and sees her own invoice. She
changes the id to `4193` and reads Bob's invoice. The same swap on `PUT /invoices/4193` overwrites
Bob's data; on `DELETE /invoices/4193` destroys it.

**Root cause.** Authenticated-but-not-authorized: the query is `WHERE id = :id` with **no ownership
or tenant predicate**, so authentication (who) is mistaken for authorization (what they may touch).

**Fix.** Scope the data access to the subject in the query itself:
```sql
-- VULNERABLE
SELECT * FROM invoices WHERE id = :id;
-- FIXED (read): no row ⇒ 404 (do not leak existence)
SELECT * FROM invoices WHERE id = :id AND tenant_id = :tenant AND owner_id = :subject;
-- FIXED (write/delete): the predicate is in the WHERE of the UPDATE/DELETE, and you assert
-- rows-affected == 1, else 404 — never UPDATE-by-id then check.
UPDATE invoices SET ... WHERE id = :id AND tenant_id = :tenant AND owner_id = :subject;
```
Prefer **scope-the-query** over **fetch-then-check** (see `authz-models-rbac-abac-rebac.md` §3 and
the 403-vs-404 table in `object-level-and-ownership-checks.md`). IDOR applies to **read, list,
update, delete, share, and export** — never protect only the "main" verb.

**Matrix cell.** `owns` (single-tenant) or `owns+same-tenant` (multi-tenant). Never bare `allow`.

**Probe shape (must fail on unfixed code).** Two users in the same tenant; user A creates the
instance; user B requests it by id.
```
GIVEN user_a creates invoice -> id=X
WHEN  user_b GET /invoices/X
THEN  status in (403, 404)          # 200 = IDOR present (probe correctly fails pre-fix)
AND   response body does NOT contain user_a's data
# repeat for PUT (assert row unchanged) and DELETE (assert row still exists)
```

---

### 3.2 Horizontal privilege escalation

**Definition.** A subject acquires the privileges of *another subject at the same privilege level*
— a peer. IDOR is the most common mechanism, but horizontal escalation also covers acting *as*
another user (impersonation via a `user_id` parameter) without ownership of the action.

**Canonical attack.** `POST /api/users/{id}/api-keys` lets any authenticated user mint an API key
for any `{id}` because the handler never checks `{id} == subject.id`. Or `GET /messages?user_id=99`
returns user 99's inbox to anyone who sets the param.

**Root cause.** A user-controlled identifier (`{id}`, `?user_id=`, a `userId` in the body) is
trusted to select the subject's *own* scope instead of being **ignored in favor of the
server-derived subject id**.

**Fix.** Never let the client choose *whose* data a "my" endpoint returns. Derive the subject
server-side and ignore client-supplied subject identifiers entirely:
```python
# VULNERABLE
user_id = request.args["user_id"]
return inbox_for(user_id)
# FIXED — the client cannot choose the subject
return inbox_for(current_subject.id)   # server-derived from verified session
```
For genuine "act on behalf of" features, that capability is itself an action requiring its own
authorization (delegation), not an implicit side effect of a parameter.

**Matrix cell.** `owns`. The peer relationship is exactly what `owns` encodes.

**Probe shape.** Two peers, same role, same tenant; each acts on the other's id and on
`?user_id=<peer>`; expect deny.

---

### 3.3 Vertical privilege escalation

**Definition.** A lower-privilege subject performs an action reserved for a higher-privilege role
— a `member` reaching an `admin`-only operation.

**Canonical attack.** `member` calls `POST /admin/users/{id}/promote` and the route has a UI that
hides the button but **no server-side role check**, so the request succeeds. Or a `member` sets
`role: "admin"` in their own profile update (this overlaps mass-assignment, §3.8).

**Root cause.** Client-side-only enforcement (hidden buttons, disabled fields) mistaken for a
control, or a missing role guard on the route, or trusting a client-sent `role`.

**Fix.** Enforce the role on the server at the function/route layer (vertical), independent of any
object-level check. The matrix's vertical column governs reachability:
```ts
// route guard derived from the matrix's vertical layer
router.post("/admin/users/:id/promote", requireRole("admin"), handler);
```
Roles come from the **verified session/token, derived server-side** — never from a client claim
(see §3.11).

**Matrix cell.** `deny` for every role below the threshold; `allow`/`same-tenant` only for the
authorized higher role (a tenant-admin promoting within their tenant is `same-tenant`, **not** a
super-admin `allow` — see `authz-models-rbac-abac-rebac.md` §6, the tenant-admin trap).

**Probe shape.** Low-role subject invokes the high-role action directly (bypassing the UI); expect
403.

---

### 3.4 Missing function-level access control

**Definition.** An entire route/handler/function lacks an authorization check, so anyone who can
*name* the endpoint can invoke it. The "function level" is the action/route, not the instance.

**Canonical attack.** `GET /api/internal/export-all` or `/api/v1/admin/metrics` is reachable by an
unauthenticated request or any logged-in user because it was assumed "internal" and never guarded.
Often the gap is on a *secondary* verb: `GET /reports/{id}` is guarded but `GET /reports/{id}/raw`
or `POST /reports/{id}/rerun` is not.

**Root cause.** Authorization applied per-handler by hand → drift; one route forgets the guard. No
single source of truth; "internal" or "admin" routes assumed safe by network position.

**Fix.** Centralize enforcement so a route cannot exist *without* a matrix-derived decision (see
`enforcement-layers-and-centralization.md`). Every route in `routes-inventory.json` must map to a
matrix cell; an unmapped route is a coverage-gate failure. "Internal/admin without a check" is only
allowed with an explicit, recorded **waiver** — never silently.

**Matrix cell.** `deny` for all roles that should not reach it; the route must appear in the
inventory and matrix at all.

**Probe shape.** Unauthenticated and lowest-role requests hit the route directly; expect 401/403.
Forced-browsing variant in §3.9.

---

### 3.5 Missing tenant filter / cross-tenant read (the SaaS killer)

**Definition.** In a multi-tenant system, a query reads or writes rows **without a tenant
predicate**, so tenant B's data is returned to tenant A. This is the most damaging class for SaaS
and the one users fear most.

**Canonical attack.** `GET /projects` runs `SELECT * FROM projects WHERE owner_id = :subject` but
omits `tenant_id`, so a user who belongs to two orgs (or whose `owner_id` collides across a shared
key space) sees the wrong tenant's rows. More commonly: a list/report/aggregate endpoint, a
search, or a background job forgets the tenant filter entirely and dumps every tenant's rows.

**Root cause.** The "forgot the tenant filter" failure mode — a single missing `AND tenant_id =`
in one of dozens of queries. It is invisible in a diff and grows back with every new query. ORM
scopes help but can be bypassed by a raw query; this is why **Postgres RLS is the backstop**.

**Fix (defense in depth — all three):**
1. **Tenant predicate in every tenant-scoped query**, derived from the verified subject's tenant,
   never from the request body/query.
2. **A scoped repository / ORM global scope** so handlers cannot build raw tenant-blind queries.
3. **Postgres `FORCE ROW LEVEL SECURITY`** keyed on a per-transaction session GUC
   (`app.current_tenant`) as the engine-level default-deny backstop — so even a forgotten filter
   returns zero rows. See `tenant-isolation-strategies.md` and `postgres-rls-patterns.md`.

**Matrix cell.** `same-tenant` (shared resource within tenant) or `owns+same-tenant` (owned within
tenant). Every tenant-scoped resource's cells carry the tenant predicate.

**Probe shape (the cross-tenant probe).** Two tenants, one user each; tenant A creates a resource;
the tenant-B user requests it by id, and separately lists/searches.
```
GIVEN tenant_a user creates project -> id=P
WHEN  tenant_b user GET /projects/P        THEN status in (403,404), no leak
WHEN  tenant_b user GET /projects (list)   THEN P NOT in results
WHEN  tenant_b user GET /search?q=<P name> THEN P NOT in results
# RLS verification (DB-level proof): connect with app.current_tenant = tenant_b,
#   SELECT * FROM projects WHERE id = P  -> 0 rows (RLS blocks it)
```

---

### 3.6 Mass-assignment / over-posting

**Definition.** The handler binds the entire request body to a model/entity, letting the client set
fields it should never control — `owner_id`, `tenant_id`, `role`, `is_admin`, `account_balance`,
`verified`.

**Canonical attack.** `PATCH /users/me` with body `{"role": "admin"}` or `{"tenant_id": "<victim>"}`;
the ORM `update(**body)` writes it, escalating the user or moving a record into another tenant.

**Root cause.** Convenience binding — `Model(**request.json)`, `user.update(req.body)`,
`Object.assign(model, body)` — with no field allowlist.

**Fix.** Allowlist bindable fields explicitly; never bind ownership/tenant/role/system columns from
the client. Use a strict DTO/serializer that lists *only* user-editable fields:
```python
# VULNERABLE
user.update(**request.json)
# FIXED — allowlist; ownership/tenant/role are server-controlled
ALLOWED = {"display_name", "email", "timezone"}
user.update(**{k: v for k, v in request.json.items() if k in ALLOWED})
```
This intersects both axes: setting `role` is vertical escalation; setting `tenant_id`/`owner_id` is
horizontal/cross-tenant.

**Matrix cell.** Not a cell value — it is an **enforcement requirement** (field allowlist) recorded
against write actions. Mark the resource's write cells as requiring an allowlist in the model file.

**Probe shape.** Authenticated subject sends a write with a forbidden field; assert it is **ignored
or rejected** (re-read the row and confirm `role`/`owner_id`/`tenant_id` unchanged) — a 200 that
*silently applied* the field is the failure.

---

### 3.7 Forced browsing / "hidden" route / sequential-id enumeration

**Definition.** Acting on resources or routes that were never linked or were assumed
undiscoverable — guessing the next sequential id, requesting an un-disclosed admin path, or reading
an "unlisted" object directly.

**Canonical attack.** `/invoices/4192` works, so the attacker iterates `4193, 4194, …` and harvests
every invoice (this is IDOR + enumeration). Or `/admin` is "not linked anywhere" but responds to a
direct GET.

**Root cause.** **Security by obscurity** used as a control — relying on ids being unguessable or
routes being unlinked instead of an authorization check. Opaque/UUID ids reduce *guessability* but
are **not a control**: they leak via logs, Referer headers, shared links, and error messages.

**Fix.** Authorization is the control, not obscurity. Every object access carries the ownership/
tenant predicate (§3.1, §3.5); every route is in the inventory and mapped to a matrix cell (§3.4).
UUIDs are encouraged *in addition to* checks, never instead of them.

**Matrix cell.** Same as the underlying access (`owns`/`same-tenant`/`deny`); the point is that the
route/object *has a cell at all*.

**Probe shape.** Enumeration probe: create id X as user A; user B requests `X` and `X±1`; expect
deny. Direct-route probe: request undisclosed paths from the inventory's "no-cell" list.

---

### 3.8 Insecure cross-origin / CORS / metadata-based reference exposure

**Definition.** Misconfigured cross-origin policy or response metadata lets an attacker's site read
authorized data from the victim's authenticated session — or expose object references the app
relied on hiding.

**Canonical attack.** The API reflects `Access-Control-Allow-Origin: <request Origin>` together
with `Access-Control-Allow-Credentials: true`, so any origin can make credentialed reads of the
victim's data. Or sensitive object references leak in CORS-exposed headers / verbose error bodies.

**Root cause.** CORS treated as access control (it is not — it is a *browser* same-origin
relaxation), reflected/`*` origin with credentials, or over-broad `Access-Control-Expose-Headers`.

**Fix.** Never reflect arbitrary origins with credentials; use a strict allowlist of trusted
origins; do not send `Allow-Credentials: true` with a wildcard or reflected origin. CORS is **never
a substitute** for server-side authorization — the data access must still be authorized regardless
of origin.

**Matrix cell.** n/a — this is a configuration finding, recorded as a separate hardening item, not
a matrix cell. (Do not let a green matrix imply CORS is safe.)

**Probe shape.** Send a request with a foreign `Origin` and credentials; assert the response does
**not** return a permissive reflected/`*` `Access-Control-Allow-Origin` alongside
`Allow-Credentials: true`.

---

### 3.9 State-changing GET / CSRF-able mutation

**Definition.** A side-effecting operation is exposed over a method (GET) or without anti-CSRF
protection, so a cross-site request can trigger it using the victim's ambient session.

**Canonical attack.** `GET /account/delete` or `GET /transfer?to=attacker&amount=1000` is triggered
by an `<img>` tag on a malicious page using the victim's cookies. Even with auth, the *victim's*
authority is abused.

**Root cause.** Conflating "authenticated" with "intended" — the request rides the victim's
session. Mutations over GET, missing CSRF tokens / SameSite cookies on cookie-auth flows.

**Fix.** Mutations are non-GET; cookie-based sessions use `SameSite=Lax/Strict` + anti-CSRF tokens
(or use bearer tokens not sent automatically by the browser). This is adjacent to authz: the
authorization decision is correct but the *intent* is forged.

**Matrix cell.** Mutating actions (`create`/`update`/`delete`/`share`) must map to non-GET verbs;
record CSRF protection as an enforcement requirement on cookie-auth mutations.

**Probe shape.** Cross-site GET to a mutating endpoint; assert no state change. For cookie auth,
omit the CSRF token; assert rejection.

---

### 3.10 JWT / session-claim tampering & confused-deputy

**Definition.** The application trusts an attacker-influenceable claim — `role`, `tenant_id`,
`org_id`, `sub`, `is_admin` — from a token or header without verifying it, or accepts a token with
a weak/none algorithm.

**Canonical attack.** `alg: none` or `alg: HS256`-confusion lets the attacker forge a token with
`role: admin`. Or the app reads `org_id` from an *unverified* header (`X-Org-Id`) the client sets,
yielding instant cross-tenant access. Confused-deputy: a trusted internal service forwards a
client-controlled identity downstream.

**Root cause.** Trusting client-controlled input for authorization decisions; missing signature/
algorithm/audience/expiry validation; deriving authorization attributes from headers instead of the
verified token.

**Fix.** Validate signature, `alg` (pin it), `aud`, `iss`, `exp` before reading any claim. Derive
**every** authorization attribute (`role`, `tenant_id`, `owner_id`) **server-side** from the
verified token or a DB lookup keyed by the verified `sub` — never from a request header/body/param.
See `authz-models-rbac-abac-rebac.md` §1 (trusted-source table) and §7 (anti-patterns).

**Matrix cell.** n/a directly — but this underpins *every* cell: a cell's predicate is only sound
if its inputs (subject, role, tenant) are trustworthy.

**Probe shape.** Send altered claims/headers (`role: admin`, `tenant_id: <victim>`, `alg: none`,
expired token); assert each is rejected (401/403), not honored.

---

## 4. Severity rubric — how to rank a finding

Rank each finding so remediation order and the attestation's residual-risk section are honest. Use
**Severity = Data Sensitivity × Access Type × Exploitability**, mapped to a band.

| Factor | Low (1) | Medium (2) | High (3) |
|---|---|---|---|
| **Data sensitivity** | Public-ish metadata, non-PII | Internal business data, non-regulated PII | Regulated PII, financial, health, secrets, cross-tenant bulk |
| **Access type** | Read of a single record | Write/update or list/enumerate | Delete, bulk export, privilege change, cross-tenant |
| **Exploitability** | Needs special role + chained steps | Needs an authenticated peer account | Unauthenticated or trivial id/param swap |

**Band = product of the three factors:**

| Product | Band | Action |
|---|---|---|
| 18–27 | **Critical** | Block release; fix before any attestation; page owner. |
| 9–17 | **High** | Fix this cycle; coverage gate stays red until closed. |
| 4–8 | **Medium** | Fix or file an explicit, justified, time-boxed waiver. |
| 1–3 | **Low** | Track; may waive with justification. |

> **Anchors.** Unauthenticated cross-tenant bulk export of regulated PII = 3×3×3 = **27 (Critical)**.
> Authenticated horizontal IDOR read of one non-regulated record by id swap = 2×1×3 = **6 (Medium)**
> — but if it is *write/delete* it jumps to 2×3×3 = **18 (Critical)**. Always rank the **worst
> action** the same hole enables (an IDOR that reads *and* deletes is ranked on delete).

**Waivers, not silent passes.** Any finding not fixed is recorded as a waiver in
`authz/waivers.json` with: the finding, band, justification, owner, and expiry. The coverage gate
counts unwaived gaps as blocking; waived gaps appear in the coverage report and the attestation's
residual-risk section so the gate stays *honest*, never *gamed*.

---

## 5. Real-world breach mini-cases (generic, no live targets)

These are the recurring breach *shapes* this skill exists to prevent — described generically to
motivate, not to target any system.

- **The id-swap data exposure.** A fintech mobile app fetched statements by a sequential id with no
  ownership predicate. Iterating ids exposed every customer's statements. *Class:* §3.1 IDOR +
  §3.7 enumeration. *What would have stopped it:* `owns` cell + scoped query + id-swap probe.
- **The cross-tenant SaaS leak.** A B2B platform's reporting endpoint omitted the tenant filter in
  one aggregate query; a customer's dashboard intermittently showed another customer's totals.
  *Class:* §3.5 missing tenant filter. *Stopped by:* `same-tenant` cell + RLS backstop +
  cross-tenant probe.
- **The hidden-admin route.** An internal admin API was "protected" only by being unlinked; a
  directory-busting scan found it and used it to change any account's plan. *Class:* §3.4 + §3.7.
  *Stopped by:* every route mapped to a matrix cell; function-level probe.
- **The mass-assignment promotion.** A profile-update endpoint bound the whole body; users PATCHed
  `{"role":"admin"}` to self-promote. *Class:* §3.6. *Stopped by:* field allowlist +
  mass-assignment probe.
- **The forged-tenant header.** A gateway trusted an `X-Org-Id` header the client set, giving any
  user any tenant's data by editing one header. *Class:* §3.10 claim tampering + §3.5 cross-tenant.
  *Stopped by:* derive tenant server-side from the verified token; claim-tamper probe.

---

## 6. Coverage checklist — have you cataloged every class for every resource?

Run this against each resource in `authz-model.yaml` before you trust the coverage gate. Every
**owned** or **tenant-scoped** resource must have an answer for every applicable row.

- [ ] **Read IDOR** — every read/get/show of an owned resource scopes the query by ownership.
- [ ] **List IDOR** — every list/index of owned/tenant data carries the owner/tenant predicate
      (lists leak in bulk; do not forget them).
- [ ] **Write IDOR** — every update/patch scopes the `WHERE` and asserts rows-affected == 1.
- [ ] **Delete IDOR** — every delete scopes the `WHERE`; destructive actions are ranked highest.
- [ ] **Share/export IDOR** — secondary verbs (share, export, download, rerun) are checked too.
- [ ] **Horizontal peer access** — no endpoint lets the client choose *whose* data via a param.
- [ ] **Vertical** — every higher-privilege action has a server-side role guard.
- [ ] **Function-level** — every route in the inventory maps to a matrix cell; no orphan routes.
- [ ] **Tenant filter** — every tenant-scoped query has the tenant predicate; RLS forced on every
      tenant table (see `postgres-rls-patterns.md` verification queries).
- [ ] **Mass-assignment** — every write uses a field allowlist; ownership/tenant/role not bindable.
- [ ] **Enumeration** — opaque ids used *with* checks, never instead; 404 (not 403) for
      not-found-under-predicate to avoid an existence oracle.
- [ ] **CORS** — no reflected/`*` origin with credentials.
- [ ] **State-changing GET** — mutations are non-GET; cookie-auth mutations are CSRF-protected.
- [ ] **Claim integrity** — token signature/alg/aud/exp validated; all authz attributes derived
      server-side.
- [ ] **Deny-tests exist** — for every "allow" there is a negative test proving the boundary holds
      (a green allow-test alone proves nothing about the hole).

> When every box is checked *and proven by a probe*, and the ledger shows `coverage.passed` +
> `redteam.green`, the attestation may be emitted (Phase 7). Until then, the gate stays red.

---

## 7. Hand-off

- To set the right matrix cell for a class found here, go to `policy-matrix-and-coverage.md`.
- To implement the per-stack vulnerable→fixed fixes, go to `object-level-and-ownership-checks.md`.
- To implement the tenant predicate + RLS backstop, go to `tenant-isolation-strategies.md` and
  `postgres-rls-patterns.md`.
- To generate and run the probes that *prove* each class is closed, go to
  `redteam-probe-playbook.md` (and remember: **a probe that passes on unfixed code is invalid** —
  every probe in §1's column 6 must demonstrably fail before remediation).
- To compose with an external PDP/red-team tool instead of reimplementing detection, go to
  `enforcement-layers-and-centralization.md` — but still **probe** that the engine actually denies.
