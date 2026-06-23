# Object-Level & Ownership Checks

> Load this when you are **deciding and implementing object-level (instance-level) authorization** —
> the control that closes IDOR (Insecure Direct Object Reference) and the bulk of OWASP A01.
> This is the **signature concern** of `authz-architect`: route/role checks alone are NEVER
> sufficient for a resource that has an owner or a tenant. Every read, write, **and delete** of an
> owned resource must filter by an ownership/membership predicate **and** a tenant predicate, in the
> query, server-side.

---

## 0. The mental model (read this first)

There are three independent questions an authorization layer must answer for every request:

| Layer | Question | Typical control | Failure if missing |
|---|---|---|---|
| **Authentication** | *Who are you?* | session / JWT / OAuth | anonymous access |
| **Route / function-level authz** | *May an actor of this role hit this endpoint at all?* | middleware role guard | vertical priv-esc, missing function-level access control |
| **Object / instance-level authz** | *May **this** subject touch **this specific** record?* | ownership/tenant predicate in the query | **IDOR**, horizontal priv-esc, cross-tenant leak |

The bug we are paid to kill lives almost entirely in the third row. Authentication and role checks
pass; the handler then fetches a row by a **client-supplied id** with no predicate tying that row to
the caller. Changing the id in the URL returns someone else's data. That is IDOR. It is the #1 web
vulnerability because it is invisible in code review unless you are specifically looking for the
**absence** of a predicate.

**The one rule:** the id may name the resource, but it may never be the *only* thing that decides
access. Authorization is a property of the (subject, resource) **pair**, derived server-side.

---

## 1. The IDOR root cause (canonical anti-pattern)

```
authenticate(request)              # ✅ we know who they are
id = request.params.id             # ⚠️ client-controlled, untrusted
row = db.get(Resource, id)         # ❌ no ownership/tenant predicate
return row                         # ❌ leaks any row whose id you can guess/enumerate
```

Three things make this exploitable, and you must defeat all three:

1. **Direct object reference** — the id is exposed to and supplied by the client.
2. **No predicate** — the lookup is `WHERE id = ?` instead of `WHERE id = ? AND owner_id = ? AND tenant_id = ?`.
3. **Sequential / guessable ids** — auto-increment integers let an attacker walk the whole table.
   (UUIDs raise the cost but **do not** fix the bug — see §8, security-by-obscurity.)

### Why "fetch then check" is also wrong

A common partial fix fetches the row, then compares:

```
row = db.get(Resource, id)
if row.owner_id != subject.id:      # ⚠️ fetch-then-check
    return 403
```

This is *better* than nothing but has three problems:

- **Leak via side channels** — a `403` vs `404` difference confirms the row **exists**, enabling
  enumeration of valid ids even when data is hidden.
- **Drift** — the check is copy-pasted into every handler and someone eventually forgets it.
- **N+1 / over-fetch** — you load data you are not allowed to see, increasing blast radius if the
  check below it is ever skipped or mis-written.

**Preferred:** push the predicate **into the query** so the database never returns an unauthorized
row, and a missing row is indistinguishable from a forbidden one (return `404`). See §6 for the
403-vs-404 decision.

---

## 2. The ownership predicate contract (the load-bearing rule)

> For every operation on an **owned** or **tenant-scoped** resource, the data-access query MUST
> include, evaluated server-side, derived from the session/token:
>
> ```
> WHERE <pk> = :client_id
>   AND ( owner_id = :subject_id  OR  :subject_id IN membership(resource) )   -- ownership / ReBAC
>   AND tenant_id = :subject_tenant_id                                        -- tenant scope
> ```
>
> applied to **SELECT, UPDATE, and DELETE** alike. The `:subject_id` and `:subject_tenant_id`
> values come **only** from the authenticated session/token, **never** from the request body,
> query string, headers, or path.

Contract clauses, in priority order:

1. **Server-derived subject.** `subject_id`, `tenant_id`, and `role` are read from the verified
   session/JWT claims. A `tenant_id`/`org_id`/`role` in the request is treated as attacker input.
2. **Predicate in the query, not after fetch.** The store must not return a row the caller may not
   see.
3. **All verbs covered.** Read, create (validate FK ownership/tenant on insert), update, delete. A
   handler that scopes the read but not the delete is still vulnerable.
4. **Membership, not just ownership.** For shared resources, `owner_id = subject` becomes
   "subject has an accepted membership row granting ≥ the required role for this resource"
   (see §4 / ReBAC).
5. **Defense in depth.** App-layer predicate **and** a DB backstop (Postgres RLS) for tenant scope,
   so a forgotten filter fails closed. See `references/postgres-rls-patterns.md`.
6. **Centralized.** The predicate lives in one scoped repository / authorize() gateway, not
   re-typed per handler. See `references/enforcement-layers-and-centralization.md`.

---

## 3. Vulnerable → fixed, per first-class stack

Each pair shows the same `GET /invoices/:id` (or equivalent) IDOR, then the object-level-checked
fix. The fix pushes ownership + tenant into the query and returns `404` on miss.

### 3.1 Node / Express (with a query builder, e.g. Knex)

```js
// ❌ VULNERABLE — authenticated but not authorized at the object level
router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await db('invoices').where({ id: req.params.id }).first();
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);                 // any logged-in user reads ANY invoice
});
```

```js
// ✅ FIXED — ownership + tenant predicate in the query; 404 on miss (no existence leak)
router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await db('invoices')
    .where({
      id: req.params.id,
      owner_id: req.user.id,         // server-derived from session
      tenant_id: req.user.tenantId,  // server-derived from session
    })
    .first();
  if (!invoice) return res.sendStatus(404);   // forbidden and not-found are indistinguishable
  res.json(invoice);
});
```

### 3.2 NestJS (TypeORM repository + guard)

```ts
// ❌ VULNERABLE — RolesGuard proves "is a member", not "owns THIS invoice"
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('member')
@Get(':id')
findOne(@Param('id') id: string) {
  return this.repo.findOneByOrFail({ id });   // IDOR: id is the only filter
}
```

```ts
// ✅ FIXED — scope the query to the authenticated subject + tenant
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('member')
@Get(':id')
async findOne(@Param('id') id: string, @CurrentUser() user: AuthUser) {
  const invoice = await this.repo.findOne({
    where: { id, ownerId: user.id, tenantId: user.tenantId },
  });
  if (!invoice) throw new NotFoundException();   // 404, not 403 — see §6
  return invoice;
}
```

> Note: a Nest `RolesGuard` is **route-level** authz. It is necessary but never sufficient for an
> owned resource. The signature negative behavior of this skill is refusing to accept the guard as
> the whole story.

### 3.3 Next.js route handler (App Router)

```ts
// ❌ VULNERABLE — app/api/invoices/[id]/route.ts
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const invoice = await db.invoice.findUnique({ where: { id: params.id } });
  if (!invoice) return new Response(null, { status: 404 });
  return Response.json(invoice);     // no session, no ownership, no tenant
}
```

```ts
// ✅ FIXED — derive subject from the session; use findFirst with a compound predicate
import { auth } from '@/lib/auth';

export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });

  const invoice = await db.invoice.findFirst({
    where: {
      id: params.id,
      ownerId: session.user.id,        // server-derived
      tenantId: session.user.tenantId, // server-derived
    },
  });
  if (!invoice) return new Response(null, { status: 404 });
  return Response.json(invoice);
}
```

> Prisma gotcha: `findUnique` accepts only unique fields, so people reach for it with just the id
> and bolt a check on after. Use `findFirst` (or `findUniqueOrThrow` + `where` compound) so the
> ownership/tenant columns are part of the lookup.

### 3.4 Python / FastAPI + SQLAlchemy

```python
# ❌ VULNERABLE
@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    invoice = db.get(Invoice, invoice_id)          # PK lookup, no scope
    if not invoice:
        raise HTTPException(404)
    return invoice                                  # IDOR for any authenticated user
```

```python
# ✅ FIXED — ownership + tenant in the WHERE clause; 404 on miss
@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    invoice = db.scalar(
        select(Invoice).where(
            Invoice.id == invoice_id,
            Invoice.owner_id == user.id,            # server-derived
            Invoice.tenant_id == user.tenant_id,    # server-derived
        )
    )
    if invoice is None:
        raise HTTPException(404)                     # not 403 — see §6
    return invoice
```

> Stronger: combine this with Postgres RLS so even a forgotten `.where(tenant_id == ...)` is caught
> at the DB. See `references/postgres-rls-patterns.md` for setting `app.current_tenant` per
> transaction with `SET LOCAL`.

### 3.5 Django / DRF

```python
# ❌ VULNERABLE — generic view trusts the pk lookup alone
class InvoiceDetail(generics.RetrieveUpdateDestroyAPIView):
    queryset = Invoice.objects.all()                # ALL rows are visible to the lookup
    serializer_class = InvoiceSerializer
    permission_classes = [IsAuthenticated]          # route-level only
```

```python
# ✅ FIXED — override get_queryset so the lookup can only ever see the subject's own rows
class InvoiceDetail(generics.RetrieveUpdateDestroyAPIView):
    serializer_class = InvoiceSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        u = self.request.user
        return Invoice.objects.filter(owner=u, tenant_id=u.tenant_id)
        # DRF runs get_object() against THIS queryset → cross-owner id raises 404, not 403
```

> Django idiom: scoping in `get_queryset()` (not `get_object()` + a permission check afterward) is
> the clean fix because the framework's `get_object_or_404` then naturally returns `404` for a row
> outside the scope. Avoid `Model.objects.get(pk=...)` in views; it bypasses the scope.

---

## 4. Membership / sharing models (owner vs collaborator vs viewer)

Pure ownership (`owner_id = subject`) breaks the moment a resource can be **shared**. Model it as a
relationship and check the relationship, not a single column. This is exactly where **ReBAC**
(relationship-based access control) earns its keep.

### Canonical schema

```
memberships(
  resource_type   text,        -- 'project'
  resource_id     uuid,
  subject_id      uuid,
  role            text,        -- 'owner' | 'editor' | 'viewer'
  tenant_id       uuid,
  PRIMARY KEY (resource_type, resource_id, subject_id)
)
```

### Role → action capability table

| Relationship | read | comment | edit | share/invite | delete | transfer ownership |
|---|---|---|---|---|---|---|
| `owner`   | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `editor`  | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| `viewer`  | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| *(none)*  | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

### Predicate becomes a membership check

```sql
-- "may subject S edit project P in tenant T?"
SELECT 1
FROM memberships
WHERE resource_type = 'project'
  AND resource_id   = :project_id
  AND subject_id    = :subject_id
  AND tenant_id     = :subject_tenant_id
  AND role IN ('owner','editor')      -- minimum role for 'edit'
LIMIT 1;
```

The read query for a shared resource then joins membership instead of comparing `owner_id`:

```python
invoice = db.scalar(
    select(Invoice)
    .join(Membership,
          (Membership.resource_id == Invoice.id) &
          (Membership.resource_type == "invoice"))
    .where(
        Invoice.id == invoice_id,
        Membership.subject_id == user.id,
        Membership.tenant_id == user.tenant_id,
        Membership.role.in_(["owner", "editor", "viewer"]),  # any read role
    )
)
```

Pitfalls:
- **Transitive sharing** (folder → file): decide whether membership is inherited; if so, the
  predicate must walk the hierarchy or you materialize effective memberships. This is the canonical
  case for a ReBAC engine (SpiceDB/OpenFGA) — see `references/enforcement-layers-and-centralization.md`.
- **Role downgrade on transfer**: changing owner must revoke the old owner's elevated role.
- **Tenant on the membership row** — keep `tenant_id` on `memberships` too, so a membership can
  never cross tenants even if a resource id is reused.

---

## 5. Mass-assignment (the write-side twin of IDOR)

Object-level reads are only half the problem. On **writes**, binding a request body straight to a
model lets the caller set fields they should never control — most dangerously `owner_id`, `role`,
`tenant_id`, `is_admin`, `status`, `price`. This is **mass assignment / over-posting** and it is a
privilege-escalation and cross-tenant-write vector.

```
PATCH /invoices/42  { "amount": 100, "owner_id": "<victim>", "tenant_id": "<other-tenant>" }
```

If the handler does `invoice.update(req.body)`, the attacker just reassigned ownership or moved a
row across tenants.

### Rule: allowlist the bindable fields. Never blocklist; never bind raw.

| Stack | Safe pattern |
|---|---|
| Express | Pick fields explicitly: `const { amount, dueDate } = req.body;` — never `db('invoices').update(req.body)`. Validate with zod/joi schema that omits `owner_id`/`tenant_id`. |
| NestJS | DTO with `class-validator` + `whitelist: true, forbidNonWhitelisted: true` in the global `ValidationPipe`; DTO has no `ownerId`/`tenantId` fields. |
| Next.js | Parse with a zod schema that lists only mutable fields; spread the parsed result, not the raw body. |
| FastAPI | Separate `InvoiceUpdate` Pydantic model that **excludes** `owner_id`/`tenant_id`; `model.model_dump(exclude_unset=True)` only over allowed fields. |
| Django/DRF | Serializer `fields = [...]` allowlist + mark `owner`, `tenant` as `read_only_fields`. Never `fields = '__all__'` on a writable serializer. |

And on insert/update, **set the ownership/tenant columns server-side**, ignoring any client value:

```python
invoice = Invoice(**update.model_dump(exclude_unset=True))
invoice.owner_id  = user.id            # forced, not from body
invoice.tenant_id = user.tenant_id     # forced, not from body
```

---

## 6. Decision table: 403 vs 404 (existence disclosure)

When a subject requests a resource they may not access, the status code itself can leak information.

| Situation | Return | Rationale |
|---|---|---|
| Resource exists, caller is **not authenticated** | `401` | They need to log in first. |
| Resource exists, caller authenticated, **route forbidden for their role** (function-level) | `403` | Existence of the *endpoint* is not sensitive; the role is genuinely too low. |
| Resource exists but belongs to **another owner/tenant** (object-level), and **existence is sensitive** | `404` | Hide existence to prevent id enumeration / membership probing. **Default for owned resources.** |
| Resource does not exist | `404` | Same code as "exists but forbidden" → indistinguishable. |
| Caller may *see* it but not perform *this action* on it (e.g. viewer trying to delete) | `403` | They legitimately know it exists; the action is what is denied. |

Rules of thumb:
- **For owned/tenant-scoped objects, default to `404`** so an attacker cannot use the response to
  enumerate valid ids or confirm that "invoice 42 exists in some tenant." Pushing the predicate into
  the query (so the row simply isn't returned) gives you `404` for free.
- **Use `403` only when the caller is allowed to know the object exists** — typically a shared
  resource where they have *some* relationship but lack the *specific* capability.
- Be **consistent in timing** as well as status: a fetch-then-check `403` that runs faster than a
  real `404` is a timing oracle. Predicate-in-query avoids this.

---

## 7. Checklist — object-level-safe handler

Apply to **every** handler that touches an owned or tenant-scoped resource. The coverage gate
(`scripts/check_authz_coverage.py`) flags any handler/query that fails items 2–4.

- [ ] **1. Subject derived server-side.** `subject_id`, `tenant_id`, `role` come from the verified
      session/token — never from body, query, path, or headers.
- [ ] **2. Ownership/membership predicate is in the query** (`owner_id = subject` or membership row),
      not applied after fetch.
- [ ] **3. Tenant predicate is in the query** (`tenant_id = subject.tenant_id`) — or the query runs
      under RLS with the tenant GUC set.
- [ ] **4. Covers all verbs** — read **and** create **and** update **and** delete are each scoped.
- [ ] **5. No mass assignment** — request body is field-allowlisted; `owner_id`/`tenant_id`/`role`
      are forced server-side, never bound from input.
- [ ] **6. Cross-owner access returns `404`** (existence hidden) unless §6 justifies `403`.
- [ ] **7. Nested/related ids re-checked** — `POST /projects/:pid/tasks` verifies the caller owns
      `:pid` before creating the task (don't trust the parent id either).
- [ ] **8. List endpoints are scoped too** — `GET /invoices` returns only the subject's/tenant's
      rows; a list endpoint without a tenant filter is a bulk cross-tenant leak.
- [ ] **9. Bulk / batch operations scoped per item** — `DELETE /invoices?ids=...` must scope every
      id, not just the first.
- [ ] **10. No raw direct-object reference shortcut** — opaque/UUID ids do not replace the predicate
      (§8). Indirect reference maps are a hardening, not a control.
- [ ] **11. Defense in depth** — DB-layer backstop (RLS) present for tenant scope where the stack
      supports it, so a forgotten app predicate fails closed.
- [ ] **12. A failing probe exists** — there is an IDOR/cross-tenant probe in `authz/probes/` that
      demonstrably returned the leak on the unfixed code and now returns `404`/`403`
      (`references/redteam-probe-playbook.md`).

---

## 8. Indirect object references & "UUIDs fix IDOR" (they don't)

- **Security by obscurity is not a control.** Replacing `42` with a UUID raises the cost of
  *guessing* an id but does nothing once an id leaks — via a referrer header, a shared link, a log,
  an export, an email, a previous response body, or a related object. The authorization predicate is
  still required.
- **Indirect reference maps** (per-session map of `"a","b","c"` → real ids) limit enumeration but
  add complexity and still require the server-side ownership check on the resolved id. Treat them as
  hardening on top of §2, never a substitute.
- **Auto-increment ids amplify** the bug (trivial enumeration) but are not the *cause* — the cause
  is the missing predicate. Fix the predicate first; consider non-sequential ids as defense in depth.

---

## 9. Worked example — vulnerable `GET /invoices/:id` → object-level-checked, with proof

A complete loop: the flaw, the fix, and the probe that proves it (the matching probe lives in the
red-team suite; this is the object-level half).

### 9.1 Starting state (vulnerable)

```js
// routes/invoices.js  — Express + Knex, two tenants, owner per invoice
router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await db('invoices').where({ id: req.params.id }).first();
  return invoice ? res.json(invoice) : res.sendStatus(404);
});
router.delete('/invoices/:id', requireAuth, async (req, res) => {
  await db('invoices').where({ id: req.params.id }).del();   // ❌ unscoped delete too
  return res.sendStatus(204);
});
```

Policy-matrix cell for this resource (single source of truth, see
`references/policy-matrix-and-coverage.md`):

| resource | action | member | object-level required? |
|---|---|---|---|
| invoice | read   | `owns+same-tenant` | **yes** |
| invoice | delete | `owns+same-tenant` | **yes** |

The matrix says `owns+same-tenant` → the coverage gate requires an ownership **and** tenant
predicate on both handlers. Neither has one → **gate fails** (two uncovered object-level cells).

### 9.2 The probe (must fail on the unfixed code first)

Fixtures: tenant T1 user Alice owns invoice `INV-A`; tenant T2 user Bob owns `INV-B`.

```
# Probe P1 (horizontal IDOR, read)
as Bob:  GET /invoices/INV-A      expect 404      # unfixed → 200 + Alice's invoice  ❌ LEAK
# Probe P2 (horizontal IDOR, delete)
as Bob:  DELETE /invoices/INV-A   expect 404      # unfixed → 204, Alice's row gone  ❌ DESTRUCTIVE LEAK
```

On the vulnerable code, P1 returns `200` with Alice's data and P2 returns `204` having deleted
Alice's invoice. **Both probes demonstrate the hole** → they are valid probes (a probe that passes on
unfixed code proves nothing — `references/redteam-probe-playbook.md`).

### 9.3 Fixed state

```js
router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await db('invoices')
    .where({ id: req.params.id, owner_id: req.user.id, tenant_id: req.user.tenantId })
    .first();
  return invoice ? res.json(invoice) : res.sendStatus(404);   // 404 hides existence
});

router.delete('/invoices/:id', requireAuth, async (req, res) => {
  const deleted = await db('invoices')
    .where({ id: req.params.id, owner_id: req.user.id, tenant_id: req.user.tenantId })
    .del();                                                    // scoped delete
  return res.sendStatus(deleted ? 204 : 404);                 // 0 rows → 404, not silent 204
});
```

### 9.4 Re-run → green, then it becomes a regression test

```
as Bob:  GET /invoices/INV-A      → 404   ✅ (P1 green)
as Bob:  DELETE /invoices/INV-A   → 404   ✅ (P2 green; INV-A still exists)
as Alice: GET /invoices/INV-A     → 200   ✅ (positive path still works — don't over-deny)
```

P1 and P2 are committed under `authz/probes/` and wired into the test runner so an IDOR can never
silently come back. Only now does the coverage gate pass for these two cells, and only after
`coverage.passed` **and** `redteam.green` are in the ledger may the skill emit `ATTESTATION.md`
(see `references/authz-model-schema.md`).

> Note the positive-path assertion in 9.4: object-level fixes must not over-deny. Always include a
> "the legitimate owner still gets `200`" assertion alongside the deny tests so the fix doesn't
> trade a security bug for an availability bug.

---

## 10. Quick-reference summary

- Route/role checks answer "can this role hit this endpoint"; they **never** answer "may this
  subject touch this record." Owned/tenant-scoped resources require **both**.
- The fix is a **predicate in the query** (`id` AND ownership/membership AND tenant), with subject
  values derived **server-side**.
- Cover **read, create, update, delete, list, and bulk** — all of them.
- Block **mass assignment**: allowlist input; force `owner_id`/`tenant_id`/`role` server-side.
- Prefer **`404`** for cross-owner object-level denials (hide existence); reserve `403` for "you may
  know it exists but not do this action."
- UUIDs/opaque ids are hardening, **not** a control — the predicate is still mandatory.
- Add a **DB backstop (RLS)** so a forgotten predicate fails closed.
- Prove it: a probe must **fail on the unfixed code**, go **green after the fix**, and live on as a
  **regression test** — no attestation without it.
