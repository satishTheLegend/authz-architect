# Tenant Isolation Strategies — shared-DB+RLS vs schema-per-tenant vs DB-per-tenant

> **Load this when:** you are in Phase 0/1 and must pick + justify a tenancy strategy, OR you need
> to understand how tenant context is propagated, where the cross-tenant leak comes from, and how
> each strategy prevents (or fails to prevent) it. This file is strategy-level; for the exact
> Postgres DDL/policies of the shared-DB+RLS option, hand off to `postgres-rls-patterns.md`.
>
> **The single most important takeaway:** the #1 multi-tenant breach is not an exotic exploit — it
> is **a single query that forgot its tenant filter**. The entire point of choosing a tenancy
> strategy is to decide *where the tenant boundary is enforced* so that "forgetting the filter"
> either becomes impossible (RLS / separate schema / separate DB) or is reliably caught by the
> coverage gate. A strategy that relies on every developer remembering to add `WHERE tenant_id = ?`
> by hand is **not** an isolation strategy — it is a leak waiting to happen.

---

## 1. Definitions (so the matrix and ledger stay precise)

| Term | Meaning |
|---|---|
| **Tenant** | The isolation unit your customers map to: an org, workspace, team, company, or account. One tenant must never see another's data. (Pick ONE word and use it everywhere — this file uses *tenant*; the schema field is `tenant_id`.) |
| **Tenant context** | The authenticated subject's tenant, derived **server-side** from the session/token. This is the value every data path must be scoped to. |
| **Tenant-scoped resource** | A row/object that belongs to exactly one tenant (`tenant_id` is non-null). Almost all business data. |
| **Shared/global resource** | Data with no tenant (the public product catalog, system config, feature flags). Rare; mark it explicitly in `authz-model.yaml` so the gate does not demand a tenant predicate. |
| **Cross-tenant access** | Any read/write that crosses the tenant boundary. Allowed ONLY for explicitly-modeled break-glass/support paths (§6), recorded as a waiver. Anything else is a finding. |
| **Blast radius** | What an attacker (or a bug) reaches if a single tenant's boundary fails. |

---

## 2. The decision table — pick the strategy

The three first-class strategies, scored on the dimensions that actually decide the choice. Read
left→right for the strategy you're considering; read top→bottom to compare on one axis.

| Dimension | **Shared DB + RLS** (one DB, one schema, `tenant_id` column, Postgres Row-Level Security) | **Schema-per-tenant** (one DB, one Postgres schema per tenant) | **DB-per-tenant** (separate database — or separate cluster — per tenant) |
|---|---|---|---|
| **Isolation strength** | Logical, enforced by the DB engine. Strong *if* `FORCE ROW LEVEL SECURITY` + correct session GUC; weak if RLS is off or bypassed. | Stronger logical separation; a query is physically confined to one schema's tables. | Strongest: separate connection, separate storage, separate creds. Cross-tenant requires connecting to the wrong DB. |
| **Default-deny on forgotten filter** | **Yes** (with RLS forced): a query with no tenant predicate returns *only the current tenant's rows*, never everything. This is the killer feature. | Yes-ish: the query runs against whichever schema the connection's `search_path` points at; a forgotten filter still can't reach another schema's rows — *but* a wrong `search_path` points the whole query at the wrong tenant. | Yes: a forgotten filter only ever sees one tenant's DB. A wrong connection sees the wrong tenant entirely. |
| **Blast radius if boundary fails** | All tenants in the one schema (the whole table). | All tenants in the one DB (but per-schema mistakes are isolated). | One tenant (whichever DB you're connected to). |
| **Noisy-neighbor isolation** | None at storage level; one tenant's load hits shared tables/indexes. Mitigate with quotas, partitioning. | Limited; shared DB resources. | Strong; per-tenant resources (and you can move a heavy tenant to its own cluster). |
| **Per-tenant encryption / data residency** | Hard — shared tablespace; column-level crypto only. | Medium — per-schema is still one DB/region. | Easy — per-tenant DB can use its own KMS key, region, backup policy (real data-residency story). |
| **Ops & cost at scale** | Cheapest. One DB, one connection pool, one migration run. Scales to 100k+ tenants. | Medium. One DB but N schemas; migrations fan out across schemas; catalog bloat past ~thousands of schemas. | Most expensive. N databases (or clusters), N connection pools, N migrations, N backups, N monitors. Practical for tens→low-thousands of tenants. |
| **Migration / schema-change pain** | Easy: one `ALTER TABLE`. | Painful: run the migration against every schema; partial-failure handling; long lock windows fan out. | Painful: run against every DB; orchestrate rollout; per-tenant version skew is possible. |
| **"List all data across tenants" (admin/analytics)** | Easy: one query (with elevated/bypass role + audit). | Medium: union across schemas. | Hard: fan-out across DBs / a separate warehouse. |
| **Onboarding a new tenant** | Insert a row; instant. | `CREATE SCHEMA` + create tables (or clone template). Seconds–minutes. | Provision a DB/cluster, run migrations, seed. Minutes–longer. |
| **Connection-pool friendliness** | Best: one pool, set tenant GUC per transaction. | Medium: must set `search_path` per checkout (pooling traps, §3). | Worst: a pool per tenant or a routed pool; connection sprawl. |
| **Audit story** | Good if RLS forced + GUC logged; the policy *is* the proof. | Good: schema in the connection is visible. | Strongest: physically separate, separately auditable. |

### When to pick each (the short version)

- **Shared DB + RLS — the default for most SaaS.** Pick it unless a hard requirement forces
  otherwise. Cheapest, scales to huge tenant counts, and — critically — RLS makes "forgot the
  filter" default-deny instead of a leak. **This is the deep, worked path in this skill**
  (`postgres-rls-patterns.md`). The cost is that you MUST get RLS right (force it, set the GUC per
  transaction, mind pooling).
- **Schema-per-tenant — when you need stronger logical separation without N databases**, have a
  *bounded* tenant count (hundreds to low thousands), want per-tenant backup/restore granularity,
  or have a legacy app that already keys off `search_path`. Watch catalog bloat and migration
  fan-out; it gets unwieldy past a few thousand schemas.
- **DB-per-tenant — when isolation is a contractual/regulatory requirement**: enterprise customers
  demanding their own database, **data residency** (per-region/per-country DB), **per-tenant
  encryption keys**, strong noisy-neighbor isolation, or per-tenant SLAs/backups. Accept the ops
  cost (N migrations, N backups, connection routing). Best for tens→low-thousands of high-value
  tenants, not for a freemium long tail.

> **You can layer strategies.** A common mature pattern: shared-DB+RLS for the self-serve long
> tail, and DB-per-tenant (or dedicated schema) for enterprise tiers that pay for isolation. If you
> do this, `authz-model.yaml` records `tenancy.strategy: custom` with a `notes` field on which tenants use
> which path (the validator accepts only `shared-db-rls` / `schema-per-tenant` / `db-per-tenant` /
> `custom`, and `custom` REQUIRES `notes`), and the coverage gate must check *both* paths.

### Anti-strategy (reject on sight)
**"Shared DB, `tenant_id` column, and every developer remembers to add `WHERE tenant_id = ?` by
hand"** with **no RLS and no centralized scoped repository.** This is the most common setup and it
is **not an isolation strategy** — it is hope. One forgotten filter in one handler leaks every
tenant. If you find this, the remediation is: add `FORCE ROW LEVEL SECURITY` (preferred) AND/OR
route every query through a scoped repository that injects the predicate, then prove it with a
cross-tenant probe. See §4.

---

## 3. Tenant context propagation — derive once, server-side, then thread it

The boundary is only as good as the value you scope to. Get this chain right for every strategy.

```
[1] Authn         verify session/token signature + expiry (server-side)
        │
[2] Derive tenant subject.tenant_id  ← from the verified token claim OR a DB lookup
        │            by verified subject id. NEVER from request body/query/header.
        │
[3] Request ctx   put tenant_id (+ subject id, roles) into a per-request context object
        │            (AsyncLocalStorage / contextvars / request.state). One source of truth
        │            for the whole request; do not re-read it from the client downstream.
        │
[4] Enforce at the data layer — strategy-specific:
        ├─ Shared DB + RLS ──► SET LOCAL app.current_tenant = <tenant_id>  inside the txn
        ├─ Schema-per-tenant ► SET LOCAL search_path = "tenant_<id>"        inside the txn
        └─ DB-per-tenant ────► check out the connection routed to that tenant's DB
        │
[5] Query         every tenant-scoped read/write now lands in the right tenant by construction.
```

### The trusted-source rule (non-negotiable)
> **Tenant identity comes from the verified session/token, derived server-side — never from a
> request body, query string, path param, or an unverified header.** A request that says
> `org_id=42` in its JSON body is the attacker telling you which tenant to impersonate. The only
> acceptable client-supplied tenant value is one you then **verify the subject is a member of**
> before use (e.g. a user who belongs to several orgs picking the active one — you still check
> membership server-side).

### Per-strategy context mechanics

| Strategy | What you set per request | Where to set it | The trap (see §3a) |
|---|---|---|---|
| Shared DB + RLS | `app.current_tenant` GUC | `SET LOCAL` inside the request's transaction | Pooled conns leak `SET` across requests if you use `SET` instead of `SET LOCAL` |
| Schema-per-tenant | `search_path` | `SET LOCAL search_path` inside the transaction (or per-checkout reset) | A leaked `search_path` on a pooled conn sends the next request to the wrong tenant's schema |
| DB-per-tenant | the connection itself | connection router / per-tenant pool keyed by tenant | Returning a connection to the wrong pool; caching a DSN derived from client input |

#### 3a. The connection-pooling trap (applies to RLS and schema strategies)
Connection poolers (the language pool, or pgbouncer in transaction/session mode) **reuse physical
connections across requests for different tenants.** If you set tenant state with plain `SET`
(session-scoped), it **persists onto the next checkout** — and the next request, possibly another
tenant, inherits it. This is a silent cross-tenant leak.

**Fix:** use **`SET LOCAL`** (transaction-scoped) and wrap every tenant-scoped unit of work in a
transaction, so the setting is automatically reset at commit/rollback. With pgbouncer in
*transaction* pooling mode, `SET LOCAL` is the only safe option (session-level `SET` is not
preserved as you'd expect and can leak). For schema-per-tenant, prefer setting `search_path`
explicitly per query/transaction and resetting on connection return — never assume a checked-out
connection has the right schema. Full Postgres specifics, the GUC template, and the pgbouncer
pattern are in `postgres-rls-patterns.md`.

---

## 4. The "forgot the tenant filter" failure mode (the #1 cross-tenant leak)

This is the failure this skill exists to make impossible-or-caught. Internalize how each strategy
behaves when the predicate is missing — because in real code it *will* eventually be missing.

**The vulnerable code (shared DB, no RLS, hand-written filter):**

```sql
-- A handler that should be tenant-scoped but isn't:
SELECT * FROM invoices WHERE id = $1;          -- no tenant predicate → returns ANY tenant's invoice
SELECT * FROM invoices;                         -- list endpoint → returns EVERY tenant's invoices
```

A subject from tenant A passes authentication, hits `GET /invoices/4192`, and the query — missing
`AND tenant_id = :tenant` — happily returns tenant B's invoice `4192`. Multiply across every
list/detail/update/delete endpoint and one omission leaks the whole table.

### How each strategy behaves on the SAME forgotten filter

| | Forgotten filter on a single-row read (`WHERE id = $1`) | Forgotten filter on a list (`SELECT * FROM invoices`) |
|---|---|---|
| **Shared DB, NO RLS (hand-filter)** | **LEAK** — returns any tenant's row. | **MASS LEAK** — returns every tenant's rows. |
| **Shared DB + RLS (forced + GUC set)** | **Safe** — RLS `USING (tenant_id = current_setting('app.current_tenant')::uuid)` filters it; returns the row only if it belongs to the current tenant, else 0 rows (clean 404). | **Safe** — RLS still applies; the list returns only the current tenant's rows even with no explicit `WHERE`. |
| **Schema-per-tenant (correct search_path)** | **Safe** — the query physically can only see the current schema's `invoices`. | **Safe** — same; the list is confined to one schema. |
| **Schema-per-tenant (WRONG search_path on a pooled conn)** | **LEAK** — reads the *other* tenant's schema entirely. | **MASS LEAK** — lists the other tenant's data. |
| **DB-per-tenant (correct connection)** | **Safe** — the row simply doesn't exist in this tenant's DB → 404. | **Safe** — confined to one DB. |
| **DB-per-tenant (WRONG connection)** | **LEAK** — but only one tenant's worth, and a wrong-connection bug is loud/rare vs a forgotten `WHERE`. | **LEAK** — one tenant's data. |

**The lesson the decision encodes:** RLS and physical separation turn *"forgot the predicate"* from
a leak into default-deny. Hand-filtering turns every developer into a single point of failure.
**This is the strongest argument for RLS as a backstop even when you also scope queries in app
code** — defense in depth: the scoped repository is the first line, RLS is the line that holds when
the first line has a hole.

### What the coverage gate does about it (Phase 4 linkage)
`check_authz_coverage.py` joins enumerated routes/queries (`enumerate_routes_and_queries.sh`)
against the matrix and **BLOCKS** on any tenant-scoped/object-level cell whose handler/query has no
detected tenant predicate **and** (for shared-DB) no RLS coverage. For RLS-backed tables it can be
satisfied by proven RLS (`FORCE` enabled — verifiable via the SQL in `postgres-rls-patterns.md`);
for schema/DB strategies it checks the connection/`search_path` is set per the propagation contract.
A forgotten filter on an RLS-forced table is a *style* finding (add the predicate for clarity +
index use), not a leak; a forgotten filter on a non-RLS hand-filtered table is a **hard block**.

---

## 5. Cross-tenant background work — re-establishing context off the request path

Tenant context derived from the request (§3) vanishes the moment you leave the request thread.
Anything that runs **without an incoming authenticated request** must **explicitly re-establish
tenant context** — this is a top source of leaks because the request-scoped guard isn't there.

| Off-request path | The risk | The pattern |
|---|---|---|
| **Background jobs / queue workers** | The job has no session; if it queries with no tenant set (and no RLS), it runs unscoped and can read/write across tenants. | Persist `tenant_id` **in the job payload** (server-set at enqueue, from the request's verified context). The worker re-establishes context at the start of processing: set the GUC / `search_path` / pick the routed connection from the payload's tenant — then run inside that scope. Never let a worker run a tenant query with the connection in its default/admin state. |
| **Cron / scheduled tasks that span tenants** | A nightly job legitimately iterates all tenants; if it shares one connection it can cross-contaminate, and a bug here touches everyone. | Loop **per tenant**, re-establishing context each iteration (new transaction + `SET LOCAL` per tenant, or per-tenant connection). Treat the cross-tenant loop itself as a privileged path: log it, and ensure the per-iteration scope is reset between tenants. |
| **Webhooks (inbound, e.g. Stripe/GitHub)** | The caller is a third party with no session; you must map the event to a tenant *before* touching tenant data, and you must not trust a tenant id in the payload blindly. | Verify the webhook signature, then map the external id (customer id, installation id) to your `tenant_id` via a **server-side lookup**, then establish context. Reject events that don't map to a known tenant. The mapping table itself is the trust anchor. |
| **Outbound integrations / data export** | Aggregating across tenants for a partner integration. | Same per-tenant scoping; never build a cross-tenant export by dropping the predicate "because it's internal." |
| **Admin/analytics jobs that genuinely need all tenants** | A real need to read every tenant (billing rollups, usage analytics). | Use an explicit, audited elevated path (a `BYPASSRLS` role for RLS, a union/warehouse for schema/DB) — recorded as a **waiver** in the matrix, run by a dedicated service identity, logged, and **never** reachable from a user-facing endpoint. |

> **The off-request invariant:** every code path that reads/writes tenant data either (a) runs
> inside an established tenant context, or (b) is an explicitly-modeled, audited cross-tenant path
> recorded as a waiver. There is no third category. "Internal" and "it's just a worker" are not
> exemptions.

---

## 6. Controlled cross-tenant / break-glass support access

Real systems need *some* cross-tenant access: support staff debugging a customer issue, billing
rollups, migrations. Done wrong this is the biggest super-IDOR in the product. Done right it's a
deliberate, audited, deny-by-default exception.

**The controlled break-glass contract:**

1. **Deny by default.** Support/admin roles have **no** cross-tenant access in the normal path.
   The matrix cell for a cross-tenant action is a *waiver*, not a bare `allow`.
2. **Explicit, server-derived elevation.** Cross-tenant access requires an explicit
   `context.break_glass` (or "impersonate tenant X") flag the **server** sets after checking the
   support user is authorized and recording *why*. Never a client-asserted header alone.
3. **Scoped to the target.** Elevation grants access to **one** named target tenant for the session
   — not "all tenants." Set the GUC / route the connection to that specific tenant.
4. **Audited.** Every cross-tenant access logs: who (support subject), what target tenant, what
   action, when, and the stated reason/ticket. The audit record is non-optional and tamper-evident.
5. **Recorded as a waiver.** The matrix records the cross-tenant cell as an explicit waiver
   (`authz/waivers.json`) with justification, so the coverage gate stays honest instead of silently
   passing a bare `allow`. See `policy-matrix-and-coverage.md` for the waiver mechanism.
6. **Probed.** Phase 5 must prove (a) a normal support user **cannot** cross tenants without
   break-glass (the deny test), and (b) break-glass access is in fact audited. A break-glass path
   with no audit, or one reachable without the server-set flag, is a finding.

> The wrong version of this is a global super-admin role with a token that bypasses every check and
> no audit — one stolen token = total breach. If you find it, scope it, gate it behind break-glass,
> audit it, and probe it (see `authz-models-rbac-abac-rebac.md` §6, the tenant-admin trap).

---

## 7. Per-strategy implementation checklists

Run the checklist for the strategy you chose. Each item is a yes/no a reviewer (or the gate) can
verify; a "no" is a finding.

### 7a. Shared DB + RLS checklist
- [ ] Every tenant-scoped table has a non-null `tenant_id` column with an index/composite index.
- [ ] `ENABLE ROW LEVEL SECURITY` **and** `FORCE ROW LEVEL SECURITY` on every tenant table
      (FORCE so the table owner / app role can't bypass — see `postgres-rls-patterns.md`).
- [ ] RLS policies cover **SELECT, INSERT, UPDATE, DELETE** (`USING` for reads/filters, `WITH CHECK`
      for writes so a row can't be inserted/updated into another tenant).
- [ ] Tenant set via `SET LOCAL app.current_tenant` **inside a transaction** every request (not
      plain `SET`); pooling configured per §3a.
- [ ] The app's DB role is **not** a superuser and does **not** have `BYPASSRLS` (a separate, audited
      role holds bypass for migrations/admin jobs only).
- [ ] Migrations run as a role that can DDL but the RUNTIME role is RLS-forced (migrations are a
      classic silent-bypass — verify the runtime path).
- [ ] A verification query asserts RLS enabled+forced on every tenant table (feeds the gate).
- [ ] A cross-tenant probe (set GUC to tenant A, `SELECT` tenant B's id → expect 0 rows) is in the
      regression suite.

### 7b. Schema-per-tenant checklist
- [ ] One schema per tenant, created from a versioned template (tables, indexes, constraints
      identical across schemas).
- [ ] `search_path` set **per request/transaction** to the subject's tenant schema, derived
      server-side; reset on connection return (mind the pooling trap, §3a).
- [ ] No query relies on the *default* `search_path`; a wrong/empty `search_path` must fail loudly,
      not silently hit a default schema.
- [ ] Migration tooling fans out across **all** schemas with partial-failure handling and a record
      of per-schema version (no silent skew).
- [ ] New-tenant onboarding creates the schema atomically and runs the full template; failure rolls
      back (no half-provisioned schema).
- [ ] Catalog size monitored (per-schema table counts × tenants); a plan exists for migrating to
      DB-per-tenant before schema/catalog bloat hurts.
- [ ] Cross-tenant probe: a request scoped to tenant A's schema cannot read tenant B's schema.

### 7c. DB-per-tenant checklist
- [ ] A connection router maps `tenant_id` → connection/DSN, keyed off server-derived tenant only.
- [ ] Per-tenant pools (or a routed pool) with bounded total connections; no client input ever
      builds a DSN.
- [ ] Migrations orchestrated across all tenant DBs with rollout control, per-DB version tracking,
      and partial-failure handling.
- [ ] Per-tenant backups, monitoring, and (if applicable) per-tenant KMS keys / region placement
      actually configured — the reason you chose this strategy.
- [ ] New-tenant provisioning is automated end-to-end (create DB, migrate, seed, register in the
      router) and idempotent/rollback-safe.
- [ ] A "wrong connection" guard: queries assert they're on the expected tenant DB (e.g. a sentinel
      row / DB-name check) so a routing bug fails loudly.
- [ ] Cross-tenant probe: a session for tenant A cannot reach tenant B's database.

---

## 8. Migration notes (moving between strategies)

You rarely pick the final strategy on day one. Common moves and their gotchas:

| Migration | Why teams do it | The hard parts |
|---|---|---|
| **Hand-filter shared DB → shared DB + RLS** | Close the forgotten-filter leak class without re-architecting. | Backfill/verify `tenant_id` is non-null everywhere; add policies; flip `FORCE RLS` behind a flag and run the cross-tenant probe in staging FIRST; ensure the runtime role isn't superuser/`BYPASSRLS`; fix any query that depended on seeing all tenants (move those to the audited bypass role). This is usually the **highest-ROI** migration and the one this skill pushes by default. |
| **Shared DB + RLS → schema-per-tenant** | Need stronger logical separation / per-tenant backup granularity. | Carve existing rows into per-tenant schemas (big data move); switch context from GUC to `search_path`; rebuild migration tooling to fan out; handle the cutover window where some tenants are migrated and some aren't (run both paths behind the tenant→strategy map). |
| **Shared/schema → DB-per-tenant** (often only for enterprise tier) | Contractual isolation, residency, per-tenant keys, noisy-neighbor SLAs. | Export per-tenant data into fresh DBs; stand up the connection router; rebuild migration/backup/monitoring as N-fold; usually done **selectively** (move only the tenants that pay for it → `tenancy.strategy: custom` with a `notes` map). |
| **DB-per-tenant → shared DB + RLS** (consolidation) | Too many small tenants; ops cost unsustainable. | Merge N DBs into one, **adding a `tenant_id` to every row** and re-keying foreign keys; risk of id collisions across tenants (re-map PKs); enable RLS before exposing the merged DB; long, careful, well-probed cutover. |

**Migration invariant:** never run the cutover without the cross-tenant probe (§4, §7) passing in
staging on the *new* strategy first, and record the migration as a ledger event. A migration that
silently changes the isolation boundary without re-proving isolation is exactly how leaks ship.

---

## 9. Worked example — the SAME query under all three strategies

**Domain (consistent with the rest of this skill):** multi-tenant invoicing SaaS. `invoice(id,
tenant_id, owner_id, amount, status)`. Subject Alice belongs to tenant `acme`. Use case: **list
invoices the subject may see** and **read one invoice by id**, both correctly tenant-scoped. Assume
`subject.tenant_id` was derived server-side per §3.

### 9a. Shared DB + RLS

```sql
-- Per request, inside a transaction (SET LOCAL so pooling can't leak it):
BEGIN;
SET LOCAL app.current_tenant = 'acme';

-- Policy (defined once at migration time; see postgres-rls-patterns.md):
--   CREATE POLICY tenant_isolation ON invoice
--     USING      (tenant_id = current_setting('app.current_tenant')::text)
--     WITH CHECK (tenant_id = current_setting('app.current_tenant')::text);
--   ALTER TABLE invoice ENABLE ROW LEVEL SECURITY;
--   ALTER TABLE invoice FORCE  ROW LEVEL SECURITY;

-- The application query can be written naturally; RLS scopes it:
SELECT id, amount, status FROM invoice;                 -- returns ONLY acme's invoices
SELECT id, amount, status FROM invoice WHERE id = $1;   -- returns the row only if it's acme's, else 0
COMMIT;
```
Even if a developer forgets the `WHERE tenant_id` clause, RLS guarantees acme-only. The
object-level (owner) check, when required, is still added on top: `... AND owner_id = $subject`.

### 9b. Schema-per-tenant

```sql
-- Per request, inside a transaction; search_path derived from server-side tenant:
BEGIN;
SET LOCAL search_path = "tenant_acme";

-- The same SQL now resolves `invoice` to tenant_acme.invoice physically:
SELECT id, amount, status FROM invoice;                 -- confined to tenant_acme's table
SELECT id, amount, status FROM invoice WHERE id = $1;   -- confined to tenant_acme's table
COMMIT;
```
The boundary is the `search_path`. The danger is a wrong/leaked `search_path` on a pooled
connection pointing at another tenant's schema — which is why it must be set per transaction and
never inherited.

### 9c. DB-per-tenant

```python
# Per request: pick the connection routed to the subject's tenant DB (server-derived tenant only).
conn = pool_for(subject.tenant_id)        # e.g. dsn "postgres://.../tenant_acme"
# The query carries no tenant predicate because the DATABASE is the boundary:
conn.execute("SELECT id, amount, status FROM invoice")               # only acme's DB has these rows
conn.execute("SELECT id, amount, status FROM invoice WHERE id = $1") # 404 if not in acme's DB
```
The boundary is the connection. The danger is a routing bug handing back the wrong tenant's
connection — guard with a sentinel check (§7c) so it fails loudly.

> **Notice across all three:** the *application query is nearly identical*; what differs is **where
> the tenant boundary is enforced** (engine policy / schema path / connection). That is the entire
> decision. The matrix cell is the same (`same-tenant`, or `owns+same-tenant` when owner-scoped);
> only the enforcement layer recorded in `authz-model.yaml` changes — exactly mirroring the
> model→enforcement separation in `authz-models-rbac-abac-rebac.md`.

---

## 10. Phase-0/1 output contract (what this reference feeds into `authz-model.yaml`)

When you finish here, the model file + ledger (`model.recorded` / `model.decided`) must capture:

1. **`tenancy.strategy`** — one of `shared-db-rls` | `schema-per-tenant` | `db-per-tenant` |
   `hybrid` (with a per-tier note) | `custom` (with justification). Bare `custom` without a note is
   invalid per `authz-model-schema.md`.
2. **`tenancy.context_source`** — where `tenant_id` is derived (verified token claim / DB lookup by
   subject id). Must be server-side; the schema rejects "request body/query/header".
3. **`tenancy.context_propagation`** — the mechanism per §3 (RLS GUC `SET LOCAL` / `search_path` /
   connection routing) and the pooling decision (§3a).
4. **Per-resource `tenant_scoped` flag** — which resources carry a tenant (almost all) vs the
   explicitly-marked global ones. This drives whether the matrix may use bare `allow` or must use
   `same-tenant`/`owns+same-tenant`.
5. **Cross-tenant/break-glass paths** (§6) recorded as **waivers**, not bare allows, with audit +
   justification.
6. **Off-request paths** (§5: jobs, cron, webhooks) noted, with how each re-establishes context.
7. **A written justification** for the strategy choice against §2's table (why not the cheaper /
   stronger option), for the attestation.

> **Hand-off:** if you chose **shared-db-rls**, go to `postgres-rls-patterns.md` for the exact DDL,
> the GUC template, the pooling/pgbouncer pattern, the `FORCE`/`BYPASSRLS` pitfalls, and the
> verification SQL the coverage gate consumes. For centralizing the scoped repository / composing
> with a PDP, see `enforcement-layers-and-centralization.md`. The cross-tenant probe that **proves**
> isolation (set context to tenant A, attempt to read tenant B → expect 0 rows / 404, never 200)
> lives in `redteam-probe-playbook.md` and must be green before Phase 7 attestation.
