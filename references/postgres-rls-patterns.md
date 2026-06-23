# Postgres Row-Level Security (RLS) Patterns

> **Load this when:** you chose **shared-DB + Postgres RLS** as the tenancy/enforcement strategy
> (Phase 1) and must implement it correctly (Phase 3), OR you need the verification queries that
> the coverage gate (Phase 4) keys on, OR a probe (Phase 5) needs to prove a cross-tenant read is
> actually blocked at the engine.
>
> **The single most important takeaway:** RLS is the only enforcement layer in this skill that is
> **default-deny at the database engine itself** — a query that *forgets* its tenant filter still
> returns zero rows instead of leaking another tenant's data. That property is the whole reason to
> use it. But it is silently defeated by three things: (1) the table **owner** and **superuser**
> bypass RLS unless you `FORCE` it; (2) connection **poolers** leak the per-session tenant variable
> across tenants unless you scope it with `SET LOCAL` inside a transaction; (3) a table with RLS
> *enabled but no policy* denies **everything**, which looks like "RLS is broken" and tempts people
> to disable it. Get those three right and RLS is the strongest backstop you can ship. Get any one
> wrong and you have a false sense of security that is worse than no RLS at all.

---

## 1. RLS fundamentals — the exact mechanics

Row-Level Security lets the database filter which **rows** a role may `SELECT`/`INSERT`/`UPDATE`/
`DELETE`, evaluated as a predicate on every row touched. It is enforced by the engine, below the
ORM, below the app, below any forgotten `WHERE` clause.

### The four moving parts

| Statement | What it does | Gotcha |
|---|---|---|
| `ALTER TABLE t ENABLE ROW LEVEL SECURITY;` | Turns RLS on. With RLS enabled and **no policy**, all access is **denied** (deny-by-default). | Enabling RLS does **not** restrict the table **owner** or a `BYPASSRLS` role — see §4. |
| `ALTER TABLE t FORCE ROW LEVEL SECURITY;` | Makes RLS apply **even to the table owner**. | **You almost always need this.** Without it, the migration/ORM role (often the table owner) sees every row. This is the #1 RLS misconfiguration. |
| `CREATE POLICY ... USING (predicate)` | Filters which existing rows are **visible/affected** by `SELECT`/`UPDATE`/`DELETE`. | A row the `USING` predicate rejects is simply **invisible** — `SELECT` returns 0 rows, `UPDATE`/`DELETE` affect 0 rows (no error). |
| `CREATE POLICY ... WITH CHECK (predicate)` | Validates rows being **written** by `INSERT`/`UPDATE` (the *new* row image). | Violating `WITH CHECK` raises an **error** (`new row violates row-level security policy`). |

### `USING` vs `WITH CHECK` — the distinction that breaks people

- **`USING`** = "which rows can you *see / touch*." Applies to `SELECT`, and to the rows an
  `UPDATE`/`DELETE` is *allowed to read in order to modify*.
- **`WITH CHECK`** = "what may the resulting row *look like* after a write." Applies to the **new**
  row image of `INSERT` and `UPDATE`.

| Command | `USING` applies to | `WITH CHECK` applies to |
|---|---|---|
| `SELECT` | yes (visible rows) | — |
| `INSERT` | — | yes (new row) |
| `UPDATE` | yes (rows it may target) | yes (the post-update row image) |
| `DELETE` | yes (rows it may delete) | — |

> **The classic trap:** you write a tenant `USING` policy but **no** `WITH CHECK`. Reads are
> isolated, but a user can `INSERT` a row with **another tenant's** `tenant_id`, or `UPDATE` a row
> to *move it into* another tenant. Always pair them. If you write `WITH CHECK` and omit it on an
> `UPDATE`, Postgres defaults the `WITH CHECK` to the `USING` expression — but **be explicit**; do
> not rely on the default for security-critical policies.

### Multiple policies combine permissively by default
Two policies on the same command are **OR**-ed (a row is visible if *any* `PERMISSIVE` policy
allows it). Postgres 10+ also supports `AS RESTRICTIVE` policies, which are **AND**-ed (a row must
satisfy *every* restrictive policy). Use restrictive policies to add a hard floor (e.g. "always
same tenant") under more permissive feature policies.

```sql
-- Permissive: members see their own rows, admins see all in-tenant (OR-ed together)
CREATE POLICY p_member_self ON invoice FOR SELECT USING (owner_id = current_user_id());
CREATE POLICY p_admin_tenant ON invoice FOR SELECT USING (current_user_role() = 'admin');

-- Restrictive: NOTHING is ever visible outside the tenant, no matter what the above say (AND-ed)
CREATE POLICY p_tenant_floor ON invoice AS RESTRICTIVE FOR ALL
  USING (tenant_id = current_tenant_id());
```

---

## 2. The tenant-scoping policy template (session GUC pattern)

The canonical shared-DB pattern: the app sets a **session variable** (a GUC — Grand Unified
Configuration setting) naming the current tenant, and policies read it. The app connects as a
**non-owner, non-superuser** application role so RLS actually applies.

### 2a. Settings reader — a `STABLE` function that fails closed

```sql
-- Reads the per-transaction tenant id. Fails CLOSED: if unset, returns NULL,
-- and `tenant_id = NULL` is never true, so zero rows are visible.
-- `true` second arg = "missing setting -> return '' instead of erroring".
CREATE OR REPLACE FUNCTION current_tenant_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_tenant', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION current_user_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_user', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION current_user_role() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(NULLIF(current_setting('app.current_role', true), ''), 'none')
$$;
```

> **Why `NULLIF(..., true)` and not bare `current_setting('app.current_tenant')`?** The bare form
> **raises an error** when the setting is unset. That error propagates as a 500 — which is
> annoying, but more importantly some frameworks swallow it or retry on a *different* pooled
> connection that *does* have a stale value. The `true` (missing_ok) form plus `NULLIF` turns
> "unset" into `NULL`, and `tenant_id = NULL` is `UNKNOWN` → row filtered out. **Unset must mean
> "see nothing," never "see everything."**

### 2b. The per-table policy template

```sql
-- Apply to EVERY tenant-scoped table. tenant_id must be NOT NULL.
ALTER TABLE invoice ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoice FORCE  ROW LEVEL SECURITY;   -- <-- do not omit this

-- Read/modify only your own tenant's rows.
CREATE POLICY tenant_isolation_select ON invoice
  FOR SELECT USING (tenant_id = current_tenant_id());

CREATE POLICY tenant_isolation_modify ON invoice
  FOR ALL                                              -- INSERT/UPDATE/DELETE
  USING      (tenant_id = current_tenant_id())         -- rows you may target
  WITH CHECK (tenant_id = current_tenant_id());        -- rows you may produce
```

> `FOR ALL` covers `INSERT`, `UPDATE`, `DELETE` (and `SELECT`, but the dedicated `FOR SELECT`
> policy is clearer and lets you diverge later, e.g. softer read rules). Keeping them separate
> documents intent and survives future edits better than one mega-policy.

### 2c. Setting the GUC per request (this is where pooling matters — see §3)

```sql
BEGIN;
SET LOCAL app.current_tenant = '8f1c...uuid';   -- scoped to THIS transaction only
SET LOCAL app.current_user   = 'a02d...uuid';
SET LOCAL app.current_role   = 'member';
-- ... all queries for this request run here, RLS-filtered ...
COMMIT;   -- or ROLLBACK; SET LOCAL is discarded either way
```

### 2d. Object-level (ownership) on top of tenant scoping
RLS gives you **tenant** isolation cheaply and by default. **Object-level ownership** (kills
horizontal IDOR *within* a tenant) can also live in RLS, but is often better expressed in the app's
scoped query so the matrix cell `owns+same-tenant` is auditable per handler. If you do put it in
RLS, use a restrictive policy so it can't be OR-ed away:

```sql
-- Within-tenant ownership floor: a member only sees their own invoices;
-- admins (in-tenant) see all. Restrictive => AND-ed with tenant isolation.
CREATE POLICY owner_or_admin ON invoice AS RESTRICTIVE FOR SELECT
  USING (
    owner_id = current_user_id()
    OR current_user_role() = 'admin'
  );
```

> Decide *once* where the object-level check lives (RLS vs scoped repository) and record it in
> `authz-model.yaml`, so the coverage gate looks in the right place. See
> `object-level-and-ownership-checks.md`.

---

## 3. The connection-pooling trap (the #1 way RLS leaks in production)

This is the failure that turns correct RLS policies into a cross-tenant breach. Read it twice.

### The mechanism
A GUC set with plain `SET app.current_tenant = ...` (no `LOCAL`) persists for the **lifetime of
the database session**. In a pooled setup (pgbouncer, the app's own pool, serverless connection
reuse), one **physical connection** is handed to many **logical requests** for **different
tenants**. Request A sets `app.current_tenant = A` and returns the connection to the pool *without
resetting it*. Request B for tenant **B** gets that same connection, **never sets the GUC** (or its
`SET` fails), and now runs with tenant **A**'s context — and RLS dutifully shows it tenant **A**'s
data. The policies are perfect; the *binding of context to request* is broken.

### The fix: `SET LOCAL` inside an explicit transaction, every request

```text
per request:
  acquire pooled connection
  BEGIN
    SET LOCAL app.current_tenant = <tenant from verified session>
    SET LOCAL app.current_user   = <user from verified session>
    ... run all queries for this request ...
  COMMIT  (or ROLLBACK)
  release connection   -- SET LOCAL state is automatically gone
```

`SET LOCAL` is scoped to the surrounding transaction and is **automatically discarded** at
`COMMIT`/`ROLLBACK`, so the next borrower of the connection starts clean. **There is no
"forgot-to-reset" window.** This is the only safe pattern with pooling.

### pgbouncer-specific rules

| pgbouncer `pool_mode` | Safe for RLS-via-GUC? | Why |
|---|---|---|
| `session` | Safe-ish, but wasteful | One server connection per client connection; GUC state is private but you lose pooling benefits. Still **use `SET LOCAL`** so it resets between requests on the same client connection. |
| `transaction` | **Safe — and recommended** with `SET LOCAL` | A server connection is bound to a client only for the duration of a transaction. `SET LOCAL` lives and dies with that transaction. **This is the correct combination.** |
| `statement` | **Unsafe** for this pattern | Each statement may go to a different server connection; you cannot keep GUC + queries on the same connection. Do not use with RLS-via-GUC. |

> **Rule:** with pgbouncer, run `pool_mode = transaction` and set the tenant GUC with `SET LOCAL`
> inside the same transaction as your queries. Never `SET` (session-level). Never assume a
> connection is clean.

### Belt-and-suspenders: a `RESET ALL` safety net
If your driver/pool supports a "reset on release" hook (many do), configure it to run `DISCARD ALL`
or `RESET ALL` when a connection returns to the pool. This is a **second** line of defense, not a
substitute for `SET LOCAL` — a crash mid-request can skip the reset, whereas transaction-scoped
`SET LOCAL` cannot leak.

### Stack-specific wiring (first-class stacks)

```python
# FastAPI + SQLAlchemy: per-request session bound to one transaction with SET LOCAL.
from sqlalchemy import text

async def db_session_for_request(tenant_id: str, user_id: str):
    async with engine.connect() as conn:
        async with conn.begin():                       # one transaction == one SET LOCAL scope
            await conn.execute(
                text("SET LOCAL app.current_tenant = :t"), {"t": tenant_id}
            )
            await conn.execute(
                text("SET LOCAL app.current_user = :u"), {"u": user_id}
            )
            yield conn                                  # all request queries run here
        # commit/rollback discards SET LOCAL automatically
```

```sql
-- Django: set in a per-request transaction (e.g. middleware wrapping the view in atomic()).
-- with transaction.atomic():
--     cursor.execute("SET LOCAL app.current_tenant = %s", [tenant_id])
--     ... ORM queries ...
-- Note: Django's ORM does NOT add the tenant filter; RLS does. The app connects as a
-- NON-superuser, NON-owner role or RLS is bypassed (see §4).
```

```javascript
// Node/Express/Nest with node-postgres pool: check out ONE client, transact, SET LOCAL.
const client = await pool.connect();
try {
  await client.query('BEGIN');
  await client.query('SET LOCAL app.current_tenant = $1', [tenantId]); // parameterized
  await client.query('SET LOCAL app.current_user   = $1', [userId]);
  // ... all request queries on THIS client ...
  await client.query('COMMIT');
} catch (e) {
  await client.query('ROLLBACK');
  throw e;
} finally {
  client.release(); // SET LOCAL already discarded by COMMIT/ROLLBACK
}
```

> **Parameterize the GUC value.** `SET LOCAL app.current_tenant = $1` with a bound parameter avoids
> a SQL-injection path through the tenant id. Do not string-concatenate the tenant id into the
> `SET` statement. (Note: some drivers don't allow parameters in `SET`; in that case use
> `set_config('app.current_tenant', $1, true)` — the `true` = is_local, equivalent to `SET LOCAL`.)

```sql
-- Driver-portable, parameterizable equivalent of SET LOCAL:
SELECT set_config('app.current_tenant', $1, true);   -- true = local to transaction
```

---

## 4. BYPASSRLS, superuser, and table-owner pitfalls

RLS has **three** standing bypasses. Any one of them silently turns your policies off.

| Who bypasses RLS | When | The fix |
|---|---|---|
| **Superuser** (`rolsuper`) | Always — superusers ignore all RLS. | **Never run the app as a superuser.** App connects as a dedicated least-privilege role. |
| **Role with `BYPASSRLS`** attribute | Always, for that role. | Don't grant `BYPASSRLS` to the app role. Reserve it for explicit, audited maintenance jobs. |
| **The table OWNER** | Unless `FORCE ROW LEVEL SECURITY` is set. | **`ALTER TABLE t FORCE ROW LEVEL SECURITY;`** and/or have the app connect as a role that is *not* the table owner. |

### Why this is *the* gotcha for migrations and ORMs
Migrations are typically run by a privileged role that often **owns** the tables (it created them).
ORMs frequently connect as that **same** owner role. Result: in development everything "works" and
RLS appears enabled, but the application is reading through the owner bypass and **RLS is doing
nothing**. You discover this only when a cross-tenant probe returns 200 with another tenant's data.

### The correct role topology

```sql
-- Role that OWNS the schema and runs migrations (DDL). Owns tables -> would bypass RLS,
-- so we never serve traffic as this role.
CREATE ROLE app_migrator LOGIN PASSWORD :'migrator_pw';   -- pw injected by secrets mgr, not literal

-- Least-privilege role the APPLICATION connects as. NOT owner, NOT superuser, NO BYPASSRLS.
CREATE ROLE app_runtime  LOGIN PASSWORD :'runtime_pw' NOBYPASSRLS;

-- Grant runtime only DML on tenant tables (no DDL, no ownership).
GRANT USAGE ON SCHEMA public TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;
```

> Even with this split, **still set `FORCE ROW LEVEL SECURITY`** on every tenant table. Belt and
> suspenders: `FORCE` protects you if someone later runs the app as the owner by mistake, and it
> means the owner's own ad-hoc `psql` queries are also tenant-filtered (preventing accidental
> cross-tenant exports during ops work). The only place you'd *want* the owner to see all rows is a
> deliberate, audited maintenance session — do that by temporarily connecting as a role with
> `BYPASSRLS`, never by leaving `FORCE` off.

### `RLS enabled but no policy` = total denial (not a bug)
A table with `ENABLE ROW LEVEL SECURITY` and **zero policies** denies *all* access to non-bypassing
roles. This is correct deny-by-default behavior, but it surprises people who enable RLS and forget
the policy, then "fix" it by disabling RLS. **The fix is to add the policy, never to disable RLS.**

---

## 5. Performance — RLS is a predicate, treat it like one

An RLS policy is just an extra predicate `AND`-ed into every query's `WHERE`. Its cost is the cost
of that predicate. The two things that matter:

1. **Index the tenant column.** Every tenant-scoped table needs an index leading with `tenant_id`.
   Because *every* RLS-filtered query includes `tenant_id = current_tenant_id()`, the planner can
   use it — but only if the index exists and the function is `STABLE` (so the planner evaluates it
   once per query, not per row).

   ```sql
   CREATE INDEX idx_invoice_tenant ON invoice (tenant_id);
   -- Even better: composite indexes that lead with tenant_id so the most common
   -- per-tenant queries are covered, e.g. "this tenant's invoices by created_at":
   CREATE INDEX idx_invoice_tenant_created ON invoice (tenant_id, created_at DESC);
   ```

2. **Mark the settings functions `STABLE`, not `VOLATILE`.** `current_setting()` doesn't change
   within a statement, so `STABLE` lets the planner evaluate `current_tenant_id()` once and treat
   it as a constant — enabling index use. A `VOLATILE` function would be re-evaluated per row and
   defeat the index. (The functions in §2a are already `STABLE`.)

3. **Keep policy predicates sargable.** A policy like
   `USING (tenant_id = current_tenant_id())` is index-friendly. A policy that wraps the column in a
   function (`USING (lower(tenant_id::text) = ...)`) or does a subquery per row is not. Prefer a
   direct column comparison; if you need membership (`tenant_id IN (SELECT ...)`), ensure the
   subquery is itself indexed and consider a `STABLE` helper.

4. **Verify with `EXPLAIN`.** The RLS predicate shows up in the plan. Confirm the tenant index is
   used and there's no per-row function call:

   ```sql
   SET LOCAL app.current_tenant = '8f1c...uuid';
   EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM invoice WHERE status = 'open';
   -- expect: Index Scan / Bitmap Index Scan using idx_invoice_tenant(_*), not Seq Scan
   ```

> **Rule of thumb:** RLS rarely *adds* cost over a well-written manual tenant filter, because it
> *is* the tenant filter — just enforced by the engine. The performance risk is forgetting the
> tenant index, not RLS itself.

---

## 6. Verification queries (these feed the coverage gate, Phase 4)

The coverage gate must be able to **assert at the database level** that every tenant table is
actually protected. These read-only queries are the source of truth — run them from
`check_authz_coverage.py` (or a DB-check helper) and treat any nonempty "offenders" result as a
**hard gate failure**.

### 6a. Every tenant table has RLS ENABLED **and** FORCED

```sql
-- Offenders: tables that should be tenant-scoped but are missing RLS or FORCE.
-- Define "tenant-scoped" as: the table has a tenant_id column.
SELECT c.relname AS table_name,
       c.relrowsecurity   AS rls_enabled,
       c.relforcerowsecurity AS rls_forced
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'r'                               -- ordinary tables
  AND EXISTS (                                      -- has a tenant_id column
    SELECT 1 FROM information_schema.columns col
    WHERE col.table_schema = 'public'
      AND col.table_name   = c.relname
      AND col.column_name  = 'tenant_id'
  )
  AND (c.relrowsecurity = false                     -- RLS not enabled, OR
       OR c.relforcerowsecurity = false)            -- enabled but not forced
ORDER BY table_name;
-- EXPECTED RESULT: zero rows. Any row here is a coverage-gate BLOCK.
```

### 6b. Every RLS-enabled tenant table actually has at least one policy

```sql
-- Offenders: RLS enabled but NO policy (denies everything -> someone will "fix" by disabling).
SELECT c.relname AS table_name
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'r'
  AND c.relrowsecurity = true
  AND NOT EXISTS (SELECT 1 FROM pg_policies p
                  WHERE p.schemaname = 'public' AND p.tablename = c.relname)
ORDER BY table_name;
-- EXPECTED RESULT: zero rows.
```

### 6c. Inspect the policies that exist (audit their predicates)

```sql
-- Human-readable dump of every policy: confirm USING/WITH CHECK reference the tenant GUC.
SELECT tablename, policyname, cmd, permissive, qual AS using_expr, with_check AS check_expr
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, cmd, policyname;
-- Audit: every tenant table's policy `qual`/`with_check` must contain current_tenant_id()
-- (or equivalent). A policy whose USING is `true` or has no tenant term is a finding.
```

### 6d. The app runtime role is not a bypass risk

```sql
-- The role the application connects as must NOT be superuser and must NOT have BYPASSRLS.
SELECT rolname, rolsuper, rolbypassrls
FROM pg_roles
WHERE rolname = 'app_runtime';
-- EXPECTED: rolsuper = false AND rolbypassrls = false. Anything else is a BLOCK.
```

> Record the result of 6a–6d in the ledger as part of `coverage.passed`. If 6a or 6b returns any
> row, or 6d shows a bypass, the coverage gate **must exit nonzero** — RLS that is "configured" but
> bypassed is exactly the false-security case this skill exists to catch.

---

## 7. Worked example — full DDL + a cross-tenant SELECT that RLS blocks

A complete, runnable 3-table schema (`tenant`, `app_user`, `invoice`) with correct RLS, then a
demonstration that the isolation actually holds. This is the kind of artifact the probe in Phase 5
turns into a permanent regression test.

### 7a. Schema + RLS

```sql
-- ---------- roles ----------
-- (Run once. In real ops the passwords come from a secrets manager, not literals.)
CREATE ROLE app_runtime LOGIN NOBYPASSRLS;   -- application connects as this; NOT owner, NOT super

-- ---------- settings functions (see §2a) ----------
CREATE OR REPLACE FUNCTION current_tenant_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_tenant', true), '')::uuid $$;
CREATE OR REPLACE FUNCTION current_user_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_user', true), '')::uuid $$;

-- ---------- tables ----------
CREATE TABLE tenant (
  id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL
);

CREATE TABLE app_user (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenant(id),
  email     text NOT NULL,
  role      text NOT NULL DEFAULT 'member' CHECK (role IN ('member','admin')),
  UNIQUE (tenant_id, email)
);

CREATE TABLE invoice (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid NOT NULL REFERENCES tenant(id),
  owner_id   uuid NOT NULL REFERENCES app_user(id),
  amount_cents bigint NOT NULL,
  status     text NOT NULL DEFAULT 'open'
);

-- ---------- indexes (see §5) ----------
CREATE INDEX idx_app_user_tenant ON app_user (tenant_id);
CREATE INDEX idx_invoice_tenant  ON invoice  (tenant_id);
CREATE INDEX idx_invoice_owner   ON invoice  (tenant_id, owner_id);

-- ---------- grants ----------
GRANT USAGE ON SCHEMA public TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime;

-- ---------- RLS: enable + FORCE on every tenant table ----------
ALTER TABLE app_user ENABLE ROW LEVEL SECURITY;  ALTER TABLE app_user FORCE ROW LEVEL SECURITY;
ALTER TABLE invoice  ENABLE ROW LEVEL SECURITY;  ALTER TABLE invoice  FORCE ROW LEVEL SECURITY;
-- (tenant table: typically NOT app-readable as a list; if it is, scope it to id = current_tenant_id())
ALTER TABLE tenant   ENABLE ROW LEVEL SECURITY;  ALTER TABLE tenant   FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON tenant FOR SELECT USING (id = current_tenant_id());

-- ---------- policies: tenant isolation (read + write) ----------
CREATE POLICY u_tenant_sel ON app_user FOR SELECT
  USING (tenant_id = current_tenant_id());
CREATE POLICY u_tenant_mod ON app_user FOR ALL
  USING (tenant_id = current_tenant_id())
  WITH CHECK (tenant_id = current_tenant_id());

CREATE POLICY i_tenant_sel ON invoice FOR SELECT
  USING (tenant_id = current_tenant_id());
CREATE POLICY i_tenant_mod ON invoice FOR ALL
  USING (tenant_id = current_tenant_id())
  WITH CHECK (tenant_id = current_tenant_id());

-- ---------- optional within-tenant ownership floor (restrictive, AND-ed) ----------
-- members see only their own invoices; admins see all in-tenant.
CREATE POLICY i_owner_floor ON invoice AS RESTRICTIVE FOR SELECT
  USING (
    owner_id = current_user_id()
    OR (SELECT role FROM app_user WHERE id = current_user_id()) = 'admin'
  );
```

### 7b. Seed two tenants (run as the owner/migrator — a deliberate admin action; the app never seeds)

```sql
-- Acme tenant + user + invoice
INSERT INTO tenant (id, name) VALUES ('11111111-1111-1111-1111-111111111111','Acme');
INSERT INTO app_user (id, tenant_id, email, role)
  VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
          '11111111-1111-1111-1111-111111111111','alice@acme.test','member');
INSERT INTO invoice (id, tenant_id, owner_id, amount_cents)
  VALUES ('a1111111-1111-1111-1111-111111111111',
          '11111111-1111-1111-1111-111111111111',
          'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 50000);

-- Globex tenant + user + invoice
INSERT INTO tenant (id, name) VALUES ('22222222-2222-2222-2222-222222222222','Globex');
INSERT INTO app_user (id, tenant_id, email, role)
  VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
          '22222222-2222-2222-2222-222222222222','bob@globex.test','member');
INSERT INTO invoice (id, tenant_id, owner_id, amount_cents)
  VALUES ('b2222222-2222-2222-2222-222222222222',
          '22222222-2222-2222-2222-222222222222',
          'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 99000);
```

### 7c. The proof — run as `app_runtime`, the cross-tenant read returns ZERO rows

```sql
-- Connect as app_runtime (NOT owner/superuser), then act as Alice @ Acme.
BEGIN;
  SET LOCAL app.current_tenant = '11111111-1111-1111-1111-111111111111';  -- Acme
  SET LOCAL app.current_user   = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';  -- Alice

  -- Sees own tenant's invoice:
  SELECT id, tenant_id, amount_cents FROM invoice;
  --  -> 1 row:  a1111111... / Acme / 50000

  -- The IDOR attempt: explicitly ask for Globex's invoice BY ID, no tenant filter in the query.
  SELECT id, tenant_id, amount_cents FROM invoice
   WHERE id = 'b2222222-2222-2222-2222-222222222222';
  --  -> 0 ROWS.  RLS filtered it. The forgotten/abused tenant filter cannot leak Globex's data.

  -- The cross-tenant WRITE attempt is rejected outright:
  INSERT INTO invoice (tenant_id, owner_id, amount_cents)
    VALUES ('22222222-2222-2222-2222-222222222222',   -- trying to write INTO Globex
            'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 1);
  --  -> ERROR: new row violates row-level security policy for table "invoice"
COMMIT;
```

> **What this proves and why it is the whole point:** the malicious `SELECT ... WHERE id =
> '<other-tenant-invoice>'` is *exactly* the query a developer would write if they forgot the
> tenant filter, or that an attacker forces via IDOR. Under RLS it returns **0 rows**, not the
> data. Under an app-only scoped-repository approach, that same forgotten filter would have leaked
> the row. That default-deny-at-the-engine property is why RLS is the recommended **backstop** for
> shared-DB tenancy. The probe playbook (`redteam-probe-playbook.md`) wraps exactly this assertion
> ("user/tenant B requesting tenant A's id gets 0 rows / 404, never 200 with A's data") into a
> permanent regression test.

### 7d. The negative control — prove RLS is *actually on* (catch the owner-bypass false positive)
A green cross-tenant test is meaningless if you accidentally ran it as the owner/superuser (who
bypasses RLS and *also* would see correctly only because of your `WHERE` — or incorrectly without
it). Always confirm you are running as the constrained role:

```sql
SELECT current_user, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS is_super;
-- EXPECTED while testing isolation: current_user = 'app_runtime', is_super = false.
-- If is_super = true or current_user owns the tables, FORCE must be on OR your test is invalid.
```

---

## 8. Background jobs, migrations, and break-glass (off the request path)

RLS-via-GUC depends on the tenant context being set. Anything that runs **outside** a normal
request must re-establish it deliberately.

| Off-request context | Risk | Correct handling |
|---|---|---|
| **Background / queue workers** | No HTTP session → no GUC → either deny-all (if functions fail closed) or, worse, a stale GUC from a reused connection. | The job payload must carry the `tenant_id`; the worker opens its own transaction and `SET LOCAL app.current_tenant` from the **payload's** tenant before any query. Never inherit a pooled connection's GUC. See `tenant-isolation-strategies.md`. |
| **Cross-tenant batch jobs** (e.g. nightly rollup over all tenants) | Tempting to run as a `BYPASSRLS` role and touch every tenant. | Loop per-tenant, setting the GUC each iteration, staying under RLS. Use a `BYPASSRLS`/owner connection only for genuinely global maintenance, and **audit** it. |
| **Migrations / DDL** | Run as the owner (which bypasses RLS unless forced) — fine for DDL, dangerous if the same role serves traffic. | Run migrations as `app_migrator` (owner). Serve traffic as `app_runtime` (non-owner, `NOBYPASSRLS`). Keep them separate (see §4). |
| **Break-glass / support access** (a `support` role reading any tenant) | A standing cross-tenant bypass is a single stolen credential away from a full breach. | Deny by default. Grant cross-tenant read only via an explicit, audited path: temporarily connect as a `BYPASSRLS` role (or set a special GUC a restrictive policy honors only with a logged reason), record subject + reason + target tenant, and mark it a **waiver** in the matrix so the coverage gate stays honest. |
| **Webhooks / inbound events** | The external caller's "tenant" claim is untrusted. | Map the webhook to a tenant via a server-side lookup (e.g. the endpoint's secret/signing key → tenant), then `SET LOCAL` that derived tenant. Never trust a tenant id in the webhook body. |

---

## 9. RLS implementation checklist (Phase 3 exit for the RLS strategy)

Run through this before recording `enforcement.applied` and proceeding to the coverage gate. Every
item must be a "yes."

- [ ] Every tenant-scoped table has a **`tenant_id NOT NULL`** column (NULL tenant = invisible =
      orphaned rows; enforce NOT NULL).
- [ ] Every tenant-scoped table has **`ENABLE ROW LEVEL SECURITY`** *and* **`FORCE ROW LEVEL
      SECURITY`** (verify with §6a — expect zero offenders).
- [ ] Every such table has **both** a read policy (`USING` on the tenant) **and** a write policy
      (`WITH CHECK` on the tenant) so cross-tenant `INSERT`/`UPDATE` is rejected (§6b/§6c).
- [ ] The settings functions are **`STABLE`** and **fail closed** (unset GUC → `NULL` → 0 rows),
      not erroring or defaulting to a real tenant (§2a).
- [ ] The application connects as a role that is **not superuser**, **not the table owner**, and
      has **`NOBYPASSRLS`** (verify with §6d) (§4).
- [ ] Migrations run as a **separate** owner/migrator role, never the runtime role (§4/§8).
- [ ] The tenant GUC is set with **`SET LOCAL`** (or `set_config(..., true)`) inside the **same
      transaction** as the request's queries — **never** session-level `SET` (§3).
- [ ] If using **pgbouncer**, `pool_mode = transaction` (not `statement`); optional `DISCARD ALL`
      on connection release as a second layer (§3).
- [ ] The tenant GUC value is **parameterized/bound**, not string-concatenated (§3).
- [ ] Every tenant column is **indexed** (lead with `tenant_id`), and `EXPLAIN` confirms the index
      is used under the RLS predicate (§5).
- [ ] **Background jobs / webhooks / cross-tenant batch** set the GUC explicitly from a trusted,
      server-derived tenant — never inherit a pooled connection's context (§8).
- [ ] A **negative control** confirms RLS is genuinely active (test runs as `app_runtime`, not as
      owner/superuser) before any cross-tenant probe is trusted (§7d).
- [ ] The cross-tenant proof (§7c: another tenant's id returns **0 rows**; cross-tenant write
      **errors**) is captured as a probe and slated for the regression suite (Phase 5/6).

> **Hand-off:** with this checklist green, the verification queries in §6 feed
> `check_authz_coverage.py` (Phase 4), and the §7c proof becomes a probe in
> `redteam-probe-playbook.md` (Phase 5/6). RLS is your **default-deny backstop**, not your *only*
> layer — keep the route-level RBAC guard and, where the matrix says `owns+same-tenant`, the
> object-level ownership check (`object-level-and-ownership-checks.md`). Defense in depth: RLS
> catches the *forgotten* filter; the scoped query and route guard catch the rest, and all three
> are measured against the same policy matrix.
