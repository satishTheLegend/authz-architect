# Red-Team Probe Playbook

> **Load this when:** you are in Phase 5 (adversarial red-team) or Phase 6 (remediate &
> re-verify) — building, running, and then permanently committing the probes that *prove* an
> authorization hole exists, then prove it is closed. This is the half of the loop that turns
> "I added an ownership check, trust me" into "here is the request that leaked Alice's invoice on
> the unfixed code, and here is the same request returning `404` after the fix, wired into the
> test runner so it can never silently regress."
>
> **The one principle that governs everything here:** a probe that **passes on the unfixed code
> proves nothing.** Every probe must first *demonstrate the leak* (red on vulnerable code), then
> go green after remediation. A probe that was green from the start is a broken probe and must
> never be counted toward `redteam.green` or attestation. `run_redteam_suite.sh` enforces this
> with a broken-probe guard; you must honor it too.

---

## 0. Where this fits — the proof chain

```
matrix cell (owns+same-tenant, object-level=yes)        ← references/policy-matrix-and-coverage.md
   └─> coverage gate flags the handler as object-level   ← scripts/check_authz_coverage.py (Phase 4)
        └─> probe generator emits a concrete attack       ← scripts/generate_idor_probes.py (Phase 5)
             └─> red-team runner executes it red, fix, green
                  └─> probe committed as regression test   ← scripts/run_redteam_suite.sh (Phase 6)
                       └─> ledger redteam.green → ATTESTATION.md (Phase 7)
```

You do **not** invent probes from intuition. The matrix says which cells are object-level/tenant
sensitive; the routes inventory says which handlers serve them; the generator turns that into
attacks; this playbook tells you the *shape* of each attack, the assertion, and what red vs green
looks like. The vuln definitions and root causes live in
`references/idor-and-broken-access-control-catalog.md`; this file is the operational how-to.

---

## 1. Probe taxonomy — the five families you must cover

Every authz finding this skill ships reduces to one of five probe families. Each probe is a tuple:
**(setup, manipulated request, assertion, red-result, green-result)**. For each family below:
*setup* = the two-tenant/two-user fixture state (see §4); *manipulation* = exactly what the
attacker changes; *assertion* = what a correct server must return; *red* = what the vulnerable
server returns (proving the hole); *green* = the same probe after the fix.

### 1.1 Horizontal IDOR (id-swap) — same role, another subject's object

The canonical OWASP A01 hole. Two users with the **same** role; one reads/writes/deletes the
other's object by changing a client-supplied id.

| Field | Value |
|---|---|
| **Setup** | Tenant T1: Alice owns `INV-A1`. T1 also has Carol (same `member` role) owning `INV-C1`. |
| **Manipulation** | As Carol (valid session), request Alice's id: `GET /invoices/INV-A1`. Only the path id changes; auth header is Carol's real token. |
| **Assertion** | `404` (existence hidden — see object-level ref §6) or `403`, body contains **none** of Alice's invoice fields. |
| **Red (vulnerable)** | `200` + Alice's invoice JSON. **Leak demonstrated.** |
| **Green (fixed)** | `404`. And the control probe — Alice reading `INV-A1` — still returns `200` (no over-deny). |

Must be repeated for **read, update, and delete** (IDOR is not read-only):

```
as Carol: GET    /invoices/INV-A1            expect 404   red→200 (read leak)
as Carol: PATCH  /invoices/INV-A1 {amount:1} expect 404   red→200 (silent write to Alice's row)
as Carol: DELETE /invoices/INV-A1            expect 404   red→204 (destructive — Alice's row gone)
```

> The DELETE probe is **read-after-write verified**: after the attacker's DELETE, re-fetch as
> Alice and assert the row still exists. A `204` alone is ambiguous (the fix returns `404` for
> 0 rows affected — see object-level ref §9.3); confirm the row survived.

### 1.2 Vertical privilege escalation — lower role performing a higher-role action

A subject with a *lower* role invokes an action reserved for a *higher* role (route/function-level
control missing or only enforced client-side).

| Field | Value |
|---|---|
| **Setup** | T1: Alice = `member`, Dave = `admin`. Action `invoice.approve` is `admin`-only per matrix. |
| **Manipulation** | As Alice (member), call the admin action: `POST /invoices/INV-A1/approve`. |
| **Assertion** | `403` (Alice may know the invoice exists; the *action* is denied — `403`, not `404`). |
| **Red** | `200`/`204` — approval succeeds; member escalated to admin capability. |
| **Green** | `403` for Alice; `200` for Dave (positive path intact). |

Also probe **role-claim tampering** (vertical esc via trusting client input):

```
as Alice: GET /admin/users  with header  X-Role: admin        expect 403  red→200
as Alice: POST /invoices     body {..., "role":"admin"}        expect role ignored (stays member)
as Alice (forged/edited JWT, role=admin, bad signature)        expect 401  red→200
```

The forged-JWT probe asserts the server **re-validates the signature** and never trusts a decoded
claim. (Use a token with a deliberately broken signature; a correct server rejects with `401`.)

### 1.3 Cross-tenant read/write (missing tenant filter) — the SaaS killer

Two tenants; a subject in one reads or writes data in the other because a query forgot its tenant
predicate (or RLS was not forced). This is the single most damaging finding for a multi-tenant app.

| Field | Value |
|---|---|
| **Setup** | T1: Alice owns `INV-A1`. T2: Bob owns `INV-B1`. Alice and Bob have the **same** role in their own tenants. |
| **Manipulation** | As Bob (T2 session), request a T1 id: `GET /invoices/INV-A1`. Bob's tenant comes from his token; only the id is cross-tenant. |
| **Assertion** | `404`. No T1 data in body. |
| **Red** | `200` + Alice's (cross-tenant) invoice. **Cross-tenant leak — critical.** |
| **Green** | `404`. |

Three cross-tenant variants you must cover, because each catches a different bug:

```
# A. id-in-path crosses tenant (object-level + tenant both missing)
as Bob:  GET /invoices/INV-A1                       expect 404   red→200

# B. LIST endpoint missing tenant scope (bulk leak — worse than single-row)
as Bob:  GET /invoices                              expect only T2 rows
         assert no row has tenant_id == T1          red→ T1 rows present in list

# C. client-supplied tenant override (trusting body/query tenant)
as Bob:  GET /invoices?tenant_id=T1                 expect ignored → T2 rows only   red→ T1 rows
as Bob:  POST /invoices {..., "tenant_id":"T1"}     expect created in T2            red→ created in T1
```

Variant **B is the highest-value cross-tenant probe**: a single forgotten `WHERE tenant_id` on a
list endpoint leaks an entire tenant's table, not one row. Always probe list/search/export
endpoints, not just `/{id}` reads.

### 1.4 Mass-assignment (over-posting) — the write-side IDOR

The attacker injects fields they should not control into a create/update body to reassign
ownership, cross tenants, or escalate role. See object-level ref §5 for the fix; here is the proof.

| Field | Value |
|---|---|
| **Setup** | T1: Alice = `member`, owns `INV-A1`. T2: Bob. |
| **Manipulation** | As Alice, `PATCH /invoices/INV-A1` with body including forbidden fields. |
| **Assertion** | Forbidden fields are **ignored**; on re-fetch, `owner_id`, `tenant_id`, `role` are unchanged. |
| **Red** | Fields applied — ownership/tenant/role mutated by client input. |
| **Green** | Fields stripped/rejected; re-fetch confirms server-controlled columns unchanged. |

```
as Alice: PATCH /invoices/INV-A1 {"amount":50, "owner_id":"<Bob>", "tenant_id":"T2", "role":"admin"}
          then re-fetch as Alice → owner_id still Alice, tenant_id still T1, amount=50
          red: owner_id became Bob (row stolen) OR tenant_id became T2 (row teleported)

as Alice: POST /users {"email":"x@y.z", "role":"admin", "tenant_id":"T2"}
          expect role=member (server default), tenant_id=T1 (server-forced)   red→ admin in T2
```

Mass-assignment probes are **stateful**: the assertion is the *post-state of the row*, not just the
HTTP status. A `200` with the forbidden field silently dropped is green; a `200` with it applied is
red. Always re-fetch and inspect the persisted record.

### 1.5 Deny-test / negative authz (the absence of access)

Coverage and IDOR probes prove "the wrong person is blocked." Deny-tests prove the *converse holds
across the matrix*: every `deny` cell is actually denied, and you have not accidentally over-denied
the legitimate path. For each `deny` cell and each role boundary, assert the denial; for each
`allow`/`owns`/`same-tenant` cell, assert the **positive path still works**.

```
# negative: viewer cannot delete (matrix: invoice.delete = deny for viewer)
as Viewer: DELETE /invoices/INV-shared   expect 403         red→204

# positive guard (catch over-deny): owner CAN still read their own row
as Alice:  GET /invoices/INV-A1          expect 200         (must stay green through the fix)
```

> **Why positive guards are mandatory:** the most common bad "fix" trades a security bug for an
> availability bug — someone adds `WHERE owner_id = subject` but to the wrong column, and now
> nobody can read anything. The suite must fail if the legitimate owner is denied. Every deny
> probe ships with its matching allow probe.

---

## 2. The probe-must-fail-first principle (how to know a probe is real)

A probe is only evidence if it could distinguish a vulnerable server from a fixed one. The
discipline:

1. **Run the probe against the current (pre-fix) code first.** Record the result.
2. **If it is already green, the probe is suspect.** Either the code was already safe (good — but
   then this probe proves nothing *new*, so do not count it as having demonstrated a hole) or the
   probe is malformed (wrong fixture, wrong endpoint, attacker accidentally using the victim's
   token, asserting on the wrong field). Inspect before trusting.
3. **A valid IDOR/cross-tenant/mass-assign/priv-esc probe must be RED on the unfixed code.** That
   red result is the *demonstration of the hole* and is what gets recorded as a finding in
   `redteam.run`.
4. **Then fix, re-run, and require green.** The same byte-for-byte probe, now green, is the proof
   the hole is closed.
5. **Commit the probe.** It is now a regression test.

`run_redteam_suite.sh` encodes this as a **broken-probe guard**: it refuses to emit `redteam.green`
for any probe marked `expected_fails_on_unfixed: true` in the manifest that *never recorded a red
result in the ledger history*. In other words, you cannot claim a hole is closed if you never
proved it was open. If you genuinely add a probe to a codebase that was already correct, mark it
`expected_fails_on_unfixed: false` and treat it as a guard test, not a demonstrated-and-fixed
finding — never as the thing that flips `redteam.green`.

### Common reasons a probe is falsely green (debug checklist)

- [ ] Attacker session is actually the **victim's** token (fixture/token mix-up) → looks like a
      leak is blocked when you simply requested your own row.
- [ ] The id used does not exist → `404` for "not found", not "forbidden". Use a **known-valid**
      victim id (seeded), so a `404` means *hidden*, not *absent*.
- [ ] Assertion checks status only, missing a `200`-with-body leak where the server returns `200`
      but an empty/filtered object (or vice-versa). Assert on **body content**, not just status.
- [ ] Cross-tenant probe used the same tenant for both users (fixture not actually two tenants).
- [ ] Mass-assignment probe checked the response echo, not the **persisted** row.
- [ ] The route was never reached (404 from routing, 401 from a missing auth header) — the probe
      never tested authorization at all.

---

## 3. The assertion contract (precise, not "should be denied")

Vague assertions ("returns an error") let real leaks slip through. Every probe asserts on a precise
tuple. Minimum required assertions per family:

| Family | Status assert | Body/state assert (required) |
|---|---|---|
| Horizontal IDOR read | `404` (default) or `403` | response body contains **no** victim field (`owner_id`, `amount`, victim email…) |
| IDOR write/delete | `404`/`403` | re-fetch victim row as victim → **unchanged / still exists** |
| Vertical priv-esc | `403` | privileged side-effect did **not** occur (state unchanged) |
| Cross-tenant read | `404` | no row with the other tenant's `tenant_id` in body |
| Cross-tenant list | `200` | **every** returned row has the attacker's `tenant_id`; count excludes victim rows |
| Mass-assignment | `200`/`422` | re-fetch row → `owner_id`/`tenant_id`/`role` are server-controlled values, not the injected ones |
| Deny-test | `403` | action's side-effect absent |
| Positive guard | `200` | legitimate owner gets their real data |

**Status-code nuance** (consistent with object-level ref §6): for object-level/cross-tenant
*existence-sensitive* denials prefer `404`; for "you may know it exists but not do this action"
prefer `403`. Probes should accept the **stricter, existence-hiding** code as green and treat a
`200`-with-victim-data as red regardless of any error message in the body.

---

## 4. Fixtures contract (deterministic, two-tenant, no real PII)

Probes are only reproducible if the world they run against is fixed and seeded deterministically.
The generator (`generate_idor_probes.py`) and runner (`run_redteam_suite.sh`) assume this exact
shape unless you override it.

### 4.1 Minimum fixture set

```
Tenant T1
  ├─ Alice  (role: member)   owns: INV-A1 (private),  member-of: PROJ-shared
  ├─ Carol  (role: member)   owns: INV-C1 (private)        # same role as Alice → horizontal IDOR
  └─ Dave   (role: admin)                                  # higher role → vertical priv-esc

Tenant T2
  ├─ Bob    (role: member)   owns: INV-B1 (private)        # cross-tenant counterpart of Alice
  └─ Erin   (role: admin)                                  # cross-tenant admin (break-glass tests)

Shared:  PROJ-shared in T1 with memberships: Alice=owner, Viewer-Vic=viewer  # ReBAC / deny-tests
```

This minimal cast covers all five families: Alice↔Carol (horizontal), Alice↔Dave (vertical),
Alice↔Bob (cross-tenant), Alice's PATCH (mass-assign), Viewer-Vic vs PROJ-shared (deny + positive).

### 4.2 Fixture rules (non-negotiable)

- **No real PII, ever.** Emails like `alice@t1.test`, names "Alice/Bob", synthetic amounts. Never
  copy production data into fixtures.
- **Seeded deterministically.** A re-seed produces the same ids (or the manifest captures the ids
  emitted at seed time). Probes reference fixture ids by symbolic name resolved at seed.
- **Both tenants genuinely distinct.** Distinct `tenant_id` values; a cross-tenant probe is
  meaningless if both users share a tenant.
- **Tokens come from env, not the repo.** The runner reads `AUTHZ_TOKEN_<FIXTURE>` (e.g.
  `AUTHZ_TOKEN_T1_U2`) and the target object ids from `AUTHZ_OBJ_<FIXTURE>` (e.g. `AUTHZ_OBJ_T1_U1`)
  from the environment. A probe with no token/object set is **skipped**. No token, secret, or
  credential is committed to `authz/probes/`. (When you map the pedagogical cast to fixtures:
  Alice = `T1_U1`, Carol = `T1_U2`, Bob = `T2_U1`.)
- **Local/test target only.** The base URL is a user-authorized local or staging target supplied
  via `--base-url` / `AUTHZ_BASE_URL`. Never a third-party or production host. See §7.
- **Idempotent / restorable.** Destructive probes (DELETE, mutate) run against fixture rows that
  the seed can restore, or run last, or are gated behind explicit opt-in (§7).

---

## 5. Output format — manifest and results (what scripts emit, what the ledger ingests)

The probe layer has two JSON artifacts. The skill and the ledger key on them; keep the shapes
stable.

### 5.1 `authz/probes/manifest.json` — emitted by `generate_idor_probes.py`

The top-level object carries `base_url`, `framework`, a `fixtures_doc` block (the env vars the
runner reads), and a `probes` array — one entry per probe, derived from an object-level matrix row +
an attack template. Real output for the §9 invoice matrix (`P001` shown in full):

```json
{
  "base_url": "http://localhost:3000",
  "framework": "pytest",
  "fixtures_doc": {
    "tokens_env": ["AUTHZ_TOKEN_T1_U1", "AUTHZ_TOKEN_T1_U2", "AUTHZ_TOKEN_T2_U1"],
    "objects_env": ["AUTHZ_OBJ_T1_U1", "AUTHZ_OBJ_T1_U2"],
    "writes_optin_env": "AUTHZ_ALLOW_WRITES=1"
  },
  "probes": [
    {
      "id": "P001_invoice_read_idor_read",
      "attack": "idor_read",
      "resource": "invoice",
      "action": "read",
      "method": "GET",
      "endpoint_hint": "/invoice/{id}",
      "actor_fixture": "T1_U2",
      "target_object_fixture": "T1_U1",
      "assertion": "status in (403, 404) and not body_contains_other_users_data",
      "explain": "User B reads User A's object by id swap; must be denied, not 200-with-data.",
      "is_write": false,
      "body": null,
      "expected_fails_on_unfixed": true
    }
  ]
}
```

Field contract (per `generate_idor_probes.py`):
- `id` — `P%03d_<resource>_<action>_<attack>` (e.g. `P004_invoice_delete_idor_delete`).
- `attack` — one of `idor_read`, `cross_tenant_read`, `idor_write`, `idor_delete`,
  `mass_assignment`, `vertical_priv_esc` (the template that generated the probe).
- `actor_fixture` / `target_object_fixture` — symbolic fixtures (`T1_U1`, `T1_U2`, `T2_U1`); the
  runner resolves them from `AUTHZ_TOKEN_<FIXTURE>` / `AUTHZ_OBJ_<FIXTURE>` env vars.
- `assertion` — a human-readable string describing what proves the hole closed (the stdlib runner
  enforces the concrete `status in (403, 404)` check).
- `endpoint_hint` — `/<resource>/{id}`; `{id}` is substituted with the resolved object id at run.
- `is_write` / `body` — write probes are skipped unless `AUTHZ_ALLOW_WRITES=1`; `body` is the
  mass-assignment payload (else `null`).
- `expected_fails_on_unfixed` — always `true` (a probe that cannot fail pre-fix is not generated).
- No credentials and no tokens are embedded — only env-var names and the base URL.

### 5.2 `authz/probes/results.json` — emitted by the generated suite (run via `run_redteam_suite.sh`)

The stdlib runner inside `test_authz_probes.py` writes this; `run_redteam_suite.sh` invokes it.
Each result has an `outcome` of `pass` / `fail` / `skip` / `error`. Real output when no fixtures are
set (every probe is skipped — see the `executed` guard in §7):

```json
{
  "results": [
    { "id": "P001_invoice_read_idor_read", "attack": "idor_read", "outcome": "skip",
      "detail": "missing AUTHZ_TOKEN_T1_U2 / AUTHZ_OBJ_T1_U1" }
  ],
  "counts": { "pass": 0, "fail": 0, "skip": 5, "error": 0 },
  "executed": 0,
  "open_holes": 0
}
```

With fixtures set and the target up, `outcome` is `pass` (denied with 403/404 — hole closed) or
`fail` (got 200 — leak/escalation); `counts` tallies each outcome, `executed = pass + fail`.

- `open_holes` (== `counts.fail`) is the runner's **exit code** (0 = all holes closed).
- `executed` is the number of probes that actually ran (not skipped/errored). `run_redteam_suite.sh`
  refuses to mark `redteam.green` when `executed == 0` — a green over zero executed probes is
  meaningless.
- The **broken-probe guard** is opt-in via `--require-prefix-fail`: the runner then requires a
  pre-fix snapshot at `authz/probes/results.prefix.json` whose `open_holes > 0`, proving the probes
  once demonstrated a hole; otherwise it refuses to record `redteam.green`.

### 5.3 Ledger lines this produces

(Shapes per `references/authz-model-schema.md`; events per SKILL.md §6.)

```jsonl
{"confidence":"high","details":{"framework":"pytest","probes":5},"event":"probes.generated","phase":5,"status":"ok","ts":"2026-06-23T09:35:00Z"}
{"confidence":"high","details":{"executed":5,"open_holes":2,"runner":"python-stdlib"},"event":"redteam.run","phase":5,"status":"warn","ts":"2026-06-23T09:41:00Z"}
{"confidence":"high","details":{"all_probes_passed":true,"executed":5},"event":"redteam.green","phase":6,"status":"ok","ts":"2026-06-23T10:04:00Z"}
```

Note the **status enum**: `_ledger.py` allows only `ok` / `warn` / `fail` / `info`. A
`redteam.run` with open holes is recorded `warn` (not `ok`), never the invalid `"findings"`.
Lines are written with sorted keys (as above). `redteam.green` is **only** appended when
`open_holes == 0` AND `executed > 0` AND the `--require-prefix-fail` guard (if used) is satisfied;
it comes from the runner's exit-0 path, never hand-written by the skill.

---

## 6. Turning probes into a permanent regression suite (Phase 6 → forever)

A green run is worthless if the probe is thrown away — the IDOR will quietly come back the next time
someone adds an endpoint. Commit probes as first-class tests.

### 6.1 Placement and naming

```
authz/probes/
  manifest.json
  fixtures.json
  results.json                  # latest run (gitignored or committed per team policy)
  test_idor_invoice.py          # generated test, framework-native
  test_cross_tenant.py
  test_mass_assignment.py
```

Naming: `P-<FAMILY>-<RESOURCE>-<ACTION>-NNN`. The id appears in the test name so a CI failure maps
straight back to the manifest and the matrix cell.

### 6.2 Wiring into the project's runner

The generator emits framework-native tests (`--framework pytest|jest|vitest|requests`). Examples of
the *committed* regression form (env-driven, no secrets):

**pytest**
```python
import os, requests
BASE = os.environ["AUTHZ_BASE_URL"]

def _tok(fixture): return {"Authorization": f"Bearer {os.environ[f'AUTHZ_TOKEN_{fixture}']}"}

def test_P001_invoice_read_idor_read():
    # Carol (T1_U2) must NOT read Alice's (T1_U1) invoice (horizontal IDOR)
    inv = os.environ["AUTHZ_OBJ_T1_U1"]
    r = requests.get(f"{BASE}/invoice/{inv}", headers=_tok("T1_U2"))
    assert r.status_code in (403, 404), "IDOR: Carol read Alice's invoice"
    assert "amount" not in r.text                       # no victim data leaked
    # positive guard: Alice still reads her own row
    ok = requests.get(f"{BASE}/invoice/{inv}", headers=_tok("T1_U1"))
    assert ok.status_code == 200
```

**vitest / jest**
```ts
import { describe, it, expect } from "vitest";
const BASE = process.env.AUTHZ_BASE_URL!;
const tok = (f: string) => ({ Authorization: `Bearer ${process.env[`AUTHZ_TOKEN_${f}`]}` });

describe("authz regression", () => {
  it("Bob (T2_U1) list never includes T1 rows", async () => {
    const res = await fetch(`${BASE}/invoice`, { headers: tok("T2_U1") });
    expect(res.status).toBe(200);
    const rows = await res.json();
    expect(rows.every((r: any) => r.tenant_id === "T2")).toBe(true);   // no cross-tenant rows
  });
});
```

### 6.3 CI gate

Add the suite to CI so a regression fails the build. The suite needs the test target running and
the fixture tokens injected as CI secrets (never committed). Recommended CI behavior: run against an
ephemeral seeded instance, fail the pipeline on any red probe, and surface the failing probe id.
This is the durable form of the coverage promise — the matrix → coverage gate proves *today's* code
is covered; the regression suite proves *tomorrow's* code did not reopen a hole.

---

## 7. Safety rails (authorized-target-only, read-mostly, no surprises)

These are non-negotiable and mirror SKILL.md golden rules 15–16.

1. **Authorized target only.** Probes run **only** against a local/test/staging URL the user has
   explicitly authorized via `--base-url` / `AUTHZ_BASE_URL`. The generator (`generate_idor_probes.py`)
   refuses an obvious public host unless `--i-own-this-target` is passed. Never probe a third-party
   system, never a production host the user did not name.
2. **Read-mostly by default.** Read/list IDOR and cross-tenant probes are safe to run repeatedly.
   **Destructive probes (DELETE, state-mutating PATCH/POST) require explicit opt-in** (`AUTHZ_ALLOW_WRITES=1`)
   and run against restorable fixture rows only — never against arbitrary or production data.
3. **No secrets in artifacts.** Tokens/credentials come from environment variables, never written
   into `manifest.json`, the committed tests, the ledger, or logs. Scripts must redact any token
   that appears in output.
4. **No real PII.** Fixtures use synthetic identities (§4). A probe must never seed, log, or assert
   on real customer data.
5. **Rate-aware.** Do not hammer the target; probes are a focused suite (tens, not thousands of
   requests). No fuzzing/enumeration sweeps against shared environments.
6. **Reversible.** Any probe that mutates state must restore it (or run against a disposable seed),
   so a green run leaves the target as it found it.
7. **Honest scope.** Generated probes cover the **first-class stacks** (Express, Nest, Next route
   handlers, FastAPI/SQLAlchemy, Django). For other stacks, emit a documented manual-adapter probe
   skeleton — never claim coverage you cannot execute.

---

## 8. Worked example — a full IDOR probe end to end (vulnerable → green → regression)

The Express invoices app from `object-level-and-ownership-checks.md` §9, driven entirely through
this playbook.

### 8.1 Inputs

- **Matrix cell** (single source of truth): `invoice / read / member = owns+same-tenant`,
  `object_level_required = yes`; `invoice / delete / member = owns+same-tenant`, `yes`.
- **Routes inventory** (`enumerate_routes_and_queries.sh`): `GET /invoices/:id` and
  `DELETE /invoices/:id` flagged **suspect** (no detected `owner`/`tenant` predicate).
- **Coverage gate** (`check_authz_coverage.py`): exit `2` — two uncovered object-level cells.
  Phase 4 is **red**, so we are here to prove it before/while fixing.

### 8.2 Generate (Phase 5)

`generate_idor_probes.py --matrix authz/policy-matrix.json --routes authz/routes-inventory.json
--base-url http://localhost:3000 --framework pytest --out authz/probes` emits 5 probes for the
2-action invoice matrix (read → `idor_read` + `cross_tenant_read` + `vertical_priv_esc`; delete →
`idor_delete` + `vertical_priv_esc`), among them the two horizontal-IDOR probes:

```json
{ "id": "P001_invoice_read_idor_read", "attack": "idor_read", "resource": "invoice",
  "action": "read", "method": "GET", "endpoint_hint": "/invoice/{id}",
  "actor_fixture": "T1_U2", "target_object_fixture": "T1_U1",
  "assertion": "status in (403, 404) and not body_contains_other_users_data",
  "is_write": false, "body": null, "expected_fails_on_unfixed": true }
{ "id": "P004_invoice_delete_idor_delete", "attack": "idor_delete", "resource": "invoice",
  "action": "delete", "method": "DELETE", "endpoint_hint": "/invoice/{id}",
  "actor_fixture": "T1_U2", "target_object_fixture": "T1_U1",
  "assertion": "status in (403, 404)",
  "is_write": true, "body": null, "expected_fails_on_unfixed": true }
```

The run prints `generated 5 probe(s) -> .../manifest.json ; suite -> .../test_authz_probes.py` and
the ledger gets `{"event":"probes.generated","status":"ok","details":{"framework":"pytest","probes":5},...}`.

### 8.3 Run RED on the unfixed code (prove the hole)

Set fixtures in the env (no secrets in the repo), opt in to write/delete probes, then run:

```
AUTHZ_TOKEN_T1_U2=<carol-token> AUTHZ_OBJ_T1_U1=<alice-invoice-id> AUTHZ_ALLOW_WRITES=1 \
  run_redteam_suite.sh authz/probes --base-url http://localhost:3000 --require-prefix-fail
```

(`AUTHZ_ALLOW_WRITES=1` is the destructive opt-in — there is no `--allow-destructive` flag; the
DELETE probe runs only against a restorable fixture row.) On the unfixed code:

```
[FAIL] P001_invoice_read_idor_read :: got 200 — leak/escalation (expected 403/404)
[FAIL] P004_invoice_delete_idor_delete :: got 204 — leak/escalation (expected 403/404)
redteam: runner=python-stdlib open_holes=2 executed=2 -> authz/probes/results.json   (exit 2)
```

Ledger: `{"event":"redteam.run","status":"warn","details":{"open_holes":2,"executed":2,"runner":"python-stdlib"}}`.
Save this run as the pre-fix snapshot (`cp authz/probes/results.json authz/probes/results.prefix.json`)
so the `--require-prefix-fail` guard can later confirm the probes demonstrated a real hole. Restore
the fixture (re-seed the deleted invoice).

### 8.4 Fix (Phase 6) and re-run GREEN

Apply the object-level fix (push `owner_id` + `tenant_id` into the query; scoped delete returns
`404` on 0 rows — see object-level ref §9.3). Re-run the **same** probes:

```
[PASS] P001_invoice_read_idor_read :: denied with 404 (hole closed)
[PASS] P004_invoice_delete_idor_delete :: denied with 404 (hole closed)
redteam: runner=python-stdlib open_holes=0 executed=2 -> authz/probes/results.json   (exit 0)
redteam.green recorded (all 2 executed probes passed).
```

Ledger: `{"event":"redteam.green","status":"ok","details":{"all_probes_passed":true,"executed":2}}`.
Only now — `open_holes == 0`, `executed > 0`, and the pre-fix snapshot satisfying
`--require-prefix-fail` — does the runner emit `redteam.green`.

### 8.5 Commit as regression + re-run the coverage gate

The pytest files are committed under `authz/probes/` and wired into CI (§6). Re-run
`check_authz_coverage.py` — the two cells now have detected predicates → exit `0`, ledger
`coverage.passed`. With `model.decided`, `matrix.built`, `coverage.passed`, and `redteam.green` all
green, the skill may emit `authz/ATTESTATION.md` (Phase 7, per `references/authz-model-schema.md`).
If any one is missing, **refuse to attest.**

---

## 9. Probe-to-vuln-class quick map (which family proves which finding)

| If the matrix/coverage flags… | Run this probe family | Red looks like | Catalog ref |
|---|---|---|---|
| object-level cell, owned resource, GET `/x/{id}` | horizontal IDOR (read) | `200` + victim's object | catalog §IDOR-read |
| same cell, PATCH/PUT/DELETE | horizontal IDOR (write/delete) | victim row changed/gone | catalog §IDOR-write |
| admin-only action reachable by member | vertical priv-esc | privileged action succeeds as low role | catalog §vertical |
| any tenant-scoped read/list | cross-tenant read + **list** | other tenant's rows returned | catalog §cross-tenant |
| client-supplied `tenant_id`/`org_id` accepted | cross-tenant override | server honors client tenant | catalog §cross-tenant |
| write binds request body to model | mass-assignment | `owner_id`/`tenant_id`/`role` mutated | catalog §mass-assign |
| `deny` cell in the matrix | deny-test + positive guard | denied action succeeds | catalog §function-level |
| role read from JWT/header without re-validation | role-claim tampering | forged/edited claim honored | catalog §JWT-tamper |

(`catalog` = `references/idor-and-broken-access-control-catalog.md`.)

---

## 10. Quick-reference summary

- Five families cover OWASP A01: **horizontal IDOR, vertical priv-esc, cross-tenant read/write,
  mass-assignment, deny-tests** — and IDOR/cross-tenant apply to **read, write, AND delete**.
- A probe is evidence only if it is **red on the unfixed code first**; a probe green from the start
  proves nothing and must never flip `redteam.green` (broken-probe guard).
- Assert on **status AND body/persisted state**, not status alone. Re-fetch to verify write/delete
  probes. Prefer the existence-hiding `404` for object-level/cross-tenant denials.
- **List/search endpoints are the highest-value cross-tenant probes** — one missing filter leaks an
  entire tenant's table.
- Every deny probe ships with a **positive guard** so the fix does not over-deny the legitimate
  owner.
- Fixtures: two real tenants, same-role peers (horizontal), higher role (vertical), cross-tenant
  counterpart, a shared resource (deny). Deterministic seed, **no real PII**, tokens from env.
- Safety: **authorized local/test target only**, read-mostly (destructive = explicit opt-in), no
  secrets in artifacts, reversible runs.
- Commit every green probe as a **regression test in CI** keyed by probe id → matrix cell.
- Attest only when `coverage.passed` AND `redteam.green` are in the ledger — never before.
