<a name="top"></a>

<div align="center">

<img src="assets/banner.svg" alt="authz-architect — Claude Code Skill" width="100%" />

<br/>
<br/>

[![Claude Code Skill](https://img.shields.io/badge/Claude%20Code-Skill-6E56CF?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/satishTheLegend/authz-architect)
[![License: MIT](https://img.shields.io/badge/License-MIT-success?style=for-the-badge)](https://github.com/satishTheLegend/authz-architect/blob/main/LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-blueviolet?style=for-the-badge)](https://github.com/satishTheLegend/authz-architect/pulls)
[![OWASP A01](https://img.shields.io/badge/OWASP-A01%20Broken%20Access%20Control-d62f2f?style=for-the-badge)](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)

<br/>

[![Stars](https://img.shields.io/github/stars/satishTheLegend/authz-architect?style=flat-square)](https://github.com/satishTheLegend/authz-architect/stargazers)
[![Forks](https://img.shields.io/github/forks/satishTheLegend/authz-architect?style=flat-square)](https://github.com/satishTheLegend/authz-architect/network/members)
[![Issues](https://img.shields.io/github/issues/satishTheLegend/authz-architect?style=flat-square)](https://github.com/satishTheLegend/authz-architect/issues)
[![Last Commit](https://img.shields.io/github/last-commit/satishTheLegend/authz-architect?style=flat-square)](https://github.com/satishTheLegend/authz-architect/commits)

<br/>

[![⭐ Star this repo](https://img.shields.io/badge/⭐%20Star%20this%20repo-1b1f3b?style=for-the-badge)](https://github.com/satishTheLegend/authz-architect/stargazers)
[![🍴 Fork](https://img.shields.io/badge/🍴%20Fork-1b1f3b?style=for-the-badge)](https://github.com/satishTheLegend/authz-architect/fork)
[![🐛 Report a bug](https://img.shields.io/badge/🐛%20Report%20a%20bug-1b1f3b?style=for-the-badge)](https://github.com/satishTheLegend/authz-architect/issues/new)

<br/>

**[🎯 Purpose](#-purpose) · [✨ What it does](#-what-it-does) · [📦 Installation](#-installation) · [🚀 How it works](#-how-it-works) · [💡 Examples](#-usage-examples) · [🤝 Contributing](#-contributing)**

</div>

---

## 🎯 Purpose

Broken access control is **OWASP A01** — the #1 web vulnerability and the most common real-world breach. It shows up as **IDOR** (user A reads user B's invoice by changing an `id`), missing object-level checks, privilege escalation, and — in SaaS — **cross-tenant data leaks** from a query that forgot its tenant filter. AI coding tools make this *worse*: they generate endpoints that **authenticate** but don't **authorize**.

`authz-architect` owns the second half of the problem. Authentication proves *who* a caller is; **authorization proves *what they may touch*** — and this skill closes the full loop that no single tool assembles:

> **design → consistent enforcement → adversarial red-team → regression suite.**

Its defensible specialty: one artifact — the **policy-as-data matrix** — drives *both* consistent enforcement *and* a deterministic coverage gate, and nothing is attested until adversarial probes that **failed on the unfixed code** now pass.

---

## ✨ What it does

- 🗺️ **Maps resources, actors & tenancy** — enumerates every protected resource (owned? tenant-scoped?), the role hierarchy, and the tenancy model (shared-DB + RLS / schema-per-tenant / DB-per-tenant).
- 🧭 **Chooses & justifies the authz model** — RBAC vs ABAC vs ReBAC, plus the enforcement layer (middleware / policy engine / RLS / ORM scope), deciding **object-level** checks per resource — not just route/role.
- 📊 **Writes the policy as data** — a `role × resource × action` matrix with ownership/tenant predicates (`allow` / `deny` / `owns` / `same-tenant` / `owns+same-tenant`) as the single source of truth.
- 🔒 **Enforces consistently** — refactors every endpoint, service, and query to be tenant-scoped **and** object-ownership-checked, centralizing enforcement to kill copy-paste drift.
- 🚧 **Hard coverage gate** — audits every route/handler/query against the matrix and **BLOCKS** on any endpoint lacking an object-level or tenant check.
- 🎯 **Adversarial red-team** — generates probes for IDOR (id swap), horizontal/vertical privilege escalation, missing-tenant-filter cross-tenant reads, and mass-assignment — probes that **demonstrably fail on vulnerable code**.
- 🛡️ **Remediates & ships a regression suite** — fixes the holes, re-runs until clean, and leaves behind a permanent authz regression suite plus an **attestation** artifact.

---

## 📋 Metadata

| Field | Value |
|---|---|
| **Skill name** | `authz-architect` |
| **Command** | `/authz-architect` |
| **Type** | authorization + tenant-isolation design / enforcement / verification orchestrator |
| **Format** | Claude Code Skill (`SKILL.md` + references + scripts) |
| **License** | MIT |

---

## 📦 Installation

Clone into your personal skills directory so it is available across all projects:

```bash
git clone https://github.com/satishTheLegend/authz-architect.git ~/.claude/skills/authz-architect
```

Or install it **per-project** (committed alongside your repo):

```bash
git clone https://github.com/satishTheLegend/authz-architect.git .claude/skills/authz-architect
```

Prefer to track upstream updates? Add it as a **git submodule**:

```bash
git submodule add https://github.com/satishTheLegend/authz-architect.git .claude/skills/authz-architect
git submodule update --init --recursive
```

Once installed, Claude Code auto-discovers the skill — no extra configuration needed.

---

## 🚀 How it works

`authz-architect` **auto-activates** whenever your task touches authorization or tenant data — even if you never say the word "authorization."

**Explicit triggers:**

- "authorization / access control / permissions model for my app"
- "multi-tenant isolation, row-level security, tenant data leak"
- "IDOR, broken access control, privilege escalation, OWASP A01"
- "can user A access user B's data", object-level authorization
- "RBAC vs ABAC vs ReBAC, policy engine, who can do what"
- "audit my endpoints for missing permission checks"

**Implicit triggers (it activates anyway):** "add login / wire in auth", "make it multi-tenant", "review my API / endpoints", "new CRUD endpoint or model", "users have data", "org / workspace / team scoping", "is this secure?".

It then runs a **phase-gated lifecycle** — gates decided by **script exit codes + an append-only ledger**, never by assertion:

| Phase | Gate |
|---|---|
| **0** Map resources & actors | `authz-model.yaml` validates → `model.recorded` |
| **1** Choose authz model | model + enforcement layer justified → `model.decided` |
| **2** Policy as data | every matrix cell explicit → `matrix.built` |
| **3** Enforce consistently | central, tenant-scoped, ownership-checked path → `enforcement.applied` |
| **4** Coverage gate 🚧 | zero uncovered object-level/tenant cells (hard block) → `coverage.passed` |
| **5** Adversarial red-team | probes that fail on unfixed code → `redteam.run` |
| **6** Remediate & re-verify | suite green + committed → `redteam.green` |
| **7** Document & attest | `ATTESTATION.md` emitted only when fully green → `attested` |

> **First-class scope (and honest beyond it):** Tenancy — shared-DB + Postgres RLS (the deep one), schema-per-tenant, DB-per-tenant. Stacks — Node/Express, NestJS, Next.js route handlers, Python/FastAPI + SQLAlchemy, Django. Anything else gets a documented **manual adapter** path — never a false universality claim.

---

## 💡 Usage examples

### Audit a multi-tenant SaaS for IDOR & cross-tenant leaks

> "Review my Express + Postgres API — can one tenant ever read another tenant's data? Make sure there are no IDOR holes."

Produces a resource/role/tenancy map, a `role × resource × action` policy matrix, a coverage report flagging every endpoint or query missing an object-level or tenant-scope check, IDOR / cross-tenant probes that **fail against the current code**, and — after remediation — a green regression suite plus an attestation.

### Design an authorization model from scratch

> "I'm building a workspace app where members, admins, and guests share documents. What authz model should I use and how do I enforce it?"

Justifies RBAC vs ABAC vs ReBAC for your sharing semantics, picks the enforcement layer (middleware / RLS / ORM scope), writes `authz-model.yaml` and the policy-as-data matrix, and scaffolds a centralized, deny-by-default enforcement path with object-level ownership marked per resource.

### Harden a freshly AI-generated CRUD endpoint

> "I just had Claude generate `/invoices/:id` — make sure it actually checks ownership, not just login."

Refuses to accept route-level role checks where object-level ownership is required, refactors the handler and query to be tenant-scoped and ownership-checked, runs the coverage gate, and adds an id-swap probe (read **and** write **and** delete) to the regression suite.

---

## 🗂️ Skill structure

```text
authz-architect/
├── SKILL.md
├── README.md
├── assets/
│   └── banner.svg
├── references/
│   ├── authz-models-rbac-abac-rebac.md
│   ├── object-level-and-ownership-checks.md
│   ├── tenant-isolation-strategies.md
│   ├── postgres-rls-patterns.md
│   ├── enforcement-layers-and-centralization.md
│   ├── idor-and-broken-access-control-catalog.md
│   ├── redteam-probe-playbook.md
│   ├── policy-matrix-and-coverage.md
│   └── authz-model-schema.md
└── scripts/
    ├── enumerate_routes_and_queries.sh
    ├── build_policy_matrix.py
    ├── check_authz_coverage.py
    ├── generate_idor_probes.py
    └── run_redteam_suite.sh
```

Inside a target repo, the skill creates an `authz/` working directory containing `authz-model.yaml`, `policy-matrix.json` (+ `.csv`), `routes-inventory.json`, `coverage-report.md`, `waivers.json`, a `probes/` regression suite, an append-only `authz-ledger.jsonl`, and `ATTESTATION.md`.

---

## 🤝 Contributing

Contributions are welcome! Whether it's a new stack adapter, a sharper red-team probe, a tenancy-strategy reference, or a bug fix:

1. 🍴 Fork the repo
2. 🌿 Create a branch (`git checkout -b feature/your-idea`)
3. 💾 Commit your changes
4. 🚀 Open a [pull request](https://github.com/satishTheLegend/authz-architect/pulls)

Found a gap or a false-positive in the coverage gate? Please [open an issue](https://github.com/satishTheLegend/authz-architect/issues/new).

---

## ⭐ Show your support

If this skill helped you ship a provably-secure authorization model, please consider giving it a star — it helps others find it.

[![⭐ Star this repo](https://img.shields.io/badge/⭐%20Star%20this%20repo-6E56CF?style=for-the-badge)](https://github.com/satishTheLegend/authz-architect/stargazers)

---

## 📄 License

Released under the **MIT License**. See [LICENSE](https://github.com/satishTheLegend/authz-architect/blob/main/LICENSE) for details.

---

<div align="center">

Made with 💜 for the Claude Code community

[⬆ Back to top](#top)

</div>
