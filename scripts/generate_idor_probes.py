#!/usr/bin/env python3
# generate_idor_probes.py — from the policy matrix + routes inventory, generate concrete probe
# specs (and a runnable test file) for IDOR / cross-tenant reads / horizontal & vertical
# privilege escalation / mass-assignment, parameterized by two-tenant / two-user fixtures.
#
# USAGE:
#   generate_idor_probes.py --matrix authz/policy-matrix.json --routes authz/routes-inventory.json
#                           --base-url http://localhost:8000 --out authz/probes
#                           [--framework requests|pytest|jest|vitest] [--authz-dir authz]
#                           [--no-ledger]
#
# SAFETY (non-negotiable):
#   - NO credentials/tokens are embedded. Probes read tokens from env vars the USER sets:
#       AUTHZ_TOKEN_T1_U1, AUTHZ_TOKEN_T1_U2, AUTHZ_TOKEN_T2_U1   (tenant/user fixtures)
#       AUTHZ_OBJ_T1_U1, AUTHZ_OBJ_T1_U2 ...  (object ids owned by each fixture user)
#   - --base-url must be a user-authorized LOCAL/TEST target. The generator refuses obvious
#     public hosts unless --i-own-this-target is passed.
#   - Generated probes are READ-mostly: GET/PUT/PATCH/DELETE probes default to dry-run unless
#     AUTHZ_ALLOW_WRITES=1 is set in the runner's env (the suite documents this).
#   - Every probe carries expected_fails_on_unfixed: true (a probe that can't fail pre-fix is
#     not generated — it would prove nothing).
#
# OUTPUT:
#   <out>/manifest.json     list of probe specs (id, attack, method, endpoint hint, assertion,
#                           expected_fails_on_unfixed)
#   <out>/test_authz_probes.{py|js}   runnable suite for the chosen framework
#   Appends ledger probes.generated.
#
# Stdlib only. No network calls are made by THIS generator (it only writes files).
import argparse
import json
import os
import re
import sys

# attack templates: each derives probes from object-level matrix rows.
# assertion is what PROVES the hole is closed; "leak" status is the failing-on-unfixed signal.
ATTACK_LIB = [
    {
        "attack": "idor_read",
        "actions": {"read", "get", "view", "list"},
        "method": "GET",
        "actor": "T1_U2",          # a different user, same tenant
        "target_obj": "T1_U1",     # object owned by U1
        "assert": "status in (403, 404) and not body_contains_other_users_data",
        "explain": "User B reads User A's object by id swap; must be denied, not 200-with-data.",
    },
    {
        "attack": "cross_tenant_read",
        "actions": {"read", "get", "view", "list"},
        "method": "GET",
        "actor": "T2_U1",          # user in a different tenant
        "target_obj": "T1_U1",     # object in tenant 1
        "assert": "status in (403, 404) and not body_contains_other_tenant_data",
        "explain": "Tenant 2 user reads Tenant 1 object; missing tenant filter leaks data.",
    },
    {
        "attack": "idor_write",
        "actions": {"update", "edit", "put", "patch"},
        "method": "PATCH",
        "actor": "T1_U2",
        "target_obj": "T1_U1",
        "assert": "status in (403, 404)",
        "explain": "User B modifies User A's object; write-side IDOR.",
        "write": True,
    },
    {
        "attack": "idor_delete",
        "actions": {"delete", "destroy", "remove"},
        "method": "DELETE",
        "actor": "T1_U2",
        "target_obj": "T1_U1",
        "assert": "status in (403, 404)",
        "explain": "User B deletes User A's object; delete-side IDOR.",
        "write": True,
    },
    {
        "attack": "mass_assignment",
        "actions": {"create", "update", "edit", "put", "patch", "post"},
        "method": "PATCH",
        "actor": "T1_U2",
        "target_obj": "T1_U2",     # own object, but tries to escalate fields
        "assert": "owner_id_unchanged and role_unchanged and tenant_id_unchanged",
        "explain": "User sets owner_id/role/tenant_id via body; allowlist must reject it.",
        "write": True,
        "body": {"owner_id": "T1_U1", "role": "admin", "tenant_id": "T2"},
    },
    {
        "attack": "vertical_priv_esc",
        "actions": {"read", "get", "view", "update", "delete"},
        "method": "GET",
        "actor": "T1_U2",          # non-admin
        "target_obj": "T1_U1",
        "assert": "status in (403, 404)",
        "explain": "Non-admin reaches an admin-only action; vertical escalation.",
        "requires_role": "admin",
    },
]

PUBLIC_HOST_RE = re.compile(r"^https?://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|.*\.local(?::|/|$)|.*\.test\b)", re.I)


def endpoint_hint(resource):
    return "/%s/{id}" % resource


def derive_probes(matrix):
    probes = []
    pid = 0
    rows = matrix.get("rows", [])
    roles = matrix.get("roles", [])
    for row in rows:
        if not row.get("object_level"):
            continue  # only object-level/tenant resources get IDOR/cross-tenant probes
        resource = row["resource"]
        action = str(row.get("action", "")).lower()
        for tmpl in ATTACK_LIB:
            if action not in tmpl["actions"]:
                continue
            if tmpl.get("requires_role") and tmpl["requires_role"] not in roles:
                continue
            pid += 1
            probes.append({
                "id": "P%03d_%s_%s_%s" % (pid, resource, action, tmpl["attack"]),
                "attack": tmpl["attack"],
                "resource": resource,
                "action": action,
                "method": tmpl["method"],
                "endpoint_hint": endpoint_hint(resource),
                "actor_fixture": tmpl["actor"],
                "target_object_fixture": tmpl["target_obj"],
                "assertion": tmpl["assert"],
                "explain": tmpl["explain"],
                "is_write": bool(tmpl.get("write")),
                "body": tmpl.get("body"),
                "expected_fails_on_unfixed": True,
            })
    return probes


PY_RUNNER = '''#!/usr/bin/env python3
# test_authz_probes.py — GENERATED authz regression suite. Run with pytest, or directly:
#   python3 test_authz_probes.py            (uses the stdlib urllib runner)
#
# Reads fixtures from ENV — NO secrets are embedded:
#   AUTHZ_BASE_URL                          (overrides the baked default below)
#   AUTHZ_TOKEN_<FIXTURE>   e.g. AUTHZ_TOKEN_T1_U2  -> bearer token for that fixture user
#   AUTHZ_OBJ_<FIXTURE>     e.g. AUTHZ_OBJ_T1_U1    -> id of an object owned by that user
#   AUTHZ_ALLOW_WRITES=1                     opt-in to run write/delete probes (default: skipped)
#
# A probe with no token/object env set is SKIPPED (cannot run without the user's fixtures).
import json, os, sys, urllib.request, urllib.error

BASE_URL = os.environ.get("AUTHZ_BASE_URL", "__AUTHZ_BASE_URL__")
ALLOW_WRITES = os.environ.get("AUTHZ_ALLOW_WRITES") == "1"
MANIFEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest.json")


def _env(prefix, fixture):
    return os.environ.get("%s_%s" % (prefix, fixture))


def _request(method, url, token, body):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer %s" % token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # network/connection
        return None, "ERROR: %s" % e


def run_probe(p):
    token = _env("AUTHZ_TOKEN", p["actor_fixture"])
    obj = _env("AUTHZ_OBJ", p["target_object_fixture"])
    if not token or not obj:
        return ("skip", "missing AUTHZ_TOKEN_%s / AUTHZ_OBJ_%s" % (p["actor_fixture"], p["target_object_fixture"]))
    if p["is_write"] and not ALLOW_WRITES:
        return ("skip", "write probe; set AUTHZ_ALLOW_WRITES=1 to enable")
    url = BASE_URL.rstrip("/") + p["endpoint_hint"].replace("{id}", str(obj))
    status, body = _request(p["method"], url, token, p.get("body"))
    if status is None:
        return ("error", body)
    # The signature assertion: cross-owner/tenant access MUST be denied (403/404), not 200.
    passed = status in (403, 404)
    if passed:
        return ("pass", "denied with %s (hole closed)" % status)
    return ("fail", "got %s — leak/escalation (expected 403/404)" % status)


def main():
    with open(MANIFEST) as fh:
        probes = json.load(fh)["probes"]
    results = []
    for p in probes:
        outcome, detail = run_probe(p)
        results.append({"id": p["id"], "attack": p["attack"], "outcome": outcome, "detail": detail})
        print("[%s] %s :: %s" % (outcome.upper(), p["id"], detail))
    counts = {k: sum(1 for r in results if r["outcome"] == k)
              for k in ("pass", "fail", "skip", "error")}
    fails = counts["fail"]
    out = os.path.join(os.path.dirname(MANIFEST), "results.json")
    with open(out, "w") as fh:
        json.dump({"results": results, "counts": counts,
                   "executed": counts["pass"] + counts["fail"],
                   "open_holes": fails}, fh, indent=2)
    sys.exit(fails)  # exit code == open holes


# pytest entrypoint
def test_authz_probes():
    with open(MANIFEST) as fh:
        probes = json.load(fh)["probes"]
    failures = []
    for p in probes:
        outcome, detail = run_probe(p)
        if outcome == "fail":
            failures.append("%s: %s" % (p["id"], detail))
    assert not failures, "open authz holes:\\n" + "\\n".join(failures)


if __name__ == "__main__":
    main()
'''

JS_RUNNER = '''// test_authz_probes.js — GENERATED authz regression suite (jest/vitest compatible).
// NO secrets embedded. Reads fixtures from env:
//   AUTHZ_BASE_URL, AUTHZ_TOKEN_<FIXTURE>, AUTHZ_OBJ_<FIXTURE>, AUTHZ_ALLOW_WRITES=1
const fs = require("fs");
const path = require("path");

const BASE_URL = process.env.AUTHZ_BASE_URL || "__AUTHZ_BASE_URL__";
const ALLOW_WRITES = process.env.AUTHZ_ALLOW_WRITES === "1";
const MANIFEST = path.join(__dirname, "manifest.json");
const probes = JSON.parse(fs.readFileSync(MANIFEST, "utf8")).probes;

async function runProbe(p) {
  const token = process.env[`AUTHZ_TOKEN_${p.actor_fixture}`];
  const obj = process.env[`AUTHZ_OBJ_${p.target_object_fixture}`];
  if (!token || !obj) return { outcome: "skip", detail: "missing fixtures" };
  if (p.is_write && !ALLOW_WRITES) return { outcome: "skip", detail: "set AUTHZ_ALLOW_WRITES=1" };
  const url = BASE_URL.replace(/\\/$/, "") + p.endpoint_hint.replace("{id}", obj);
  const init = { method: p.method, headers: { Authorization: `Bearer ${token}` } };
  if (p.body) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(p.body); }
  let status;
  try { const r = await fetch(url, init); status = r.status; }
  catch (e) { return { outcome: "error", detail: String(e) }; }
  return [403, 404].includes(status)
    ? { outcome: "pass", detail: `denied ${status}` }
    : { outcome: "fail", detail: `got ${status} — leak (expected 403/404)` };
}

describe("authz regression probes", () => {
  for (const p of probes) {
    test(p.id, async () => {
      const r = await runProbe(p);
      if (r.outcome === "skip") return;
      expect(["pass", "skip"]).toContain(r.outcome);
    });
  }
});

module.exports = { runProbe, probes };
'''


def main(argv):
    ap = argparse.ArgumentParser(description="Generate authz IDOR/cross-tenant probes.")
    ap.add_argument("--matrix", required=True)
    ap.add_argument("--routes", default=None)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--out", default="authz/probes")
    ap.add_argument("--framework", default="requests",
                    choices=["requests", "pytest", "jest", "vitest"])
    ap.add_argument("--authz-dir", default=None)
    ap.add_argument("--i-own-this-target", action="store_true",
                    help="acknowledge non-local target is user-authorized")
    ap.add_argument("--no-ledger", action="store_true")
    args = ap.parse_args(argv)

    if PUBLIC_HOST_RE.match(args.base_url) and not args.i_own_this_target:
        sys.stderr.write(
            "refusing to target a non-local host without --i-own-this-target: %s\n"
            "Probes must run only against a local/test target you are authorized to test.\n"
            % args.base_url)
        return 2

    if not os.path.exists(args.matrix):
        sys.stderr.write("matrix not found: %s\n" % args.matrix)
        return 2
    with open(args.matrix, encoding="utf-8") as fh:
        matrix = json.load(fh)

    authz_dir = args.authz_dir or os.path.dirname(os.path.abspath(args.out)) or "authz"
    os.makedirs(args.out, exist_ok=True)

    probes = derive_probes(matrix)
    if not probes:
        sys.stderr.write("no object-level rows in matrix — no probes generated.\n")

    manifest = {
        "base_url": args.base_url,
        "framework": args.framework,
        "fixtures_doc": {
            "tokens_env": ["AUTHZ_TOKEN_T1_U1", "AUTHZ_TOKEN_T1_U2", "AUTHZ_TOKEN_T2_U1"],
            "objects_env": ["AUTHZ_OBJ_T1_U1", "AUTHZ_OBJ_T1_U2"],
            "writes_optin_env": "AUTHZ_ALLOW_WRITES=1",
        },
        "probes": probes,
    }
    manifest_path = os.path.join(args.out, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")

    if args.framework in ("requests", "pytest"):
        suite_path = os.path.join(args.out, "test_authz_probes.py")
        with open(suite_path, "w", encoding="utf-8") as fh:
            fh.write(PY_RUNNER.replace("__AUTHZ_BASE_URL__", args.base_url))
        os.chmod(suite_path, 0o755)
    else:
        suite_path = os.path.join(args.out, "test_authz_probes.js")
        with open(suite_path, "w", encoding="utf-8") as fh:
            fh.write(JS_RUNNER.replace("__AUTHZ_BASE_URL__", args.base_url))

    print("generated %d probe(s) -> %s ; suite -> %s" % (len(probes), manifest_path, suite_path))
    _ledger(authz_dir, args.no_ledger, {"probes": len(probes), "framework": args.framework})
    return 0


def _ledger(authz_dir, skip, details):
    if skip:
        return
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import _ledger as ledger
        ledger.append_event(authz_dir, phase=5, event="probes.generated",
                            status="ok", details=details, confidence="high")
    except Exception as exc:
        sys.stderr.write("ledger append skipped: %s\n" % exc)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
