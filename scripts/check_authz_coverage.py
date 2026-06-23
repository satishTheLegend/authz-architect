#!/usr/bin/env python3
# check_authz_coverage.py — THE COVERAGE GATE (Phase 4). Joins the enumerated routes/queries
# against the policy matrix and BLOCKS on any object-level / tenant cell whose route or query
# has no detected ownership/tenant predicate and no recorded waiver.
#
# USAGE:
#   check_authz_coverage.py --routes authz/routes-inventory.json \
#                           --matrix authz/policy-matrix.json \
#                           [--waivers authz/waivers.json] [--authz-dir authz] [--no-ledger]
#
# OUTPUT:
#   authz/coverage-report.md   covered / uncovered (BLOCK) / waived, per cell + per query.
#   Appends ledger coverage.passed (status ok) or coverage.failed (status fail).
#
# EXIT CODE = number of UNWAIVED uncovered cells/queries (0 == gate passes). The skill keys
#   Phase 4 on this: nonzero is a HARD block.  Usage/IO errors exit 2.
#
# COVERAGE MODEL:
#   - Every object_level row in the matrix demands that its resource be touched only through
#     queries carrying a tenant/owner predicate (per routes-inventory `predicates`/`suspect`).
#   - A "suspect" query (no detected predicate) against an object-level resource = uncovered.
#   - A waiver matches by {resource?, action?, file?, line?} and must carry a "reason".
#
# Stdlib only. Read-only except for the report + ledger. No secrets, no network.
import argparse
import json
import os
import sys


def load_json(path, default=None):
    if not path or not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def resource_of(query, matrix_resources):
    """Best-effort map a query row to a matrix resource by substring match in file/snippet."""
    hay = ((query.get("file") or "") + " " + (query.get("snippet") or "")).lower()
    hits = [r for r in matrix_resources if r.lower() in hay]
    # longest match wins (more specific resource name)
    hits.sort(key=len, reverse=True)
    return hits[0] if hits else None


def waiver_matches(waiver, *, resource, action, file, line):
    """A waiver applies if every field it specifies matches; it MUST carry a reason."""
    if not waiver.get("reason"):
        return False  # un-reasoned waivers never count — keeps the gate honest
    for key, val in (("resource", resource), ("action", action), ("file", file), ("line", line)):
        w = waiver.get(key)
        if w is None:
            continue
        if str(w) != str(val):
            return False
    return True


def main(argv):
    ap = argparse.ArgumentParser(description="Deterministic authz coverage gate.")
    ap.add_argument("--routes", required=True)
    ap.add_argument("--matrix", required=True)
    ap.add_argument("--waivers", default=None)
    ap.add_argument("--authz-dir", default=None)
    ap.add_argument("--no-ledger", action="store_true")
    args = ap.parse_args(argv)

    routes = load_json(args.routes)
    matrix = load_json(args.matrix)
    waivers = load_json(args.waivers, default=[]) or []
    if isinstance(waivers, dict):  # allow {"waivers":[...]} shape
        waivers = waivers.get("waivers", [])

    if routes is None:
        sys.stderr.write("routes inventory not found/empty: %s\n" % args.routes)
        return 2
    if matrix is None:
        sys.stderr.write("policy matrix not found/empty: %s\n" % args.matrix)
        return 2

    authz_dir = args.authz_dir or os.path.dirname(os.path.abspath(args.matrix)) or "authz"

    # object-level resources the gate must protect
    object_level_resources = {r["resource"] for r in matrix.get("rows", []) if r.get("object_level")}
    all_resources = sorted({r["resource"] for r in matrix.get("rows", [])})

    covered, uncovered, waived = [], [], []

    for q in routes:
        if q.get("kind") != "query":
            continue
        res = resource_of(q, all_resources)
        # only object-level resources gate coverage; unmapped suspects are flagged as review
        is_object_level = res in object_level_resources if res else False
        has_pred = bool(q.get("predicates")) and not q.get("suspect")

        record = {
            "file": q.get("file"),
            "line": q.get("line"),
            "resource": res or "(unmapped)",
            "predicates": q.get("predicates", []),
            "snippet": q.get("snippet", ""),
        }

        if has_pred or (res and not is_object_level):
            covered.append(record)
            continue

        # potential gap. check waivers.
        wv = next((w for w in waivers
                   if waiver_matches(w, resource=res, action=None,
                                     file=q.get("file"), line=q.get("line"))), None)
        if wv is not None:
            record["waiver_reason"] = wv.get("reason")
            waived.append(record)
            continue

        if is_object_level or (res is None and q.get("suspect")):
            uncovered.append(record)
        else:
            covered.append(record)

    n_block = len(uncovered)
    write_report(authz_dir, covered, uncovered, waived, object_level_resources)

    status = "ok" if n_block == 0 else "fail"
    event = "coverage.passed" if n_block == 0 else "coverage.failed"
    _ledger(authz_dir, args.no_ledger, event, status,
            {"covered": len(covered), "uncovered": n_block, "waived": len(waived)})

    print("coverage: covered=%d uncovered=%d waived=%d -> %s"
          % (len(covered), n_block, len(waived), os.path.join(authz_dir, "coverage-report.md")))
    if n_block:
        print("GATE BLOCKED: %d unwaived object-level/tenant gap(s). Phase 4 fails." % n_block,
              file=sys.stderr)
    return n_block


def write_report(authz_dir, covered, uncovered, waived, object_level_resources):
    os.makedirs(authz_dir, exist_ok=True)
    path = os.path.join(authz_dir, "coverage-report.md")
    lines = []
    lines.append("# Authz Coverage Report\n")
    verdict = "PASS" if not uncovered else "BLOCK"
    lines.append("**Gate verdict:** %s\n" % verdict)
    lines.append("- Object-level resources: %s" % (", ".join(sorted(object_level_resources)) or "(none)"))
    lines.append("- Covered queries: %d" % len(covered))
    lines.append("- Uncovered (BLOCK): %d" % len(uncovered))
    lines.append("- Waived: %d\n" % len(waived))

    def table(title, rows, extra=None):
        lines.append("## %s\n" % title)
        if not rows:
            lines.append("_none_\n")
            return
        head = "| resource | file:line | predicates |"
        sep = "|---|---|---|"
        if extra:
            head = head[:-1] + " %s |" % extra
            sep = sep[:-1] + "---|"
        lines.append(head)
        lines.append(sep)
        for r in rows:
            loc = "%s:%s" % (r.get("file"), r.get("line"))
            preds = ", ".join(r.get("predicates") or []) or "-"
            cell = "| %s | %s | %s |" % (r.get("resource"), loc, preds)
            if extra:
                cell = cell[:-1] + " %s |" % r.get("waiver_reason", "-")
            lines.append(cell)
        lines.append("")

    table("Uncovered — MUST FIX (gate blocks)", uncovered)
    table("Waived (explicit, reasoned)", waived, extra="reason")
    table("Covered", covered)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def _ledger(authz_dir, skip, event, status, details):
    if skip:
        return
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import _ledger as ledger
        ledger.append_event(authz_dir, phase=4, event=event, status=status,
                            details=details, confidence="high")
    except Exception as exc:
        sys.stderr.write("ledger append skipped: %s\n" % exc)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
