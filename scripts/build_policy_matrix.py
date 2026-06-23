#!/usr/bin/env python3
# build_policy_matrix.py — build/validate the policy-as-data matrix (the single source of truth)
# from authz-model.yaml (or authz-model.json), emitting JSON + a CSV mirror.
#
# USAGE:
#   build_policy_matrix.py --model authz/authz-model.yaml [--in authz/policy-matrix.json]
#                          [--authz-dir authz] [--no-ledger]
#
#   --model      Path to authz-model.yaml or authz-model.json (Phase 0/1 artifact).
#   --in         Optional existing policy-matrix.json to merge/preserve decided cells from.
#   --authz-dir  Output + ledger dir (default: dirname of --model, else "authz").
#   --no-ledger  Skip ledger append.
#
# MODEL SHAPE (minimal):
#   resources: [ {name, owned, tenant_scoped, actions: [...] }, ... ]
#   roles:     [ admin, member, ... ]
#   tenancy:   { strategy: shared-db-rls|schema-per-tenant|db-per-tenant|custom, context_source }
#   enforcement: { layer, engine? }
#
# OUTPUT:
#   authz/policy-matrix.json  rows = {resource, action, object_level, cells:{role: value}}
#   authz/policy-matrix.csv   mirror (resource,action,object_level,<one column per role>)
#   Cell values: allow | deny | owns | same-tenant | owns+same-tenant
#   Default for an unspecified cell of an owned+tenant resource = "owns+same-tenant"; for a
#   tenant-only resource = "same-tenant"; for an owned-only resource = "owns"; else "deny".
#
# EXIT CODES (so it can act as the Phase 2 gate):
#   0  matrix valid, every cell explicit, written.
#   1  a cell is blank/ambiguous, or the model is invalid.
#   2  bad usage / unreadable model.
#
# Stdlib only. Ships a tiny YAML-subset parser (lists, maps, scalars, booleans) so PyYAML is
# not required. No secrets, no network. Non-destructive: never deletes the model.
import argparse
import csv
import json
import os
import sys

# valid cell vocabulary, must match SKILL.md
CELL_VALUES = {"allow", "deny", "owns", "same-tenant", "owns+same-tenant"}
TENANCY_ENUMS = {"shared-db-rls", "schema-per-tenant", "db-per-tenant", "custom"}


# ---------------------------------------------------------------------------
# tiny YAML-subset parser (indentation-based). Supports:
#   key: value | key: | "- item" lists | nested maps | bool/int/null/str scalars
# It is intentionally small; if the model is JSON, json.load is used instead.
# ---------------------------------------------------------------------------
def _scalar(tok):
    tok = tok.strip()
    if tok == "" or tok == "~" or tok.lower() == "null":
        return None
    if (tok[0] == tok[-1]) and tok[0] in ("'", '"') and len(tok) >= 2:
        return tok[1:-1]
    low = tok.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    try:
        return int(tok)
    except ValueError:
        pass
    try:
        return float(tok)
    except ValueError:
        pass
    # inline flow list: [a, b, c]
    if tok.startswith("[") and tok.endswith("]"):
        inner = tok[1:-1].strip()
        if not inner:
            return []
        return [_scalar(p) for p in inner.split(",")]
    return tok


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def parse_yaml_subset(text):
    # strip comments and blank lines, keep indentation
    lines = []
    for raw in text.splitlines():
        # drop full-line comments and trailing comments not inside quotes (best-effort)
        if raw.strip().startswith("#"):
            continue
        # remove trailing comment if a " #" appears outside quotes (simple heuristic)
        if " #" in raw and raw.count('"') % 2 == 0 and raw.count("'") % 2 == 0:
            raw = raw[: raw.index(" #")]
        if raw.strip() == "":
            continue
        lines.append(raw.rstrip())

    pos = {"i": 0}

    def parse_block(min_indent):
        # decide list vs map by first child line
        if pos["i"] >= len(lines):
            return None
        first = lines[pos["i"]]
        if _indent(first) < min_indent:
            return None
        is_list = first.lstrip().startswith("- ") or first.lstrip() == "-"
        return parse_list(min_indent) if is_list else parse_map(min_indent)

    def parse_map(min_indent):
        out = {}
        while pos["i"] < len(lines):
            line = lines[pos["i"]]
            ind = _indent(line)
            if ind < min_indent:
                break
            stripped = line.strip()
            if ":" not in stripped:
                raise ValueError("expected 'key: value' near: %r" % line)
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip()
            pos["i"] += 1
            if val == "":
                # nested block (map or list) or empty
                child = None
                if pos["i"] < len(lines) and _indent(lines[pos["i"]]) > ind:
                    child = parse_block(ind + 1)
                out[key] = child
            else:
                out[key] = _scalar(val)
        return out

    def parse_list(min_indent):
        out = []
        while pos["i"] < len(lines):
            line = lines[pos["i"]]
            ind = _indent(line)
            if ind < min_indent:
                break
            stripped = line.strip()
            if not (stripped.startswith("- ") or stripped == "-"):
                break
            item = stripped[1:].strip()
            pos["i"] += 1
            if item == "":
                out.append(parse_block(ind + 1))
            elif ":" in item and not (item.startswith("'") or item.startswith('"')):
                # inline map start: "- key: value" — treat the rest as a map at item indent
                key, _, val = item.partition(":")
                m = {key.strip(): _scalar(val.strip()) if val.strip() else None}
                if val.strip() == "" and pos["i"] < len(lines) and _indent(lines[pos["i"]]) > ind:
                    nested = parse_block(ind + 1)
                    if isinstance(nested, dict):
                        m[key.strip()] = nested
                # absorb sibling map keys deeper than the dash indent
                child_indent = ind + 2
                while pos["i"] < len(lines) and _indent(lines[pos["i"]]) >= child_indent \
                        and not lines[pos["i"]].strip().startswith("- "):
                    sub = parse_map(child_indent)
                    m.update(sub)
                    break
                out.append(m)
            else:
                out.append(_scalar(item))
        return out

    result = parse_block(0)
    return result if result is not None else {}


def load_model(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith(".json"):
        return json.loads(text)
    return parse_yaml_subset(text)


# ---------------------------------------------------------------------------
def validate_model(model):
    errs = []
    if not isinstance(model, dict):
        return ["model root is not a mapping"]
    resources = model.get("resources") or []
    roles = model.get("roles") or []
    tenancy = model.get("tenancy") or {}
    if not resources:
        errs.append("resources[] is empty")
    if not roles:
        errs.append("roles[] is empty")
    for r in resources:
        if not isinstance(r, dict) or not r.get("name"):
            errs.append("a resource is missing a name: %r" % (r,))
            continue
        if not (r.get("actions") or []):
            errs.append("resource %r has no actions" % r.get("name"))
    strat = (tenancy or {}).get("strategy")
    if strat is not None and strat not in TENANCY_ENUMS:
        errs.append("tenancy.strategy %r not in %s" % (strat, sorted(TENANCY_ENUMS)))
    return errs


def default_cell(owned, tenant_scoped):
    if owned and tenant_scoped:
        return "owns+same-tenant"
    if tenant_scoped:
        return "same-tenant"
    if owned:
        return "owns"
    return "deny"


def role_name(x):
    # roles may be authored as bare strings or as rich maps ({name, scope, ...});
    # the matrix keys on the canonical role id either way.
    if isinstance(x, dict):
        return str(x.get("name"))
    return str(x)


def build_matrix(model, existing):
    roles = [role_name(x) for x in (model.get("roles") or [])]
    # index existing decided cells by (resource, action, role)
    prior = {}
    for row in (existing or {}).get("rows", []):
        for role, val in (row.get("cells") or {}).items():
            prior[(row.get("resource"), row.get("action"), role)] = val

    rows = []
    blanks = []
    for res in (model.get("resources") or []):
        name = res.get("name")
        owned = bool(res.get("owned"))
        tenant_scoped = bool(res.get("tenant_scoped"))
        object_level = owned or tenant_scoped
        for action in (res.get("actions") or []):
            cells = {}
            for role in roles:
                pre = prior.get((name, action, role))
                if pre in CELL_VALUES:
                    cells[role] = pre
                else:
                    # admin convenience: full role named 'admin'/'owner' still tenant-scoped
                    cells[role] = default_cell(owned, tenant_scoped)
                if cells[role] not in CELL_VALUES:
                    blanks.append((name, action, role))
            rows.append({
                "resource": name,
                "action": action,
                "object_level": object_level,
                "cells": cells,
            })
    matrix = {
        "version": 1,
        "roles": roles,
        "rows": rows,
        "tenancy": (model.get("tenancy") or {}),
        "enforcement": (model.get("enforcement") or {}),
    }
    return matrix, blanks


def write_csv(matrix, path):
    roles = matrix["roles"]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["resource", "action", "object_level"] + roles)
        for row in matrix["rows"]:
            w.writerow(
                [row["resource"], row["action"], str(row["object_level"]).lower()]
                + [row["cells"].get(r, "") for r in roles]
            )


def main(argv):
    ap = argparse.ArgumentParser(description="Build/validate the authz policy matrix.")
    ap.add_argument("--model", required=True)
    ap.add_argument("--in", dest="existing", default=None)
    ap.add_argument("--authz-dir", default=None)
    ap.add_argument("--no-ledger", action="store_true")
    args = ap.parse_args(argv)

    if not os.path.exists(args.model):
        sys.stderr.write("model not found: %s\n" % args.model)
        return 2
    authz_dir = args.authz_dir or os.path.dirname(os.path.abspath(args.model)) or "authz"

    try:
        model = load_model(args.model)
    except Exception as exc:  # parse error
        sys.stderr.write("failed to parse model: %s\n" % exc)
        return 2

    errs = validate_model(model)
    existing = None
    if args.existing and os.path.exists(args.existing):
        with open(args.existing, encoding="utf-8") as fh:
            existing = json.load(fh)

    if errs:
        for e in errs:
            sys.stderr.write("model invalid: %s\n" % e)
        _ledger(authz_dir, args.no_ledger, "fail", {"errors": errs})
        return 1

    matrix, blanks = build_matrix(model, existing)
    if blanks:
        for b in blanks:
            sys.stderr.write("blank/ambiguous cell: resource=%s action=%s role=%s\n" % b)
        _ledger(authz_dir, args.no_ledger, "fail", {"blank_cells": len(blanks)})
        return 1

    os.makedirs(authz_dir, exist_ok=True)
    json_path = os.path.join(authz_dir, "policy-matrix.json")
    csv_path = os.path.join(authz_dir, "policy-matrix.csv")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(matrix, fh, indent=2, sort_keys=True)
        fh.write("\n")
    write_csv(matrix, csv_path)

    obj_cells = sum(1 for r in matrix["rows"] if r["object_level"]) * len(matrix["roles"])
    total = len(matrix["rows"]) * len(matrix["roles"])
    print("matrix built: rows=%d roles=%d cells=%d object_level_cells=%d -> %s"
          % (len(matrix["rows"]), len(matrix["roles"]), total, obj_cells, json_path))
    _ledger(authz_dir, args.no_ledger, "ok",
            {"rows": len(matrix["rows"]), "cells": total, "object_level_cells": obj_cells})
    return 0


def _ledger(authz_dir, skip, status, details):
    if skip:
        return
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import _ledger as ledger
        ledger.append_event(authz_dir, phase=2, event="matrix.built",
                            status=status, details=details,
                            confidence="high" if status == "ok" else "medium")
    except Exception as exc:
        sys.stderr.write("ledger append skipped: %s\n" % exc)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
