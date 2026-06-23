#!/usr/bin/env bash
# enumerate_routes_and_queries.sh — statically enumerate HTTP routes/handlers and DB queries
# across authz-architect's first-class stacks, so the policy matrix and coverage gate have
# ground truth. Flags queries that lack an obvious tenant/owner predicate as "suspect".
#
# USAGE:
#   enumerate_routes_and_queries.sh [REPO_ROOT] [--stack auto|express|nest|next|fastapi|django]
#                                   [--authz-dir DIR] [--no-ledger]
#
#   REPO_ROOT     Directory to scan (default: current directory).
#   --stack       Force a stack; default "auto" detects all and scans whatever matches.
#   --authz-dir   Where to write artifacts + ledger (default: <REPO_ROOT>/authz).
#   --no-ledger   Skip appending to the ledger (useful for dry runs).
#
# OUTPUT:
#   <authz-dir>/routes-inventory.json   array of {method,path,handler,file,line,stack,
#                                         predicates[],suspect,kind}
#   Prints a count summary to stdout. Exit 0 always (enumeration is advisory, not a gate).
#
# SAFETY: read-only static scan. No network, no code execution, no secrets. Uses ripgrep if
#   present, else falls back to grep -r. coreutils + python3 (for safe JSON emission) only.
set -euo pipefail

# ---- arg parsing ------------------------------------------------------------
REPO_ROOT="."
STACK="auto"
AUTHZ_DIR=""
WRITE_LEDGER=1

while [ "$#" -gt 0 ]; do
  case "$1" in
    --stack)      STACK="${2:-auto}"; shift 2 ;;
    --authz-dir)  AUTHZ_DIR="${2:-}"; shift 2 ;;
    --no-ledger)  WRITE_LEDGER=0; shift ;;
    -h|--help)    grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --*)          echo "unknown flag: $1" >&2; exit 2 ;;
    *)            REPO_ROOT="$1"; shift ;;
  esac
done

if [ ! -d "$REPO_ROOT" ]; then
  echo "error: repo root not found: $REPO_ROOT" >&2
  exit 2
fi
[ -n "$AUTHZ_DIR" ] || AUTHZ_DIR="$REPO_ROOT/authz"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$AUTHZ_DIR"

# ---- choose search tool -----------------------------------------------------
if command -v rg >/dev/null 2>&1; then
  SEARCH() { rg --no-heading --line-number --color never -e "$1" "$REPO_ROOT" 2>/dev/null || true; }
else
  # grep -rn emits file:line:match like ripgrep's --line-number output.
  SEARCH() {
    grep -rn -E "$1" "$REPO_ROOT" \
      --include='*.js' --include='*.ts' --include='*.tsx' --include='*.jsx' \
      --include='*.py' 2>/dev/null || true
  }
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
: > "$TMP"  # tab-separated raw hits: kind \t stack \t file \t line \t method \t rest

# emit raw matches for a given regex, tagging kind+stack+method.
collect() { # kind stack method regex
  local kind="$1" stack="$2" method="$3" regex="$4"
  SEARCH "$regex" | while IFS= read -r hit; do
    # hit looks like file:line:content  (content may contain colons)
    local file line content
    file="${hit%%:*}"; hit="${hit#*:}"
    line="${hit%%:*}"; content="${hit#*:}"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$stack" "$file" "$line" "$method" "$content"
  done >> "$TMP"
}

want() { [ "$STACK" = "auto" ] || [ "$STACK" = "$1" ]; }

# ---- route patterns per stack ----------------------------------------------
if want express; then
  for m in get post put patch delete; do
    collect route express "$m" "(app|router)\.${m}\("
  done
fi
if want nest; then
  for d in Get Post Put Patch Delete; do
    collect route nest "$(printf '%s' "$d" | tr 'A-Z' 'a-z')" "@${d}\("
  done
fi
if want next; then
  # Next.js route handlers export named functions per HTTP verb.
  for m in GET POST PUT PATCH DELETE; do
    collect route next "$(printf '%s' "$m" | tr 'A-Z' 'a-z')" "export (async )?function ${m}\b"
  done
fi
if want fastapi; then
  for m in get post put patch delete; do
    collect route fastapi "$m" "@(app|router)\.${m}\("
  done
fi
if want django; then
  collect route django any "urlpatterns\s*="
  collect route django any "\bpath\("
  collect route django any "\bre_path\("
fi

# ---- query patterns (DB access) --------------------------------------------
# Node/TS ORM-ish calls.
collect query node any "\.(findByPk|findOne|findAll|findUnique|findMany|update|destroy|delete)\("
collect query node any "createQueryBuilder\("
# Python ORM-ish calls.
collect query python any "\.(query|get|filter|first|all)\("
collect query python any "session\.(execute|query)\("
# Raw SQL with a WHERE (any stack).
collect query sql any "(SELECT|UPDATE|DELETE).*(FROM|WHERE)"

# ---- build JSON inventory (predicate/suspect detection in python) ----------
INVENTORY="$AUTHZ_DIR/routes-inventory.json"
python3 - "$TMP" "$INVENTORY" <<'PY'
import json, re, sys
raw_path, out_path = sys.argv[1], sys.argv[2]

# Heuristic predicate markers that suggest ownership/tenant scoping is present.
PRED_PATTERNS = {
    "tenant":  re.compile(r"\b(tenant_id|tenantId|org_id|orgId|organization_id|workspace_id|account_id)\b", re.I),
    "owner":   re.compile(r"\b(owner_id|ownerId|user_id|userId|created_by|author_id)\b", re.I),
    "rls":     re.compile(r"\b(current_setting|app\.current_tenant|set_config|SET LOCAL)\b", re.I),
    "scope":   re.compile(r"\b(scoped|forTenant|forUser|with_tenant|filter_by_tenant|currentUser|request\.user)\b", re.I),
}

rows = []
with open(raw_path, encoding="utf-8", errors="replace") as fh:
    for ln in fh:
        ln = ln.rstrip("\n")
        if not ln:
            continue
        parts = ln.split("\t", 5)
        if len(parts) < 6:
            continue
        kind, stack, file, line, method, content = parts
        preds = [name for name, rx in PRED_PATTERNS.items() if rx.search(content)]
        # A query with no detected predicate is "suspect" (candidate cross-tenant/IDOR risk).
        suspect = (kind == "query" and not preds)
        try:
            ln_no = int(line)
        except ValueError:
            ln_no = 0
        rows.append({
            "kind": kind,
            "stack": stack,
            "method": method,
            "path": "",            # static scan rarely yields a reliable URL path; left blank
            "handler": "",         # filled by the agent / later refinement
            "file": file,
            "line": ln_no,
            "predicates": preds,
            "suspect": suspect,
            "snippet": content.strip()[:200],
        })

# Deterministic ordering for stable diffs.
rows.sort(key=lambda r: (r["file"], r["line"], r["kind"]))
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(rows, fh, indent=2, sort_keys=True)
    fh.write("\n")

n_routes = sum(1 for r in rows if r["kind"] == "route")
n_queries = sum(1 for r in rows if r["kind"] == "query")
n_suspect = sum(1 for r in rows if r["suspect"])
print("routes=%d queries=%d suspect_queries=%d -> %s" % (n_routes, n_queries, n_suspect, out_path))
PY

# ---- ledger (advisory; enumeration informs Phase 4, it is not itself a gate) -
if [ "$WRITE_LEDGER" -eq 1 ]; then
  COUNTS="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); import collections; print(json.dumps({"routes":sum(1 for r in d if r["kind"]=="route"),"queries":sum(1 for r in d if r["kind"]=="query"),"suspect":sum(1 for r in d if r["suspect"])}))' "$INVENTORY")"
  python3 "$SCRIPT_DIR/_ledger.py" append --dir "$AUTHZ_DIR" --phase 4 \
    --event enforcement.applied --status info \
    --details "$COUNTS" --confidence low >/dev/null 2>&1 || true
fi

exit 0
