#!/usr/bin/env bash
# run_redteam_suite.sh — execute the generated authz probe suite against a user-authorized
# local/test target, collect pass/fail, and decide the Phase 5/6 gate.
#
# USAGE:
#   run_redteam_suite.sh [PROBES_DIR] [--base-url URL] [--authz-dir DIR]
#                        [--require-prefix-fail] [--no-ledger]
#
#   PROBES_DIR              dir holding manifest.json + test suite (default: authz/probes).
#   --base-url URL          overrides AUTHZ_BASE_URL / the manifest's baked base_url.
#   --require-prefix-fail   broken-probe guard: require that at least one probe was recorded
#                           as failing BEFORE remediation (a pre-fix results.json snapshot at
#                           <PROBES_DIR>/results.prefix.json). Refuses redteam.green otherwise.
#   --no-ledger             skip ledger writes.
#
# RUNNER SELECTION (auto): pytest -> jest/vitest -> stdlib python3 urllib runner. The chosen
#   runner reads tokens/object ids from ENV ONLY (AUTHZ_TOKEN_*, AUTHZ_OBJ_*); none embedded.
#   Writes/deletes run only if AUTHZ_ALLOW_WRITES=1.
#
# OUTPUT:
#   <PROBES_DIR>/results.json   {results[], open_holes}
#   Appends ledger redteam.run (always) and, when open_holes==0 AND the broken-probe guard is
#   satisfied, redteam.green.
#
# EXIT CODE = number of still-open holes (0 == all closed). IO/usage errors exit 2.
#
# SAFETY: authorized-target-only; read-mostly (writes gated behind AUTHZ_ALLOW_WRITES=1); no
#   secrets logged; no third-party probing. coreutils + python3 only.
set -euo pipefail

PROBES_DIR="authz/probes"
BASE_URL="${AUTHZ_BASE_URL:-}"
AUTHZ_DIR=""
REQUIRE_PREFIX_FAIL=0
WRITE_LEDGER=1

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base-url)            BASE_URL="${2:-}"; shift 2 ;;
    --authz-dir)           AUTHZ_DIR="${2:-}"; shift 2 ;;
    --require-prefix-fail) REQUIRE_PREFIX_FAIL=1; shift ;;
    --no-ledger)           WRITE_LEDGER=0; shift ;;
    -h|--help)             grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --*)                   echo "unknown flag: $1" >&2; exit 2 ;;
    *)                     PROBES_DIR="$1"; shift ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MANIFEST="$PROBES_DIR/manifest.json"
RESULTS="$PROBES_DIR/results.json"
[ -n "$AUTHZ_DIR" ] || AUTHZ_DIR="$(dirname "$PROBES_DIR")"

if [ ! -f "$MANIFEST" ]; then
  echo "error: manifest not found: $MANIFEST (run generate_idor_probes.py first)" >&2
  exit 2
fi

# export base url so the runners can pick it up uniformly
if [ -n "$BASE_URL" ]; then
  export AUTHZ_BASE_URL="$BASE_URL"
fi

run_python_suite() {
  # stdlib urllib runner embedded in the generated test file; exits with open-hole count.
  python3 "$PROBES_DIR/test_authz_probes.py"
}

OPEN_HOLES=0
RUNNER="none"

if [ -f "$PROBES_DIR/test_authz_probes.py" ]; then
  if command -v pytest >/dev/null 2>&1; then
    RUNNER="pytest"
    # let the generated stdlib runner own results.json; pytest just gives a TTY-friendly view
    set +e
    run_python_suite
    OPEN_HOLES=$?
    set -e
  else
    RUNNER="python-stdlib"
    set +e
    run_python_suite
    OPEN_HOLES=$?
    set -e
  fi
elif [ -f "$PROBES_DIR/test_authz_probes.js" ]; then
  if command -v npx >/dev/null 2>&1; then
    RUNNER="jest/vitest"
    set +e
    # node runner: count failing tests via exit code (jest/vitest exit nonzero on failure)
    ( cd "$PROBES_DIR" && npx --no-install jest test_authz_probes.js >/dev/null 2>&1 \
        || npx --no-install vitest run test_authz_probes.js >/dev/null 2>&1 )
    OPEN_HOLES=$?
    set -e
  else
    echo "error: JS suite present but npx not available; install node or regenerate as pytest" >&2
    exit 2
  fi
else
  echo "error: no test_authz_probes.{py,js} in $PROBES_DIR" >&2
  exit 2
fi

# ensure a results.json exists even for the JS path (derive a minimal one if missing)
if [ ! -f "$RESULTS" ]; then
  python3 - "$MANIFEST" "$RESULTS" "$OPEN_HOLES" <<'PY'
import json, sys
manifest, out, holes = sys.argv[1], sys.argv[2], int(sys.argv[3])
m = json.load(open(manifest))
json.dump({"results": [{"id": p["id"], "outcome": "unknown"} for p in m["probes"]],
           "open_holes": holes}, open(out, "w"), indent=2)
PY
fi

# executed guard: a green is meaningless if NO probe actually ran (all skipped on missing
# fixtures / no server). Never certify green on zero executed probes.
EXECUTED=0
if [ -f "$RESULTS" ]; then
  EXECUTED="$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(d.get("executed", sum(1 for r in d.get("results",[]) if r.get("outcome") in ("pass","fail"))))' "$RESULTS" 2>/dev/null || echo 0)"
fi

# broken-probe guard: a green run is only meaningful if probes once demonstrated a hole.
PREFIX_OK=1
if [ "$REQUIRE_PREFIX_FAIL" -eq 1 ]; then
  PREFIX="$PROBES_DIR/results.prefix.json"
  if [ -f "$PREFIX" ]; then
    PRE_FAILS="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("open_holes",0) or sum(1 for r in d.get("results",[]) if r.get("outcome")=="fail"))' "$PREFIX")"
    [ "$PRE_FAILS" -gt 0 ] || PREFIX_OK=0
  else
    PREFIX_OK=0
    echo "broken-probe guard: no pre-fix snapshot at $PREFIX; cannot certify redteam.green" >&2
  fi
fi

echo "redteam: runner=$RUNNER open_holes=$OPEN_HOLES executed=$EXECUTED -> $RESULTS"

if [ "$WRITE_LEDGER" -eq 1 ]; then
  python3 "$SCRIPT_DIR/_ledger.py" append --dir "$AUTHZ_DIR" --phase 5 \
    --event redteam.run --status "$([ "$OPEN_HOLES" -eq 0 ] && echo ok || echo warn)" \
    --details "{\"open_holes\": $OPEN_HOLES, \"executed\": $EXECUTED, \"runner\": \"$RUNNER\"}" \
    --confidence high >/dev/null 2>&1 || true

  if [ "$OPEN_HOLES" -eq 0 ] && [ "$EXECUTED" -gt 0 ] && [ "$PREFIX_OK" -eq 1 ]; then
    python3 "$SCRIPT_DIR/_ledger.py" append --dir "$AUTHZ_DIR" --phase 6 \
      --event redteam.green --status ok \
      --details "{\"all_probes_passed\": true, \"executed\": $EXECUTED}" \
      --confidence high >/dev/null 2>&1 || true
    echo "redteam.green recorded (all $EXECUTED executed probes passed)."
  elif [ "$OPEN_HOLES" -eq 0 ] && [ "$EXECUTED" -eq 0 ]; then
    echo "NOT marking redteam.green: zero probes executed (all skipped/errored). Set fixtures and bring up the target." >&2
  elif [ "$OPEN_HOLES" -eq 0 ] && [ "$PREFIX_OK" -eq 0 ]; then
    echo "NOT marking redteam.green: probes never demonstrated a hole pre-fix (broken-probe guard)." >&2
  fi
fi

exit "$OPEN_HOLES"
