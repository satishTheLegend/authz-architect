#!/usr/bin/env python3
# _ledger.py — append-only ledger helper for authz-architect (Phase gate ledger).
#
# USAGE (as a module, preferred):
#   from _ledger import append_event, init_ledger, read_events, has_green
#   append_event(authz_dir, phase=2, event="matrix.built", status="ok",
#                details={"cells": 12}, confidence="high")
#
# USAGE (as a CLI, for bash scripts / ledger init):
#   python3 _ledger.py init   [--dir authz]
#   python3 _ledger.py append --dir authz --phase 5 --event redteam.run \
#           --status warn --details '{"findings":3}' --confidence medium
#   python3 _ledger.py show   [--dir authz]
#
# Ledger file: <dir>/authz-ledger.jsonl  (one JSON object per line, append-only).
# Line shape:  {"ts","phase","event","status","details","confidence"}
#
# Canonical events: model.recorded, model.decided, matrix.built, enforcement.applied,
#   coverage.passed, coverage.failed, probes.generated, redteam.run, redteam.green, attested
#
# Guarantees:
#   - Append-only: never rewrites or deletes prior lines.
#   - Stdlib only. No network. No secrets. Non-destructive (init refuses to clobber).
import argparse
import datetime
import json
import os
import sys

LEDGER_NAME = "authz-ledger.jsonl"

CANONICAL_EVENTS = {
    "model.recorded", "model.decided", "matrix.built", "enforcement.applied",
    "coverage.passed", "coverage.failed", "probes.generated",
    "redteam.run", "redteam.green", "attested",
}

VALID_STATUS = {"ok", "warn", "fail", "info"}


def ledger_path(authz_dir):
    return os.path.join(authz_dir, LEDGER_NAME)


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def init_ledger(authz_dir):
    """Create the authz/ dir and an empty ledger if absent. Non-destructive: never truncates."""
    os.makedirs(authz_dir, exist_ok=True)
    path = ledger_path(authz_dir)
    if not os.path.exists(path):
        # Create empty file; append-only consumers will add lines.
        with open(path, "a", encoding="utf-8"):
            pass
        return "created"
    return "exists"


def append_event(authz_dir, phase, event, status="ok", details=None, confidence="medium"):
    """Append one ledger line. Creates the ledger if missing. Never rewrites prior lines."""
    if status not in VALID_STATUS:
        raise ValueError("status must be one of %s" % sorted(VALID_STATUS))
    init_ledger(authz_dir)
    if event not in CANONICAL_EVENTS:
        # Allowed but flagged on stderr so typos surface without blocking.
        sys.stderr.write("[_ledger] warning: non-canonical event %r\n" % event)
    line = {
        "ts": _utc_now(),
        "phase": phase,
        "event": event,
        "status": status,
        "details": details if details is not None else {},
        "confidence": confidence,
    }
    with open(ledger_path(authz_dir), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, sort_keys=True) + "\n")
    return line


def read_events(authz_dir):
    """Return the list of parsed ledger lines (skips blanks/corrupt lines defensively)."""
    path = ledger_path(authz_dir)
    out = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                sys.stderr.write("[_ledger] warning: skipping unparsable ledger line\n")
    return out


def latest_status(authz_dir, event):
    """Latest status string for a given event, or None if never recorded."""
    found = None
    for rec in read_events(authz_dir):
        if rec.get("event") == event:
            found = rec.get("status")
    return found


def has_green(authz_dir, events):
    """True iff every named event has a most-recent status of 'ok'."""
    for ev in events:
        if latest_status(authz_dir, ev) != "ok":
            return False
    return True


def _cli(argv):
    ap = argparse.ArgumentParser(description="Append-only authz ledger helper.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="create authz/ dir + empty ledger (non-destructive)")
    p_init.add_argument("--dir", default="authz")

    p_app = sub.add_parser("append", help="append one ledger line")
    p_app.add_argument("--dir", default="authz")
    p_app.add_argument("--phase", type=int, required=True)
    p_app.add_argument("--event", required=True)
    p_app.add_argument("--status", default="ok", choices=sorted(VALID_STATUS))
    p_app.add_argument("--details", default="{}", help="JSON object string")
    p_app.add_argument("--confidence", default="medium")

    p_show = sub.add_parser("show", help="print parsed ledger lines")
    p_show.add_argument("--dir", default="authz")

    args = ap.parse_args(argv)

    if args.cmd == "init":
        state = init_ledger(args.dir)
        print("ledger %s at %s" % (state, ledger_path(args.dir)))
        return 0

    if args.cmd == "append":
        try:
            details = json.loads(args.details)
        except json.JSONDecodeError:
            sys.stderr.write("--details must be a valid JSON object string\n")
            return 2
        rec = append_event(args.dir, args.phase, args.event, args.status, details, args.confidence)
        print(json.dumps(rec, sort_keys=True))
        return 0

    if args.cmd == "show":
        for rec in read_events(args.dir):
            print(json.dumps(rec, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
