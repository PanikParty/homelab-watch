#!/usr/bin/env python3
"""
hostwatch-monitor.py - thin cron entry point for monitor mode.

Calls the SAME full sweep/state pipeline as normal hostwatch.py (via
hostwatch._run(cfg, monitor=True)).  Emits a frozen JSON payload that
changes ONLY on meaningful incident events (new / severity-change /
recovery / six-hour reminder).  The Hermes cron hash-suppresses the
agent when the payload is identical to the previous tick.

NO divergent cache state: the frozen payload is stored in the canonical
hostwatch-state.json under "monitor_payload_json".

Safety:
  - Kill switch (hostwatch.disabled): exit 0, no payload update, no stdout
    (avoids representing disabled→enabled as recovery).
  - Lock contention: exit nonzero, no stdout (fail-closed; do not emit a
    stale payload that could change the hash unexpectedly).
  - Dry-run: probe without writing state or log files.

Usage:
  hostwatch-monitor.py            normal monitor tick
  hostwatch-monitor.py --dry-run  probe only, no state writes
"""

import fcntl
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostwatch as hw

DRY_RUN = "--dry-run" in sys.argv


def main():
    # Kill switch: exit silently without updating state (not a recovery).
    if os.path.exists(hw.KILL_SWITCH):
        return 0

    if not os.path.exists(hw.CONFIG):
        sys.stderr.write(f"hostwatch-monitor: config missing at {hw.CONFIG}\n")
        return 1

    with open(hw.CONFIG) as fh:
        cfg = json.load(fh)

    if DRY_RUN:
        _code, output = hw._run(cfg, monitor=True)
        if output:
            print(output)
        return 0

    # Shared lock with normal hostwatch.py to prevent concurrent state mutations.
    try:
        lock_fd = hw._acquire_lock()
    except BlockingIOError:
        # Fail-closed nonzero, no stdout: another instance is mutating state.
        sys.stderr.write("hostwatch-monitor: lock held, skipping tick\n")
        return 1

    try:
        code, output = hw._run(cfg, monitor=True)
        if output:
            print(output)
        return code
    finally:
        hw._release_lock(lock_fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        import traceback
        sys.stderr.write(f"hostwatch-monitor FAILED: {exc}\n{traceback.format_exc()}\n")
        sys.exit(1)
