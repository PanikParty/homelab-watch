#!/usr/bin/env python3
"""
hostwatch-diagnose.py - read-only per-incident diagnostic collector.

Gathers bounded evidence for each active incident: reachability, routing,
SSH connectivity, systemd unit state, recent journal lines, resource and
process detail.  All probes run in parallel with individual timeouts; total
wall time is under 100 seconds.

Sources of truth:
  - Active incidents: canonical hostwatch-state.json (not a separate cache).
  - Systemd units: only those explicitly configured in hostwatch.json.
  - Default target: hosts that have active incidents; if none → no probes.

NO state is mutated.  NO credentials or full process args are collected.
NO remediation is performed.  Safe to run at any time.

Usage:
  hostwatch-diagnose.py [--host HOST ...] [--all] [--dry-run] [--help]

  --host HOST   Diagnose specific host(s) by config name.  Repeatable.
  --all         Diagnose every host in config.
  --dry-run     List what would be collected without running probes.
  --help        Show this help and exit.

Set HOSTWATCH_HOME to override the default /root/.hermes base path.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostwatch as hw

# Per-probe bounds.  Probes run in parallel so total << sum of timeouts.
PROBE_TIMEOUT = 12
JOURNAL_LINES = 40
PROC_ROWS = 20
GLOBAL_TIMEOUT = 90  # hard wall; futures cancelled after this


def _safe_name(s):
    """Strip any character that is not alphanumeric, dash, underscore, dot, @, :."""
    return re.sub(r"[^a-zA-Z0-9_.@:-]", "", str(s or ""))[:80]


def _run_local(cmd, timeout=PROBE_TIMEOUT):
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str),
                           capture_output=True, text=True, timeout=timeout)
        return r.returncode, ((r.stdout or "") + (r.stderr or ""))[:4000]
    except subprocess.TimeoutExpired:
        return 124, f"[timeout {timeout}s]"
    except Exception as exc:
        return 1, str(exc)[:200]


def _ssh(hcfg, cmd, timeout=PROBE_TIMEOUT):
    rc, out = hw.host_exec(hcfg, cmd, timeout=timeout)
    return rc, out[:4000]


# ---- individual probes ----

def probe_reachability(hcfg):
    ip = _safe_name(hcfg["ip"])
    rc, out = _run_local(["ping", "-c", "3", "-W", "2", ip], timeout=10)
    return {"ping_ok": rc == 0, "output": out[:300]}


def probe_route(hcfg):
    ip = _safe_name(hcfg["ip"])
    _, trace = _run_local(f"traceroute -n -m 10 -w 1 {ip} 2>&1 | head -15",
                          timeout=12)
    _, neigh = _run_local(
        f"ip neigh show {ip} 2>/dev/null || arp -n {ip} 2>/dev/null", timeout=5)
    return {"traceroute": trace[:800], "neighbour": neigh.strip()[:200]}


def probe_ssh(hcfg):
    rc, out = _ssh(hcfg, "echo SSH_OK && uptime", timeout=10)
    return {"ssh_ok": rc == 0 and "SSH_OK" in out, "uptime": out.strip()[:200]}


def probe_systemd(hcfg, units):
    """Return {unit: {status, rc}} for each configured unit only."""
    results = {}
    for unit in units:
        safe_unit = _safe_name(unit)
        if not safe_unit:
            continue
        rc, out = _ssh(hcfg,
                       f"systemctl status '{safe_unit}' --no-pager -l 2>&1 | head -30",
                       timeout=PROBE_TIMEOUT)
        results[unit] = {"rc": rc, "status": out[:1200]}
    return results


def probe_journal(hcfg, units):
    results = {}
    for unit in units:
        safe_unit = _safe_name(unit)
        if not safe_unit:
            continue
        rc, out = _ssh(hcfg,
                       f"journalctl -u '{safe_unit}' -n {JOURNAL_LINES} "
                       f"--no-pager -o short-iso 2>&1",
                       timeout=PROBE_TIMEOUT)
        results[unit] = out[:3000]
    return results


def probe_resources(hcfg):
    """Disk, memory, top processes.  Avoids ps args to prevent secret leakage."""
    rc, out = _ssh(hcfg,
                   f"df -h 2>/dev/null | head -20; "
                   f"echo '---'; free -h 2>/dev/null; "
                   f"echo '---'; "
                   # pid/comm/cpu/rss/elapsed only — no args/cmdline
                   f"ps -eo pid,comm,%cpu,rss,etimes --sort=-%cpu 2>/dev/null "
                   f"| head -{PROC_ROWS + 1}",
                   timeout=PROBE_TIMEOUT)
    return {"output": out[:3000], "rc": rc}


def probe_network(hcfg):
    """LISTEN sockets only (not established, to avoid leaking connection details)."""
    rc, out = _ssh(hcfg,
                   "ss -tlnp 2>/dev/null | head -30 "
                   "|| netstat -tlnp 2>/dev/null | head -30",
                   timeout=PROBE_TIMEOUT)
    return {"listen": out[:1500], "rc": rc}


# ---- host diagnostic ----

def diagnose_host(hcfg, incident_units, dry_run=False):
    name = hcfg["name"]
    if dry_run:
        return {"host": name, "dry_run": True,
                "would_probe": ["reachability", "route", "ssh",
                                "systemd", "journal", "resources", "network"],
                "units": incident_units}

    t0 = time.time()
    result = {"host": name, "ts": t0, "units": incident_units}

    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {
            "reachability": ex.submit(probe_reachability, hcfg),
            "route": ex.submit(probe_route, hcfg),
            "ssh": ex.submit(probe_ssh, hcfg),
            "resources": ex.submit(probe_resources, hcfg),
            "network": ex.submit(probe_network, hcfg),
        }
        if incident_units:
            futs["systemd"] = ex.submit(probe_systemd, hcfg, incident_units)
            futs["journal"] = ex.submit(probe_journal, hcfg, incident_units)

        remaining = GLOBAL_TIMEOUT - (time.time() - t0)
        for key, fut in futs.items():
            try:
                result[key] = fut.result(timeout=max(1, remaining))
                remaining = GLOBAL_TIMEOUT - (time.time() - t0)
            except Exception as exc:
                result[key] = {"error": str(exc)[:200]}

    result["elapsed_s"] = round(time.time() - t0, 1)
    return result


# ---- incident → unit mapping from canonical state ----

def _incident_unit_map(cfg):
    """Return {host_name: [unit, ...]} from canonical hostwatch-state.json.

    Uses only explicitly configured systemd unit names from hostwatch.json.
    host_down incidents (no unit) are included with an empty unit list so the
    host is diagnosed even without a specific unit.
    """
    unit_map = {}
    # Build config unit index: host → {unit_name, ...}
    configured_units = {}
    for svc in cfg.get("services", []):
        host = svc.get("host", "")
        unit = hw.base_unit(svc.get("unit", ""))
        if host and unit:
            configured_units.setdefault(host, set()).add(unit)

    try:
        with open(hw.STATE) as f:
            st = json.load(f)
        incidents = st.get("incidents", {})
    except FileNotFoundError:
        return {}
    except Exception:
        return {}

    for key, inc in incidents.items():
        host = inc.get("host", "")
        kind = inc.get("kind", "")
        if not host:
            continue
        unit_map.setdefault(host, [])
        if kind == "host_down":
            # No unit to probe; host entry present with empty list
            pass
        else:
            raw_unit = hw.base_unit(inc.get("unit") or inc.get("name") or "")
            # Only include units explicitly configured in hostwatch.json
            if raw_unit and raw_unit in configured_units.get(host, set()):
                if raw_unit not in unit_map[host]:
                    unit_map[host].append(raw_unit)
    return unit_map


# ---- main ----

def parse_args():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", metavar="HOST", nargs="+", default=[])
    p.add_argument("--all", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    return p.parse_args()


def main():
    args = parse_args()

    if not os.path.exists(hw.CONFIG):
        print(json.dumps({"error": f"config missing: {hw.CONFIG}"}))
        return 1

    with open(hw.CONFIG) as f:
        cfg = json.load(f)

    host_map = {h["name"]: h for h in cfg["hosts"]}

    if args.all:
        incident_unit_map = {name: [] for name in host_map}
    elif args.host:
        incident_unit_map = {name: [] for name in args.host}
    else:
        incident_unit_map = _incident_unit_map(cfg)
        if not incident_unit_map:
            # No active incidents → nothing to diagnose.
            print(json.dumps({"ts": time.time(), "hosts": [],
                              "note": "no active incidents in state"}))
            return 0

    t_global = time.time()
    results = []

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {}
        for name in incident_unit_map:
            if name not in host_map:
                results.append({"host": name, "error": "not in config"})
                continue
            hcfg = host_map[name]
            units = incident_unit_map[name]
            futs[ex.submit(diagnose_host, hcfg, units, args.dry_run)] = name

        global_remaining = GLOBAL_TIMEOUT - (time.time() - t_global)
        for fut in as_completed(futs, timeout=max(1, global_remaining)):
            try:
                results.append(fut.result(timeout=PROBE_TIMEOUT))
            except Exception as exc:
                results.append({"host": futs[fut], "error": str(exc)[:200]})

    report = {
        "ts": t_global,
        "elapsed_s": round(time.time() - t_global, 1),
        "hosts": results,
    }
    print(json.dumps(report, indent=2, default=str))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        import traceback
        print(json.dumps({"error": str(exc),
                          "traceback": traceback.format_exc()[-800:]}))
        sys.exit(1)
