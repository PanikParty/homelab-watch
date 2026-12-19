#!/usr/bin/env python3
"""
hostwatch.py - proactive homelab health watchdog with safe auto-remediation.

Runs as a Hermes no_agent cron job.  SILENT when the fleet is healthy: it
prints nothing and the cron system delivers nothing.  It prints a report ONLY
when a meaningful incident event occurs (new / severity-change / recovery /
six-hour reminder), a repair was attempted, or a defect threshold is crossed.

Design rules, never violated:
  * Only systemd units on the explicit `autofix` allowlist are ever restarted.
  * Never kill an unknown process.  Never reboot.  Never touch configs or data.
  * Every action is cooldown-gated and recorded to the log.
  * Container agents are excluded from CPU-runaway detection (lxcfs limitation).

Data source: the distbtop hub /api/snapshot (one call per tick).  Hosts missing
from the hub fall back to a direct :9779 probe, then to ping.

Usage:
  hostwatch.py            normal run (may remediate)
  hostwatch.py --dry-run  probe + report, take NO action, write NO files
  hostwatch.py --verbose  print every probe result even when healthy
  hostwatch.py --monitor  monitor mode: emit frozen event JSON (via monitor entry)

Set HOSTWATCH_HOME to override the default /root/.hermes base path (for tests).
"""

import fcntl
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# HOSTWATCH_HOME allows isolated test directories.  All derived paths follow.
BASE = os.environ.get("HOSTWATCH_HOME", "/root/.hermes")

os.environ.setdefault("HOME", "/root")
os.environ.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")

CONFIG = os.path.join(BASE, "scripts", "hostwatch.json")
STATE = os.path.join(BASE, "hostwatch-state.json")
LOCK = os.path.join(BASE, "hostwatch.lock")
LOG = os.path.join(BASE, "logs", "hostwatch.log")
KILL_SWITCH = os.path.join(BASE, "hostwatch.disabled")
HUB = "http://127.0.0.1:9780/api/snapshot"

DRY_RUN = "--dry-run" in sys.argv
VERBOSE = "--verbose" in sys.argv

# Freshness window for hub/agent metrics.
HUB_STALE_S = 120   # older than this → ignore
HUB_FUTURE_S = 60   # this far ahead → suspect clock skew, ignore

# Never restart these, whatever a rule says.
UNIT_DENYLIST = {
    "systemd-journald.service", "systemd-logind.service", "dbus.service",
    "ssh.service", "sshd.service", "networking.service", "networkmanager.service",
    "pve-cluster.service", "corosync.service", "pvedaemon.service", "pveproxy.service",
    "pve-firewall.service", "systemd-udevd.service",
}


# ---------------------------------------------------------------- utilities

def log(msg):
    if DRY_RUN:
        return
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(LOG, "a") as fh:
            fh.write(f"{ts} {msg}\n")
    except Exception:
        pass


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def base_unit(u):
    """Normalise unit name: drop .service suffix, lowercase."""
    return re.sub(r"\.service$", "", (u or "").strip()).lower()


def _parse_ts_s(entry):
    """Extract a freshness timestamp (seconds since epoch) from a metrics entry.

    Accepts fields: `time` (milliseconds, as used by distbtop hub), `ts`, or
    `timestamp` (either seconds or ms auto-detected by magnitude).

    Returns float seconds, or None if no timestamp field is present.
    Entries with no timestamp field MUST be rejected by callers; we never
    assume timestamp-less cached data is fresh.
    """
    for field in ("time", "ts", "timestamp"):
        raw = entry.get(field)
        if raw is None:
            continue
        try:
            v = float(raw)
        except (TypeError, ValueError):
            return -1  # malformed → signal rejection
        if not (0 < v < float("inf")):
            return -1  # NaN / inf / zero
        # distbtop hub uses milliseconds (e.g. 1792038228474)
        if v > 1e12:
            return v / 1000.0
        return v
    return None  # no timestamp field present


def _validate_state(st):
    """Raise ValueError if state dict has unexpected types (corruption guard)."""
    if not isinstance(st, dict):
        raise ValueError("state root must be a dict")
    for key in ("observations", "fixes", "alerts", "volatile", "incidents",
                 "last_emitted", "legacy_fixes", "failed_fixes"):
        if key in st and not isinstance(st[key], dict):
            raise ValueError(f"state[{key!r}] must be a dict, got {type(st[key]).__name__}")
    fixes = st.get("fixes", {})
    for k, v in fixes.items():
        if not isinstance(v, list):
            raise ValueError(f"state.fixes[{k!r}] must be a list")
    failed_fixes = st.get("failed_fixes", {})
    for k, v in failed_fixes.items():
        if not isinstance(v, list):
            raise ValueError(f"state.failed_fixes[{k!r}] must be a list")


def load_state():
    """Load persistent state.

    Missing file → return empty state (normal on first run).
    Corrupt/unreadable JSON or wrong types → raise (fail-closed; never silently
    reset state and potentially discard incident history).
    """
    try:
        with open(STATE) as fh:
            raw = fh.read()
    except FileNotFoundError:
        return {"observations": {}, "fixes": {}, "legacy_fixes": {},
                "alerts": {}, "volatile": {}, "incidents": {}, "last_emitted": {}}
    st = json.loads(raw)  # JSONDecodeError propagates to caller
    _validate_state(st)
    _migrate_legacy_fixes(st)
    st.setdefault("legacy_fixes", {})
    st.setdefault("incidents", {})
    st.setdefault("last_emitted", {})
    return st


def _migrate_legacy_fixes(st):
    """Move old bare-unit fix keys to legacy_fixes; they are not proven successes."""
    fixes = st.get("fixes", {})
    legacy = st.setdefault("legacy_fixes", {})
    for key in [k for k in list(fixes) if ":" not in k]:
        legacy.setdefault(key, []).extend(fixes.pop(key))


def save_state(st):
    """Atomically write state to disk.  Raises on write failure."""
    now = time.time()
    week = 7 * 86400
    day = 86400
    st["observations"] = {k: v for k, v in st.get("observations", {}).items()
                          if now - v.get("last_seen", 0) < week}
    st["fixes"] = {k: [t for t in v if now - t < week]
                   for k, v in st.get("fixes", {}).items() if v}
    st["failed_fixes"] = {k: [t for t in v if now - t < week]
                          for k, v in st.get("failed_fixes", {}).items() if v}
    st["legacy_fixes"] = {k: [t for t in v if now - t < week]
                          for k, v in st.get("legacy_fixes", {}).items() if v}
    st["alerts"] = {k: t for k, t in st.get("alerts", {}).items() if now - t < week}
    st["volatile"] = {k: v for k, v in (st.get("volatile") or {}).items()
                      if now - v.get("last", 0) < day}
    os.makedirs(BASE, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(st, fh, indent=1)
    os.replace(tmp, STATE)  # atomic; raises on failure


# ---------------------------------------------------------------- transport

def hub_snapshot(timeout=8):
    """One call → {normalised hostname: metrics dict}.

    Freshness rules (per blocking review):
      - online=false               → reject
      - timestamp missing          → reject (cannot confirm freshness)
      - timestamp malformed        → reject
      - timestamp > HUB_STALE_S ago → reject
      - timestamp > HUB_FUTURE_S ahead → reject (clock skew)

    The hub uses the `time` field in milliseconds.  `ts`/`timestamp` accepted
    as fallbacks with auto ms-vs-s detection.
    """
    try:
        req = urllib.request.Request(HUB, headers={"User-Agent": "hostwatch/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        log(f"WARN hub snapshot failed: {exc}")
        return {}

    now = time.time()
    result = {}
    for h in d.get("hosts", []):
        if not h.get("online", True):
            continue
        ts = _parse_ts_s(h)
        if ts is None:
            continue  # no timestamp → cannot confirm freshness → reject
        if ts < 0:
            continue  # malformed
        if now - ts > HUB_STALE_S:
            continue
        if ts > now + HUB_FUTURE_S:
            continue
        key = norm(h.get("host"))
        if key:
            result[key] = h
    return result


def agent_metrics(ip, timeout=5):
    """Fetch metrics from a distbtop agent directly.  Same freshness rules."""
    try:
        req = urllib.request.Request(f"http://{ip}:9779/metrics",
                                     headers={"User-Agent": "hostwatch/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            m = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None
    # Apply freshness check to direct agent data too.
    now = time.time()
    ts = _parse_ts_s(m)
    if ts is None:
        return None  # missing timestamp → reject (cannot confirm freshness)
    if ts < 0 or now - ts > HUB_STALE_S or ts > now + HUB_FUTURE_S:
        return None
    return m


def http_probe(url, timeout=6, accepted_statuses=None):
    """Return (state, detail).

    States:
      ok              – 2xx response, or code in accepted_statuses
      refused         – rc=7: connect failure (nothing listening / ICMP)
      connect_timeout – rc=28 + time_connect≈0: TCP never established
      hangs           – rc=28 + time_connect>0: TCP up, no HTTP response
      empty           – rc=52/56: TCP accepted then died mid-response
      error           – HTTP 5xx, or 3xx/4xx not in accepted_statuses, or curl error

    Default success is 2xx only.  3xx/4xx that are not in accepted_statuses
    count as errors (service reachable but not healthy).

    rc=7 is an unambiguous connect failure.  rc=28 is distinguished via
    time_connect from curl's write-out: zero means TCP never established
    (connect timeout); nonzero means TCP was up (response timeout / hangs).
    We never assert 'TCP accepted' without timing evidence.
    """
    try:
        r = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null",
             "-m", str(timeout),
             "--connect-timeout", str(max(1, timeout - 1)),
             "-w", "%{http_code}\t%{time_connect}\t%{remote_ip}",
             url],
            capture_output=True, text=True, timeout=timeout + 4)
    except subprocess.TimeoutExpired:
        return "hangs", f"no curl response within {timeout + 4}s"
    except Exception as exc:
        return "error", str(exc)[:80]

    raw = r.stdout.strip()
    parts = raw.split("\t")
    code = parts[0] if parts else "000"
    try:
        time_connect = float(parts[1]) if len(parts) > 1 else 0.0
    except (ValueError, IndexError):
        time_connect = 0.0
    remote_ip = parts[2].strip() if len(parts) > 2 else ""
    err = r.stderr.strip()[:120]
    rc = r.returncode

    if rc == 0:
        try:
            code_int = int(code)
        except ValueError:
            return "error", f"unexpected HTTP code {code!r}"
        if 500 <= code_int < 600:
            return "error", f"HTTP {code} (server error)"
        if accepted_statuses and code_int in accepted_statuses:
            return "ok", f"HTTP {code} (accepted)"
        if 200 <= code_int < 300:
            return "ok", f"HTTP {code}"
        # 3xx / 4xx not in accepted_statuses
        return "error", f"HTTP {code}"

    if rc == 7:
        return "refused", f"connection failed {err}"
    if rc == 28:
        if time_connect > 0.001:
            loc = f" to {remote_ip}" if remote_ip else ""
            return "hangs", f"TCP connected{loc}, no HTTP response within {timeout}s"
        return "connect_timeout", f"connection timed out (no TCP in {timeout}s) {err}"
    if rc == 52:
        return "empty", "accepted TCP then died mid-response"
    if rc == 56:
        return "empty", "recv failure mid-response"
    return "error", f"curl rc={rc} {err}"


def ping(ip, timeout=2):
    try:
        return subprocess.run(["ping", "-c", "1", "-W", str(timeout), ip],
                              capture_output=True).returncode == 0
    except Exception:
        return False


def arp_alive(ip, timeout=2):
    """True when the IP answers ARP — the box is powered and its NIC is up
    even though ICMP/TCP may be dropped (e.g. booted into Windows, whose
    firewall drops ping while the agent is absent).  Same-L2 only."""
    try:
        r = subprocess.run(["arping", "-c", "1", "-w", str(timeout), ip],
                           capture_output=True, text=True, timeout=timeout + 3)
    except Exception:
        return False
    return r.returncode == 0 and "Unicast reply" in (r.stdout or "")


def host_exec(hcfg, cmd, timeout=15):
    """Run a shell command on a host per its exec spec.  Returns (rc, output)."""
    ex = hcfg.get("exec", {})
    via = ex.get("via")
    try:
        if via == "local":
            argv = ["bash", "-c", cmd]
        elif via == "ssh":
            alias = ex.get("alias") or hcfg["ip"]
            argv = ["ssh", "-o", "ConnectTimeout=6", "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=no", alias, cmd]
        elif via == "pct":
            argv = ["ssh", "-o", "ConnectTimeout=6", "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=no", ex["parent"],
                    f"pct exec {ex['ctid']} -- sh -c {json.dumps(cmd)}"]
        else:
            return 1, "unknown exec spec"
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except Exception as exc:
        return 1, str(exc)[:120]


def sudo_prefix(hcfg):
    ex = hcfg.get("exec", {})
    if ex.get("alias") == "dxp4800":
        return ""
    if ex.get("sudo"):
        return "sudo -n "
    return ""


# ---------------------------------------------------------------- detection

def _parse_ts(s):
    """Parse an ISO-8601 timestamp; naive values are read as local time."""
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
    except Exception:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.timestamp()


MAINT_FILE = os.path.join(BASE, "hostwatch.maintenance.json")


def maintenance_hosts(cfg, now=None):
    """Return {host_name: {note, until}} for hosts under declared maintenance.

    Two sources, both optional:
      * per-host ``maintenance_until`` in hostwatch.json (durable/structural)
      * ``$BASE/hostwatch.maintenance.json`` — transient override, untracked:
            {"hosts": {"proxmox1": {"until": "2026-10-18T18:30:00-07:00",
                                     "note": "powered off for cooling"}}}
    A host is quiet while its window is in the future. Hosts naming it in
    ``parent_host`` inherit that window (a VM/LXC follows its hypervisor), so
    powering off proxmox1 also quiets media03/mediavault with one entry.
    """
    now = time.time() if now is None else now
    hosts = cfg.get("hosts", [])

    declared = {}
    for h in hosts:
        if h.get("maintenance_until"):
            declared[h["name"]] = {"until": h["maintenance_until"],
                                   "note": h.get("maintenance_note", "") or ""}
    try:
        with open(MAINT_FILE) as fh:
            over = (json.load(fh) or {}).get("hosts") or {}
        for name, spec in over.items():
            if isinstance(spec, str):
                spec = {"until": spec}
            declared[name] = {"until": (spec or {}).get("until"),
                              "note": (spec or {}).get("note", "") or ""}
    except FileNotFoundError:
        pass
    except Exception as exc:  # malformed override must never disable the watch
        log(f"WARN maintenance override unreadable ({exc}); ignoring")

    active = {}
    for name, spec in declared.items():
        until = _parse_ts(spec["until"])
        if until and until > now:
            active[name] = {"note": spec["note"], "until": spec["until"]}
    for _ in range(4):  # resolve short inheritance chains; fleet is tiny
        for h in hosts:
            p = h.get("parent_host")
            if p in active and h["name"] not in active:
                note = active[p]["note"]
                active[h["name"]] = {
                    "note": (f"follows {p}" + (f" – {note}" if note else "")),
                    "until": active[p]["until"],
                }
    return active



def check_hosts(cfg, maint=None):
    """Reachability + resource pressure.  Hub first, then agent, then ping."""
    th = cfg["thresholds"]
    maint = maint or {}
    hosts = [h for h in cfg["hosts"] if h["name"] not in maint]
    hub = hub_snapshot()

    results = {}
    # Maintenance hosts are reported but never probed, so a deliberately
    # powered-off box cannot raise host_down or trip a remote agent.
    for h in cfg["hosts"]:
        if h["name"] in maint:
            results[h["name"]] = {"host": h, "metrics": None, "ping": None,
                                  "src": "maintenance",
                                  "maintenance": maint[h["name"]]}

    def collect(h):
        key = norm(h.get("hub_name") or h["name"])
        m = hub.get(key)
        src = "hub"
        if m is None:
            probe_ip = "127.0.0.1" if h.get("exec", {}).get("via") == "local" else h["ip"]
            m = agent_metrics(probe_ip) or agent_metrics(h["ip"])
            src = "agent" if m else "none"
        alive = ping(h["ip"])
        return h["name"], {"host": h, "metrics": m, "ping": alive, "src": src}

    with ThreadPoolExecutor(max_workers=10) as ex:
        for name, res in ex.map(collect, hosts):
            results[name] = res

    findings = []
    for name, r in results.items():
        h, m = r["host"], r["metrics"]
        if r.get("src") == "maintenance":
            continue
        if m is None and not r["ping"]:
            # Dual-boot hosts (e.g. framework used for Windows gaming) are
            # powered and ARP-answering while ICMP and the agent are gone.
            # Only a host that fails ARP too is actually down.
            alt = h.get("dual_boot_os")
            if alt and arp_alive(h["ip"]):
                findings.append(dict(sev="info", host=name, kind="host_down",
                                     detail=(f"alive on LAN (ARP reply) but no ICMP or agent "
                                             f"- expected: booted into {alt}")))
                continue
            findings.append(dict(sev="critical", host=name, kind="host_down",
                                 detail="unreachable (no agent, no ping)"))
            continue
        if m is None:
            if h.get("expect_no_agent"):
                continue
            findings.append(dict(sev="warn", host=name, kind="agent_down",
                                 detail="host pings but no metrics source"))
            continue

        d = m.get("disk", {}) or {}
        cand = []
        if d.get("fs_used") and d.get("fs_total"):
            cand.append(("/", d["fs_used"], d["fs_total"]))
        for f in (d.get("fs") or []):
            if f.get("total") and f.get("mount"):
                cand.append((f["mount"], f["used"], f["total"]))
        seen_fs = set()
        for mount, used, total in cand:
            if total < th.get("disk_min_gib", 5) * 2**30:
                continue
            # Dedupe the SAME filesystem (bind mounts such as /tmp and
            # /var/tmp report identical statvfs numbers), not every
            # filesystem that happens to have the same capacity.
            ident = (total, used)
            if ident in seen_fs:
                continue
            seen_fs.add(ident)
            pct = 100.0 * used / total
            if pct >= th["disk_warn_pct"]:
                findings.append(dict(sev="warn", host=name, kind="disk",
                                     mount=mount,
                                     detail=f"{mount} {pct:.0f}% full "
                                            f"({used/2**30:.0f}/{total/2**30:.0f} GiB)"))

        mem = m.get("mem", {}) or {}
        if mem.get("total"):
            used_pct = 100.0 * mem["used"] / mem["total"]
            if used_pct >= th["mem_warn_pct"]:
                findings.append(dict(sev="warn", host=name, kind="mem",
                                     detail=f"memory {used_pct:.0f}% used "
                                            f"({mem['used']/2**30:.1f}/"
                                            f"{mem['total']/2**30:.1f} GiB), "
                                            f"avail {(mem.get('avail') or 0)/2**30:.1f} GiB"))

        n = m.get("num_cpu") or 1
        l1 = (m.get("load") or [0])[0] or 0
        if l1 > th["load_per_cpu_warn"] * n:
            findings.append(dict(sev="warn", host=name, kind="load",
                                 detail=f"load {l1:.1f} on {n} cores "
                                        f"({l1/n:.1f}x per core)"))

        tc = m.get("temp_c") or 0
        if tc and tc >= th.get("temp_warn_c", 78):
            findings.append(dict(sev="warn", host=name, kind="temp",
                                 detail=f"temperature {tc:.0f}C"))

        if h.get("container"):
            continue
        for p in (m.get("procs") or []):
            try:
                cpu = float(p.get("cpu") or 0)
            except Exception:
                continue
            if cpu >= th["runaway_cpu_pct"]:
                findings.append(dict(sev="warn", host=name, kind="cpu_suspect",
                                     pid=p.get("pid"), proc=p.get("name"), cpu=cpu,
                                     detail=f"{p.get('name')} (pid {p.get('pid')}) "
                                            f"at {cpu:.0f}% of a core"))
    return results, findings, hub


def resolve_runaway(cfg, hostname, hostcfg, finding, st):
    """Confirm a CPU suspect is a genuine runaway.  Returns None if process is gone."""
    th = cfg["thresholds"]
    pid = finding.get("pid")
    if not pid:
        return finding

    cmd = (
        f"pid={pid}; "
        f"if [ ! -r /proc/$pid/stat ]; then echo GONE; exit 0; fi; "
        f"start=$(awk '{{print $22}}' /proc/$pid/stat 2>/dev/null); "
        f"uptime=$(awk '{{print int($1)}}' /proc/uptime 2>/dev/null); "
        f"hz=$(getconf CLK_TCK 2>/dev/null || echo 100); "
        f"age=$(( uptime - (start/hz) )); "
        f"unit=$(grep -oE '[a-zA-Z0-9_@:.-]+\\.service' /proc/$pid/cgroup "
        f"  2>/dev/null | head -1); "
        f"rss=$(awk '/^VmRSS/{{print $2}}' /proc/$pid/status 2>/dev/null); "
        f"echo \"start=$start age=$age unit=$unit rss=$rss\""
    )
    rc, out = host_exec(hostcfg, cmd)
    if rc != 0 or "GONE" in out:
        return None  # process gone → drop this finding

    info = {}
    for tok in out.strip().split():
        if "=" in tok:
            k, _, v = tok.partition("=")
            info[k] = v
    try:
        age = int(info.get("age", 0))
    except Exception:
        age = 0

    # Stable identity: hostname + PID + start-tick prevents recycled-PID confusion.
    start_tick = info.get("start", "?")
    key = f"{hostname}:{pid}:{start_tick}"
    now = time.time()
    TICK_WINDOW = 1800  # consecutive = within 30 min
    obs = st["observations"].setdefault(key, {})
    obs.setdefault("first_seen", now)
    obs.setdefault("consecutive", 0)
    obs.setdefault("last_tick", 0)
    obs.setdefault("ticks", 0)
    # Normalize old observations that may be missing these fields.
    if "last_tick" not in obs:
        obs["last_tick"] = 0
    if "consecutive" not in obs:
        obs["consecutive"] = 0
    if obs["last_tick"] and now - obs["last_tick"] < TICK_WINDOW:
        obs["consecutive"] += 1
    else:
        obs["consecutive"] = 1
        obs["first_seen"] = now
    obs["ticks"] += 1
    obs["last_tick"] = now
    obs["last_seen"] = now
    obs["proc"] = finding.get("proc")

    long_enough = age >= th["runaway_min_age_s"]
    persistent = (obs["consecutive"] >= th["runaway_min_ticks"] and
                  now - obs["first_seen"] >= th["runaway_min_span_s"])

    finding["unit"] = info.get("unit")
    finding["age_s"] = age
    finding["ticks"] = obs["consecutive"]
    finding["rss"] = info.get("rss")
    finding["proc_start"] = start_tick  # identity field for stable key

    if not (long_enough and persistent):
        finding["sev"] = "info"
        finding["detail"] = finding.get("detail", "") + (f" - holding: age {age//60}m/"
                              f"{th['runaway_min_age_s']//60}m, "
                              f"consecutive {obs['consecutive']}x/"
                              f"{th['runaway_min_ticks']}x")
    return finding


def check_services(cfg, maint=None):
    maint = maint or {}
    svcs = [s for s in cfg["services"]
            if s.get("probe") and s.get("host") not in maint]


    def one(s):
        state, detail = http_probe(s["probe"],
                                   accepted_statuses=s.get("accepted_statuses"))
        return s, state, detail

    with ThreadPoolExecutor(max_workers=12) as ex:
        return list(ex.map(one, svcs))


# ---------------------------------------------------------------- incident helpers

def suppress_child_incidents(findings):
    """Downgrade service/resource incidents when the parent host is host_down."""
    down_hosts = {f["host"] for f in findings if f.get("kind") == "host_down"}
    result = []
    for f in findings:
        f = dict(f)
        if f.get("host") in down_hosts and f.get("kind") != "host_down":
            f["suppressed"] = True
            f["sev"] = "info"
            f["detail"] = f.get("detail", "") + " [suppressed: host unreachable]"
        else:
            f.setdefault("suppressed", False)
        result.append(f)
    return result


def incident_key(f):
    """Stable string identity: host:kind:discriminator.

    Discriminator is specific enough that unrelated checks never collapse:
      service     → service name (endpoint-specific)
      disk        → mount point
      cpu_suspect → proc name + start tick (not shifting PID or age)
      others      → kind itself
    """
    kind = f.get("kind", "unknown")
    host = f.get("host", "?")
    if kind == "service":
        disc = f.get("name") or kind
    elif kind == "disk":
        disc = f.get("mount") or kind
    elif kind == "cpu_suspect":
        disc = f"{f.get('proc', 'unknown')}:{f.get('proc_start', '?')}"
    else:
        disc = kind
    return f"{host}:{kind}:{disc}"


def diff_incidents(current, prior, last_emitted, reminder_s=21600, suppressed_keys=None):
    """Return {key: {event_type, ...}} for incidents that need an alert.

    Event types: new / recovered / severity_change / reminder / suppressed.

    Material state change (e.g. refused → hangs, same sev) also triggers
    severity_change so service state transitions are never silently dropped.

    Six-hour reminder uses reminder_s from config (alert_cooldown_s), not a
    hardcoded constant.

    Startup with empty prior emits NO recovered events.

    suppressed_keys: set of incident keys that vanished from current_incidents
    because the parent host is down (not genuine recovery).  These emit
    event_type "suppressed" instead of "recovered".

    A prior service incident whose host appears in current as host_down is
    also treated as suppressed, not recovered, even if the caller did not
    explicitly pass its key in suppressed_keys.
    """
    now = time.time()
    events = {}
    _suppressed = set(suppressed_keys or set())

    # Build set of hosts currently known to be down.
    down_hosts = {inc.get("host") for inc in current.values()
                  if inc.get("kind") == "host_down"}

    for key, inc in current.items():
        if key not in prior:
            events[key] = {**inc, "event_type": "new"}
        else:
            sev_changed = inc.get("sev") != prior[key].get("sev")
            # Material state change for service probes (refused↔hangs etc.)
            state_changed = (inc.get("state") != prior[key].get("state") and
                             inc.get("kind") == "service")
            if sev_changed or state_changed:
                events[key] = {**inc, "event_type": "severity_change",
                               "prev_sev": prior[key].get("sev"),
                               "prev_state": prior[key].get("state")}
            elif now - last_emitted.get(key, 0) >= reminder_s:
                events[key] = {**inc, "event_type": "reminder"}

    # Recovery only when prior state is known (never at startup).
    # Suppressed incidents (parent host down) get event_type "suppressed",
    # not "recovered", because service health is unknown.
    if prior:
        for key, inc in prior.items():
            if key not in current:
                # Also suppress if the incident's host is currently host_down.
                host_currently_down = inc.get("host") in down_hosts
                if key in _suppressed or host_currently_down:
                    events[key] = {**inc, "event_type": "suppressed",
                                   "detail": (inc.get("detail", "") +
                                              " [parent host unreachable]").strip()}
                else:
                    events[key] = {**inc, "event_type": "recovered"}

    return events


# ---------------------------------------------------------------- remediation

def _unit_autofixed(cfg, host, unit):
    if not unit:
        return False
    b = base_unit(unit)
    for s in cfg.get("services", []):
        if s.get("host") == host and s.get("autofix") and base_unit(s.get("unit", "")) == b:
            return True
    return False


def maybe_fix(cfg, st, hostcfg, unit, reason, summary):
    """Restart a unit iff it is on the allowlist, not in denylist, not in cooldown.

    Internal allowlist check (host+unit) provides defence-in-depth even when
    called directly.  Cooldown is host-scoped.  Failed SSH does not count as a
    successful restart.  Returns a result dict with:
      attempted          – True when restart command was issued
      command_success    – systemctl returned 0 and reported active
      application_verified – endpoint reprobe returned ok (or no probe)
      ok                 – command_success AND application_verified
    """
    th = cfg["thresholds"]
    now = time.time()
    if not unit:
        return None

    # Denylist check (infra-critical units).
    if unit in UNIT_DENYLIST or base_unit(unit) in {base_unit(u) for u in UNIT_DENYLIST}:
        log(f"SKIP {unit}: denylist")
        return None

    # Internal allowlist check: must be explicitly listed with autofix=true.
    if not _unit_autofixed(cfg, hostcfg["name"], unit):
        log(f"SKIP {unit} on {hostcfg['name']}: not in autofix allowlist")
        return None

    # Host-scoped cooldown (key = "hostname:unit"). Check both successful and
    # failed attempts so SSH failures cannot retry each tick.
    fix_key = f"{hostcfg['name']}:{base_unit(unit)}"
    recent_ok = list(st["fixes"].get(fix_key) or [])
    recent_fail = list((st.get("failed_fixes") or {}).get(fix_key) or [])
    all_attempts = sorted(recent_ok + recent_fail)
    if all_attempts and now - all_attempts[-1] < th["fix_cooldown_s"]:
        log(f"SKIP {unit}: cooldown on {hostcfg['name']}")
        return None

    if DRY_RUN:
        log(f"DRY-RUN would restart {unit} ({reason})")
        return dict(unit=unit, host=hostcfg["name"],
                    attempted=False, command_success=None, application_verified=None,
                    ok=None, dry_run=True, summary=summary, elapsed=0)

    prefix = sudo_prefix(hostcfg)
    t0 = time.time()
    rc, out = host_exec(hostcfg,
                        f"{prefix}systemctl restart {unit} && sleep 2 && "
                        f"{prefix}systemctl is-active {unit} && "
                        f"echo NEWPID=$({prefix}systemctl show -p MainPID --value {unit})",
                        timeout=90)
    command_success = rc == 0 and "active" in out
    newpid = ""
    mm = re.search(r"NEWPID=(\d+)", out)
    if mm:
        newpid = mm.group(1)

    # Application verification: reprobe the service endpoint if available.
    application_verified = False
    if command_success:
        probe_url = probe_accepted = None
        for svc in cfg.get("services", []):
            if (svc.get("host") == hostcfg["name"] and
                    base_unit(svc.get("unit", "")) == base_unit(unit) and
                    svc.get("probe")):
                probe_url = svc["probe"]
                probe_accepted = svc.get("accepted_statuses")
                break
        if probe_url:
            vstate, _ = http_probe(probe_url, accepted_statuses=probe_accepted)
            application_verified = vstate == "ok"
        else:
            application_verified = command_success

    ok = command_success and application_verified

    # Only record proven successful restarts in fixes (drives defect escalation).
    if command_success:
        st["fixes"].setdefault(fix_key, []).append(now)
    else:
        # Track failed attempts separately; do not count as restarts.
        st.setdefault("failed_fixes", {}).setdefault(fix_key, []).append(now)

    log(f"FIX {unit} on {hostcfg['name']} ({reason}): "
        f"cmd_ok={command_success} app_ok={application_verified} pid={newpid}")
    return dict(unit=unit, host=hostcfg["name"], attempted=True,
                command_success=command_success, application_verified=application_verified,
                ok=ok, dry_run=False, summary=summary, newpid=newpid,
                elapsed=round(time.time() - t0, 1),
                detail=out.strip().replace("\n", " ")[:150])


# ---------------------------------------------------------------- volatile gate

def _volatile_min_samples(cfg, key):
    """Consecutive samples required before a volatile metric counts as real.

    Default 2 (two consecutive ticks).  thresholds.volatile_gate_samples maps
    "<host>:<kind>" to a higher count for metrics whose single-tick readings
    are known to be noisy (e.g. core-temp spikes near the warn gate).
    """
    th = (cfg or {}).get("thresholds") or {}
    overrides = th.get("volatile_gate_samples") or {}
    try:
        need = int(overrides.get(key, th.get("volatile_gate_default", 2)))
    except (TypeError, ValueError):
        need = 2
    return max(2, need)


def _apply_volatile_gate(findings, st, now, cfg=None, min_span=300):
    """Require N consecutive observations ≥ min_span apart for temp/load/mem.

    N comes from thresholds.volatile_gate_samples per "<host>:<kind>", else
    thresholds.volatile_gate_default (2).  A streak is also broken when the
    gap since the previous sample exceeds volatile_gate_max_gap_s (default
    1800), so "consecutive" means consecutive ticks, not samples scattered
    across hours.
    """
    th = (cfg or {}).get("thresholds") or {}
    try:
        max_gap = int(th.get("volatile_gate_max_gap_s", 1800))
    except (TypeError, ValueError):
        max_gap = 1800
    if max_gap <= 0:
        max_gap = 1800
    VOLATILE = {"temp", "load", "mem"}
    seen_vol = set()
    for f in findings:
        if f.get("kind") not in VOLATILE or f.get("suppressed"):
            continue
        key = f"{f['host']}:{f['kind']}"
        seen_vol.add(key)
        need = _volatile_min_samples(cfg, key)
        ob = st.setdefault("volatile", {}).setdefault(key, {"first": now, "n": 0})
        prev_last = ob.get("last")
        if prev_last is not None and now - prev_last > max_gap:
            # Streak was interrupted (missed ticks): start over.
            ob["first"] = now
            ob["n"] = 0
        ob["n"] += 1
        ob["last"] = now
        if ob["n"] >= need and now - ob["first"] >= min_span:
            f["persisted"] = True
        else:
            f["sev"] = "info"
            f["persisted"] = False
            f["held"] = True
            f["detail"] += (f" (sample {ob['n']}/{need} – confirming, "
                            f"needs {need} consecutive)")
    # Reset gate for metrics that cleared this tick.
    st["volatile"] = {k: v for k, v in (st.get("volatile") or {}).items()
                      if k in seen_vol}


# ---------------------------------------------------------------- defect tracking

def _detect_new_escalations(cfg, st, now):
    """Return list of fix_key strings that newly crossed the defect threshold."""
    th = cfg["thresholds"]
    already = set(st.get("escalated", {}).keys())
    new_esc = []
    for fix_key, times in (st.get("fixes") or {}).items():
        recent = [t for t in times if now - t < th["defect_window_s"]]
        if len(recent) >= th["defect_repeat_count"]:
            if fix_key not in already:
                new_esc.append(fix_key)
                st.setdefault("escalated", {})[fix_key] = now
    # Clear escalated flag when restart count drops back below threshold.
    for fix_key in list(st.get("escalated", {})):
        recent = [t for t in st["fixes"].get(fix_key, [])
                  if now - t < th["defect_window_s"]]
        if len(recent) < th["defect_repeat_count"]:
            del st["escalated"][fix_key]
    return new_esc


def _fixed_this_run(host, f, fixes):
    """True iff this finding was successfully fixed in this run on the same host."""
    b = base_unit(f.get("unit"))
    return bool(b) and any(
        base_unit(fx.get("unit")) == b and fx.get("host") == host and fx.get("ok")
        for fx in fixes)


# ---------------------------------------------------------------- payload builders

def _build_monitor_payload(current_incidents, events, new_escalations, fixes, now,
                           max_bytes=7900, maint=None):
    """Build monitor JSON payload; guarantee <=max_bytes UTF-8 encoded."""
    active = {k: v for k, v in current_incidents.items()
              if v.get("sev") in ("warn", "critical")}
    event_types = sorted({e["event_type"] for e in events.values()}) if events else []
    fix_summaries = [
        {"unit": fx.get("unit"), "host": fx.get("host"),
         "ok": fx.get("ok"), "command_success": fx.get("command_success"),
         "application_verified": fx.get("application_verified"),
         "summary": fx.get("summary")}
        for fx in (fixes or [])[:20]
    ]

    def _truncate(payload, detail_len):
        p = json.loads(json.dumps(payload))  # deep copy
        for d in (p.get("incidents", {}), p.get("events", {})):
            for v in d.values():
                if "detail" in v:
                    v["detail"] = v["detail"][:detail_len]
        return p

    # Deep-copy active and events to avoid mutating caller's dicts.
    active = json.loads(json.dumps(active))
    events_copy = json.loads(json.dumps(events))

    payload = {
        "generated_at": now,
        "state_file": STATE,
        "incidents": active,
        "events": events_copy,
        "event_types": event_types,
        "new_escalations": new_escalations,
        "fixes_this_run": fix_summaries,
        "fixes_count": len(fix_summaries),
        "summary": f"{len(active)} active" if active else "healthy",
    }
    if maint:
        payload["maintenance"] = {k: v for k, v in sorted(maint.items())}
        payload["summary"] += f", {len(maint)} in maintenance"
    # Guarantee size cap: trim detail progressively.
    for limit in (300, 120, 60, 0):
        p = _truncate(payload, limit) if limit < 300 else payload
        if len(json.dumps(p, sort_keys=True).encode()) <= max_bytes:
            return p
    # Drop detail entirely, keep identities.
    for d in (payload.get("incidents", {}), payload.get("events", {})):
        for v in d.values():
            v.pop("detail", None)
    if len(json.dumps(payload, sort_keys=True).encode()) <= max_bytes:
        return payload
    # Oversized even with no detail: compact summary with counts and bounded identities.
    # Iteratively trim event list until it fits.
    event_keys = list(events_copy.keys())
    incident_keys_list = list(active.keys())
    for ev_limit in range(min(20, len(event_keys)), -1, -1):
        compact = {
            "generated_at": now,
            "state_file": STATE,
            "event_types": event_types,
            "new_escalations": new_escalations[:5],
            "fixes_this_run": len(fix_summaries),
            "fixes_count": len(fix_summaries),
            "summary": f"{len(active)} active" if active else "healthy",
            "incident_count": len(active),
            "event_count": len(events_copy),
            "incident_keys": incident_keys_list[:20],
            "event_keys": event_keys[:ev_limit],
            "truncated": True,
        }
        if len(json.dumps(compact, sort_keys=True).encode()) <= max_bytes:
            return compact
    # Absolute last resort: counts only.
    return {
        "generated_at": now,
        "state_file": STATE,
        "summary": f"{len(active)} active" if active else "healthy",
        "incident_count": len(active),
        "event_count": len(events_copy),
        "fixes_count": len(fix_summaries),
        "truncated": True,
    }


def _build_human_report(host_results, svc_results, findings, fixes,
                        unresolved, escalations, events, cfg):
    lines = []
    maint = {name: (r.get("maintenance") or {})
             for name, r in (host_results or {}).items()
             if r.get("src") == "maintenance"}
    if maint:
        lines.append("**MAINTENANCE** (probes paused – declared, not a fault)")
        for name, info in sorted(maint.items()):
            lines.append(f"- {name}: {info.get('note') or 'declared maintenance'}"
                         f" (until {info.get('until') or 'unspecified'})")
        lines.append("")
    if events:
        ev_tags = sorted({e["event_type"] for e in events.values()})
        lines.append(f"**EVENTS** [{', '.join(ev_tags)}]")
        for key, ev in events.items():
            tag = ev["event_type"].upper()
            lines.append(f"- [{tag}] {ev.get('host')}: {ev.get('detail', key)}")
        lines.append("")

    if fixes:
        lines.append("**FIXED**")
        for fx in fixes:
            if fx.get("dry_run"):
                lines.append(f"- (dry-run) would restart `{fx['unit']}` – {fx['summary']}")
            elif fx.get("ok"):
                lines.append(f"- `{fx['unit']}` on {fx['host']} restarted "
                             f"in {fx['elapsed']}s"
                             f"{' pid ' + fx['newpid'] if fx.get('newpid') else ''}"
                             f" – {fx['summary']}")
            else:
                lines.append(f"- **`{fx['unit']}` on {fx['host']} FAILED** – "
                             f"{fx['summary']} ({fx.get('detail','')[:120]})")
        lines.append("")

    if unresolved:
        lines.append("**NEEDS ATTENTION**")
        for f in unresolved:
            lines.append(f"- {f['host']}: {f['detail']}")
        lines.append("")

    if escalations:
        lines.append("**RECURRING – needs a real fix**")
        for e in escalations:
            lines.append(f"- `{e}` crossed defect threshold")
        lines.append("")

    if VERBOSE:
        lines.append("**FLEET**")
        for h in cfg["hosts"]:
            r = host_results.get(h["name"], {})
            m = r.get("metrics")
            if m:
                txt = (f"cpu {m.get('cpu',{}).get('total',0):.1f}%  "
                       f"load {(m.get('load') or [0])[0]:.2f}/{m.get('num_cpu')}c  "
                       f"temp {m.get('temp_c')}C  via {r.get('src')}")
            elif r.get("ping"):
                txt = "ping only (no metrics)"
            elif r.get("src") == "maintenance":
                txt = "MAINTENANCE – " + ((r.get("maintenance") or {}).get("note") or "paused")
            else:
                txt = "UNREACHABLE"
            lines.append(f"- {h['name']}: {txt}")
        lines.append("")
        lines.append("**SERVICES**")
        for s, state, detail in svc_results:
            lines.append(f"- {s['host']}/{s['name']}: {state} – {detail}")
        lines.append("")
        held = [f for f in findings if f.get("sev") == "info"]
        if held:
            lines.append("**HELD**")
            for f in held:
                lines.append(f"- {f['host']}: {f['detail']}")
            lines.append("")

    stamp = datetime.now().strftime("%Y-%m-%d %H:%M %Z").strip()
    nf = sum(1 for f in findings if f.get("sev") in ("warn", "critical"))
    head = (f"homelab-watch – {stamp}\n"
            f"{len(host_results)} hosts / {len(svc_results)} services"
            + (f" – {len(fixes)} fixed" if fixes else "")
            + (f" – {nf} findings" if nf else ""))
    out = head + "\n\n" + "\n".join(lines).rstrip()

    # Discord 2000-char cap.
    if len(out) > 1850:
        keep = []
        for ln in lines:
            trial = head + "\n\n" + "\n".join(keep + [ln])
            if len(trial) > 1700:
                keep.append(f"- _(+{len(lines)-len(keep)} more – full log: {LOG})_")
                break
            keep.append(ln)
        out = head + "\n\n" + "\n".join(keep).rstrip()
    return out


# ---------------------------------------------------------------- unified sweep

def _run(cfg, monitor=False):
    """Unified sweep + state + event-gated output.

    Returns (exit_code, output_string_or_None).

    monitor=False (normal):  output only on new events/fixes/escalations; silent otherwise.
    monitor=True:            always returns a string (frozen event payload from state);
                             payload changes only when meaningful events occur so the
                             cron hash suppresses no-change ticks.
    """
    st = load_state()
    now = time.time()
    th = cfg["thresholds"]
    reminder_s = th.get("alert_cooldown_s", 6 * 3600)

    # ---- sweep ----
    maint = maintenance_hosts(cfg, now)
    host_results, findings, hub = check_hosts(cfg, maint)
    hostcfg_map = {h["name"]: h for h in cfg["hosts"]}

    svc_results = check_services(cfg, maint)

    for s, state, detail in svc_results:
        if state == "ok":
            continue
        sev = "critical" if state in ("hangs", "empty", "error", "connect_timeout") else "warn"
        findings.append(dict(sev=sev, host=s["host"], kind="service",
                             unit=s.get("unit"), name=s["name"],
                             state=state,
                             autofix=bool(s.get("autofix")),
                             detail=f"{s['name']} – {detail}"))

    # ---- suppression ----
    findings = suppress_child_incidents(findings)

    # ---- CPU runaway deep-dive (SSH; only for unsuppressed suspects) ----
    to_remove = []
    for f in findings:
        if f.get("kind") == "cpu_suspect" and not f.get("suppressed"):
            resolved = resolve_runaway(cfg, f["host"], hostcfg_map[f["host"]], f, st)
            if resolved is None:
                to_remove.append(f)
    for f in to_remove:
        findings.remove(f)

    # ---- volatile persistence gate ----
    _apply_volatile_gate(findings, st, now, cfg)

    # ---- repairs (allowlisted only; DRY_RUN guarded inside maybe_fix) ----
    fixes = []
    for f in findings:
        if f.get("kind") == "cpu_suspect" and f.get("sev") == "warn" and not f.get("suppressed"):
            unit = f.get("unit")
            if unit:
                out = maybe_fix(cfg, st, hostcfg_map[f["host"]], unit,
                                f"runaway CPU {f['cpu']:.0f}% {f['age_s']//3600}h",
                                f"{f['host']}/{f.get('proc')} pinned")
                if out:
                    fixes.append(out)

    for f in findings:
        if f.get("kind") != "service" or not f.get("autofix") or f.get("suppressed"):
            continue
        if not f.get("unit"):
            continue
        out = maybe_fix(cfg, st, hostcfg_map[f["host"]], f["unit"],
                        f"service: {f.get('detail','')[:60]}",
                        f"{f['host']}/{f['name']}")
        if out:
            fixes.append(out)

    # ---- build current incident snapshot ----
    # First collect all active incidents before applying fix removals.
    raw_incidents = {}
    for f in findings:
        if f.get("sev") in ("warn", "critical") and not f.get("suppressed"):
            key = incident_key(f)
            raw_incidents[key] = {
                "sev": f["sev"], "kind": f.get("kind"), "host": f.get("host"),
                "name": f.get("name"), "unit": f.get("unit"),
                "state": f.get("state"), "detail": f.get("detail", ""),
            }

    # Track suppressed incident keys (parent host down) to avoid labeling them
    # as recovered when they vanish from current_incidents due to suppression.
    suppressed_keys = {incident_key(f) for f in findings if f.get("suppressed")}
    # Declared maintenance also quiets prior incidents: a deliberately powered-off
    # host must not emit a false "recovered" when its alert silently disappears.
    suppressed_keys |= {k for k in st.get("incidents", {})
                        if st["incidents"][k].get("host") in maint}

    # Remove successfully app-verified repairs from active incidents so they
    # are not kept as open incidents and instead emit recovery events next tick.
    # Work on a copy so raw_incidents is not mutated.
    current_incidents = dict(raw_incidents)

    # A volatile metric still over its threshold but held by the consecutive
    # sample gate must NOT retire an already-open incident: the condition has
    # not recovered. Carry the prior incident forward so the tick stays silent
    # instead of emitting a false "recovered: temperature 86C" while it is hot.
    for f in findings:
        if not f.get("held"):
            continue
        hkey = incident_key(f)
        prior = (st.get("incidents") or {}).get(hkey)
        if prior and hkey not in current_incidents:
            current_incidents[hkey] = dict(prior)

    for fx in fixes:
        if fx.get("ok") and fx.get("application_verified"):
            for key in list(current_incidents):
                inc = current_incidents[key]
                if (inc.get("host") == fx.get("host") and
                        base_unit(inc.get("unit") or "") == base_unit(fx.get("unit") or "")):
                    del current_incidents[key]
                    break

    # ---- defect escalations ----
    new_escalations = _detect_new_escalations(cfg, st, now)

    # ---- event diff ----
    prior_incidents = st.get("incidents", {})
    last_emitted = dict(st.get("last_emitted", {}))
    events = diff_incidents(current_incidents, prior_incidents, last_emitted,
                            reminder_s=reminder_s, suppressed_keys=suppressed_keys)

    # Update tracking.
    st["incidents"] = current_incidents
    for key, evt in events.items():
        if evt["event_type"] == "recovered":
            last_emitted.pop(key, None)
        else:
            last_emitted[key] = now
    # Clean up last_emitted for fully resolved incidents.
    for key in list(last_emitted):
        if key not in current_incidents:
            last_emitted.pop(key, None)
    st["last_emitted"] = last_emitted

    # ---- unresolved for human report ----
    unresolved = [f for f in findings
                  if f.get("sev") in ("critical", "warn")
                  and not _fixed_this_run(f.get("host", ""), f, fixes)]

    # ---- output gate ----
    something_to_report = bool(events) or bool(fixes) or bool(new_escalations)

    if monitor:
        if something_to_report:
            payload = _build_monitor_payload(current_incidents, events,
                                             new_escalations, fixes, now,
                                             maint=maint)
            st["monitor_payload_json"] = json.dumps(payload, sort_keys=True)
        frozen = st.get("monitor_payload_json")
        # A maintenance declaration or expiry is itself a payload change, so the
        # frozen ticket reflects it and the cron delivers exactly one notice.
        # Compare WITHOUT generated_at: the stamp changes every tick and must not
        # masquerade as a new event (that would defeat the cron hash suppression).
        def _stable(p):
            q = json.loads(json.dumps(p)) if not isinstance(p, str) else json.loads(p)
            q.pop("generated_at", None)
            return json.dumps(q, sort_keys=True)

        if maint or (isinstance(frozen, str) and json.loads(frozen).get("maintenance")):
            fresh = _build_monitor_payload(current_incidents, events,
                                           new_escalations, fixes, now,
                                           maint=maint)
            if not frozen or _stable(fresh) != _stable(frozen):
                log(f"REPORT maintenance change: {sorted(maint)}")
                frozen = json.dumps(fresh, sort_keys=True)
                st["monitor_payload_json"] = frozen
        if not frozen:
            payload = _build_monitor_payload({}, {}, [], [], now)
            frozen = json.dumps(payload, sort_keys=True)
            st["monitor_payload_json"] = frozen
        if not DRY_RUN:
            save_state(st)
        return 0, frozen

    # Normal mode.
    if not DRY_RUN:
        save_state(st)
    if something_to_report or VERBOSE:
        log(f"REPORT events={list(events)} fixes={len(fixes)} esc={new_escalations}")
        return 0, _build_human_report(host_results, svc_results, findings,
                                      fixes, unresolved, new_escalations,
                                      events, cfg)
    else:
        log(f"OK {len(host_results)} hosts {len(svc_results)} svcs no events")
        return 0, None


# ---------------------------------------------------------------- lock helpers

def _acquire_lock():
    """Acquire exclusive flock.  Returns fd.  Raises BlockingIOError on contention."""
    os.makedirs(BASE, exist_ok=True)
    fd = open(LOCK, "w")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def _release_lock(fd):
    if fd is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)
        fd.close()


# ---------------------------------------------------------------- entry point

def main():
    if os.path.exists(KILL_SWITCH):
        return 0

    if not os.path.exists(CONFIG):
        print(f"hostwatch: config missing at {CONFIG}")
        return 1

    with open(CONFIG) as fh:
        cfg = json.load(fh)

    if DRY_RUN:
        code, output = _run(cfg, monitor=False)
        if output:
            print(output)
        return code

    try:
        lock_fd = _acquire_lock()
    except BlockingIOError:
        log("SKIP: another instance is running")
        return 0

    try:
        code, output = _run(cfg, monitor=False)
        if output:
            print(output)
        return code
    finally:
        _release_lock(lock_fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        import traceback
        log("FATAL " + traceback.format_exc())
        print(f"hostwatch FAILED: {type(exc).__name__}: {exc}")
        sys.exit(1)
