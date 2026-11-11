# Homelab Watch

Incident-aware health monitoring and background investigation for Hermes.

## Architecture

One existing Hermes job (`homelab-watch`) runs every ten minutes:

1. `hostwatch-monitor.py` runs the shared `hostwatch.py` engine under a file lock.
2. The engine checks fleet metrics, direct agent freshness, ping and HTTP health, then performs only explicitly allowlisted recovery.
3. Persistent incidents generate events on first detection, severity/transport-state change, verified recovery, or a six-hour reminder. Host outages suppress dependent service alarms without claiming the services recovered.
4. The script emits a frozen JSON event batch. Identical bytes cause Hermes's built-in cron monitor to skip the model entirely.
5. Changed bytes trigger the normal background agent with `docs/investigator-prompt.md`. It runs the read-only diagnostic collector, investigates evidence, and its final response is delivered by Hermes.

Healthy startup may invoke the model once to establish the scheduler baseline; the investigator responds `[SILENT]`. The monitor updates live incident state every tick but freezes event output between meaningful events. Silence means **no new event**, not necessarily that every host is healthy.

## Files

- `hostwatch.py`: shared collection, incident state, conservative recovery, event gating.
- `hostwatch-monitor.py`: locked monitor entrypoint.
- `hostwatch-diagnose.py`: read-only diagnostic collector for active incident hosts.
- `hostwatch.json`: fleet inventory, thresholds and explicit recovery allowlist.
- `tests/test_hostwatch.py`: offline regression/integration suite.
- `docs/investigator-prompt.md`: self-contained background investigator instructions.

Runtime state and logs live outside this repository under `/root/.hermes/` and are ignored by Git. `HOSTWATCH_HOME` can point to an isolated runtime directory for tests.

## Volatile metrics gate (temp / load / mem)

A temperature, load or memory reading must persist before it becomes an event.
The gate counts **consecutive ticks**; a single tick that crosses the threshold
is held as `info` (visible in normal output under **HELD**, never an incident).

```json
"volatile_gate_default": 2,              // samples required, all hosts/kinds
"volatile_gate_max_gap_s": 1800,         // gap that breaks a streak
"volatile_gate_samples": { "g9:temp": 3 } // per-"<host>:<kind>" override
```

`g9` runs hotter near the 78 C warn line and its package sensor spikes across the
gate for one tick, so it requires three consecutive samples (30 min sustained)
before an alert. Raise any other noisy metric with another `host:kind` entry;
values are clamped to ≥2 and malformed entries fall back to the default.

A held sample never retires an already-open incident: if the metric is still over
its threshold, the incident stays open silently instead of emitting a false
`recovered` while the reading is hot. It closes only when the reading actually
drops back under the threshold.

## Declared maintenance (planned downtime)

Never delete a host or disable the job for planned work — declare a window. The
override file is transient, untracked runtime state and expires on its own:

```bash
cat > /root/.hermes/hostwatch.maintenance.json <<'JSON'
{"hosts": {
  "proxmox1": {"until": "2026-10-18T18:30:00-07:00",
               "note": "powered off to investigate cooling"}}}
JSON
```

While the window is open the host is not probed (no SSH timeouts, no agent
wakes), services on it are skipped, and any prior incident is marked
`suppressed` instead of emitting a false `recovered`. Hosts that declare
`parent_host` — e.g. `mediavault` (VM 101) and `media03` (VM 103) on `proxmox1`
— inherit the window from their hypervisor, so one entry covers the whole
hypervisor plus its guests. When the window expires the hosts are probed again
and any real outage returns as a normal `new` event. A malformed override file
is logged and ignored rather than silently disarming the watch.

To end maintenance early, set `until` in the past (or delete the file); the next
tick resumes probing immediately. A durable per-host `maintenance_until` /
`maintenance_note` in `hostwatch.json` is also honored for structural windows
that belong with the inventory.

## Tests and manual checks

```bash
python3 -m unittest discover -s tests -v
python3 hostwatch.py --dry-run --verbose
python3 hostwatch-diagnose.py --host framework --dry-run
```

Dry-run does not perform recovery or persist incident state. Normal and monitor entrypoints may perform allowlisted recovery; do not invoke either casually when testing.

## Deployment

Back up the existing deployed scripts, configuration, state, and this job's definition outside the repository. Install the three Python files and `hostwatch.json` as regular files under `/root/.hermes/scripts/` (cron rejects symlinks escaping its scripts directory).

Update the **existing** Hermes job through `cronjob_manage`:

- `no_agent: false`
- `monitor: hostwatch-monitor.py`
- `script: ''` (clear the previous script to avoid a second sweep)
- `prompt`: contents of `docs/investigator-prompt.md`
- `enabled_toolsets`: terminal, file, skills, web, browser
- Keep its ten-minute schedule and existing Discord destination.
- Leave its model unpinned so it follows the working main provider.

Do not add OS crontab entries or a second recurring sweep. Resume the existing job only after live checks pass. Verify actual background execution and Discord delivery, then a subsequent `no_change` run.

## Safety and limitations

- Only configured `autofix: true` host/unit pairs may be restarted; core infrastructure units are additionally denied.
- Successful restarts, verified HTTP recovery, and failed attempts are distinct. Failed attempts also trigger the per-host/unit six-hour retry cooldown.
- No host power, network, VM/container lifecycle, data deletion, or arbitrary configuration changes are authorized.
- The investigation agent is instructed to be read-only except its optional report file. This is a prompt-level restriction, **not** an OS sandbox.
- The kill switch is `/root/.hermes/hostwatch.disabled`. A disabled monitor does not update incident state; the investigator must also return `[SILENT]` when it sees the switch.
- Hermes records the monitor hash before the agent completes. An agent failure is not retried every ten minutes; an unchanged open incident becomes eligible again at the six-hour reminder. Scheduler failure notices remain visible.
- HTTP 401 from the authenticated MCP endpoint is explicitly accepted as evidence of endpoint reachability, not proof of successful authenticated MCP operations.
- A completely unreachable host may require physical console or switch evidence; an agent cannot infer a physical RCA from failed probes alone.

## Rollback

Pause the Hermes job. Restore deployed code/config/state and the saved job definition from the backup directory, then validate before resuming. Do not delete state as a routine rollback: that discards incident/notification history and can create duplicate alerts.
