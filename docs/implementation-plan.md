# Homelab watchdog incident handling repair

## Scope and acceptance
Repair the existing monitor, not the unreachable Framework host itself. Retain all existing infrastructure repair limits. Preserve the 9-host/10-service inventory.

1. Read deployed baseline copied into this repository. Write regression tests first and run them failing against baseline.
2. Implement correct transport and application checks, hub freshness, host-scoped repair records, successful-repair verification, incident state and notifications. Cover new/severity-change/recovery/six-hour reminder, noisy metric stability, no healthy startup recovery, and same-unit multiple-host isolation.
3. Implement `hostwatch-monitor.py` as the cron monitor entry point. It performs the cheap sweep once per tick and emits deterministic cached JSON between significant incident events. Use existing cron monitor hash suppression to wake the real agent only on new/changed/recovered/reminder events. No detached agent processes or webhook dependency. Do not run the monitor twice via cron script plus monitor fields.
4. Implement a read-only diagnostic entry point (hostwatch-diagnose.py) producing bounded per-incident evidence from reachability, route/neighbors, SSH, systemd state, journals, resource/process details. Do not collect credentials or full environment. All probes individually bounded and parallel; total below 100 seconds. Agent may perform additional read-only investigation under explicit prompt constraints.
5. Independent review, regression suite, real live dry-run/diagnostic and monitor stability checks. Then deploy files atomically with rollback backups, switch EXISTING cron to agent-backed monitor, test real agent fire and unchanged suppression.
6. Commit reusable source, tests, deployment documentation to private GitHub repository. Runtime state/logs/backups and credentials must never be tracked.

## Engineering requirements
- Use Python stdlib, unittest preferred; tests must run without homelab connectivity.
- Runtime config/state locations remain /root/.hermes/scripts/hostwatch.json and /root/.hermes/hostwatch-state.json; allow HOSTWATCH_HOME override for isolated tests. Do not create or modify another Hermes profile.
- Lock the entire collection/repair/state transaction with flock. State writes atomic, loading errors explicit (fail closed, never reset state silently). Dry run and diagnosis must not mutate real state or perform remediation.
- Persist stable identity host:kind:check; never alert on shifting temperature values, PIDs, or elapsed ages alone. Escalate on severity/state transitions. Six-hour reminders keyed to last emitted event, not last observed time.
- Parent host unreachable suppresses dependent service incidents; recovery must distinguish newly exposed service faults. Ignore hub metrics when online=false, stale timestamp >120 seconds, or implausibly future; direct metrics fallback likewise freshness checked.
- Curl rc7 means connect failure, rc28 can be connect timeout or response timeout. Use machine-readable connect timing and preserve real stderr, bounded. HTTP 500 must fail. MCP endpoint HTTP 400/401/405/406 may count as reachable only via explicit per-service accepted statuses.
- Repairs only for allowlisted host+unit; deny infrastructure core units. Confirm systemd unit and endpoint after restart; record attempted, command_success, application_verified separately. SSH failure cannot be counted as a restart. Cooldown scoped by host+unit. Failed repair stays unresolved. Skip repair if host unreachable. Legacy bare-unit fix history preserved as legacy and not counted as proven successes. Bound retries through existing six-hour cooldown.
- Metrics persistence gates must reset on recovery. CPU observations count consecutive high ticks, correct process start identity and age parsing, drop gone suspects. Do not infer a long high-CPU workload is inherently faulty or restart unknown units.
- `--monitor` stable JSON must retain prior payload between meaningful events; timestamps/details can appear in frozen event batch but must not refresh every tick. Include active incidents and event types. Keep monitor payload under cron 8K context cap, preserving identities with bounded detail.
- Scheduler hashes before agent completion, so unchanged agent failure is retried at bounded reminder, not per tick. Document this and distinguish emitted events from confirmed Discord delivery. Scheduler provides per-job in-flight protection; process flock handles manual overlaps.
- Include README with architecture, tests, deployment/rollback and safety boundaries. Add .gitignore for runtime/secret/data classes. Do not commit yet; parent performs review and deployment.
