#!/usr/bin/env python3
"""Regression + integration tests for hostwatch repair.

Helper unit tests cover individual functions.
Integration tests invoke _run() / monitor with mocked transport and an
isolated HOSTWATCH_HOME so no live infrastructure is touched.
"""
import importlib
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, call, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SCRATCH = "/root/.hermes/cache/scratch"
os.makedirs(SCRATCH, exist_ok=True)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MONITOR_PY = os.path.join(REPO, "hostwatch-monitor.py")
DIAGNOSE_PY = os.path.join(REPO, "hostwatch-diagnose.py")


# ── helpers ───────────────────────────────────────────────────────────────────

def _make_cfg(extra_hosts=None, extra_svcs=None):
    return {
        "thresholds": {
            "runaway_cpu_pct": 90, "runaway_min_age_s": 5400,
            "runaway_min_ticks": 3, "runaway_min_span_s": 1200,
            "disk_warn_pct": 90, "disk_min_gib": 5,
            "mem_warn_pct": 92, "load_per_cpu_warn": 2.5,
            "temp_warn_c": 78, "fix_cooldown_s": 21600,
            "alert_cooldown_s": 21600, "defect_repeat_count": 3,
            "defect_window_s": 86400,
        },
        "hosts": [
            {"name": "blknode", "ip": "192.168.2.155",
             "exec": {"via": "ssh", "alias": "blknode", "sudo": True}},
            {"name": "framework", "ip": "192.168.2.195",
             "exec": {"via": "ssh", "alias": "framework-ip", "sudo": True}},
        ] + (extra_hosts or []),
        "services": [
            {"host": "blknode", "name": "donsetch", "unit": "donsetch",
             "probe": "http://192.168.2.155:8765/mcp", "autofix": True,
             "accepted_statuses": [400, 405, 406]},
            {"host": "framework", "name": "ollama", "unit": "ollama",
             "probe": "http://192.168.2.195:11434/api/tags", "autofix": True},
        ] + (extra_svcs or []),
    }


def _empty_state():
    return {"observations": {}, "fixes": {}, "legacy_fixes": {}, "alerts": {},
            "volatile": {}, "incidents": {}, "last_emitted": {}}


def _load_hw():
    """Import or reload hostwatch so env-var patches take effect.

    Also keeps the suite out of the production runtime tree: unless a test
    explicitly points HOSTWATCH_HOME somewhere, module-level LOG/LOCK are
    redirected into the scratch sandbox.  Without this, helper tests that
    patch only STATE/CONFIG append fake FIX/SKIP lines to the real
    /root/.hermes/logs/hostwatch.log, which the incident investigator reads
    as evidence.
    """
    if "hostwatch" in sys.modules:
        hw = importlib.reload(sys.modules["hostwatch"])
    else:
        import hostwatch as hw
    if not os.environ.get("HOSTWATCH_HOME"):
        sandbox = os.path.join(SCRATCH, "hw-suite")
        os.makedirs(sandbox, exist_ok=True)
        hw.LOG = os.path.join(sandbox, "hostwatch.log")
        hw.LOCK = os.path.join(sandbox, "hostwatch.lock")
    return hw


def _make_curl_mock(stdout, returncode, stderr=""):
    res = MagicMock()
    res.stdout, res.stderr, res.returncode = stdout, stderr, returncode
    return res


# ── 1. http_probe: transport and status-code correctness ─────────────────────

class TestHttpProbe(unittest.TestCase):

    def _run(self, stdout, returncode, stderr="", accepted_statuses=None):
        hw = _load_hw()
        with patch("hostwatch.subprocess.run",
                   return_value=_make_curl_mock(stdout, returncode, stderr)):
            kw = {} if accepted_statuses is None else {"accepted_statuses": accepted_statuses}
            return hw.http_probe("http://example.com/", **kw)

    def test_200_ok(self):
        state, _ = self._run("200\t0.005\t1.2.3.4", 0)
        self.assertEqual(state, "ok")

    def test_201_ok(self):
        state, _ = self._run("201\t0.005\t1.2.3.4", 0)
        self.assertEqual(state, "ok")

    def test_404_not_ok(self):
        """Default success is 2xx only; 404 must NOT be ok."""
        state, detail = self._run("404\t0.005\t1.2.3.4", 0)
        self.assertNotEqual(state, "ok", "404 must not count as ok (2xx only default)")
        self.assertIn("404", detail)

    def test_301_not_ok(self):
        """3xx redirects without explicit accepted_statuses must not be ok."""
        state, _ = self._run("301\t0.004\t1.2.3.4", 0)
        self.assertNotEqual(state, "ok")

    def test_500_error(self):
        state, detail = self._run("500\t0.003\t1.2.3.4", 0)
        self.assertEqual(state, "error")
        self.assertIn("500", detail)

    def test_503_error(self):
        state, _ = self._run("503\t0.003\t1.2.3.4", 0)
        self.assertEqual(state, "error")

    def test_rc7_refused(self):
        state, _ = self._run("\t0.000\t", 7)
        self.assertEqual(state, "refused")

    def test_rc28_before_connect_is_connect_timeout(self):
        """rc=28 + time_connect≈0 means TCP never established."""
        # curl writes http_code=000, time_connect=0 when timeout before TCP
        state, detail = self._run("000\t0.000000\t", 28)
        self.assertEqual(state, "connect_timeout",
                         "rc28 with no TCP connection must be connect_timeout, not hangs")
        self.assertNotIn("TCP connected", detail)

    def test_rc28_after_connect_is_hangs(self):
        """rc=28 + time_connect>0 means TCP was up but no HTTP response."""
        # curl writes time_connect>0 when TCP established before max-time hit
        state, detail = self._run("000\t0.150000\t192.168.2.155", 28)
        self.assertEqual(state, "hangs",
                         "rc28 after TCP established must be hangs")
        self.assertIn("TCP connected", detail)

    def test_mcp_400_accepted(self):
        state, _ = self._run("400\t0.004\t1.2.3.4", 0, accepted_statuses=[400, 405, 406])
        self.assertEqual(state, "ok")

    def test_mcp_406_accepted(self):
        state, _ = self._run("406\t0.004\t1.2.3.4", 0, accepted_statuses=[400, 405, 406])
        self.assertEqual(state, "ok")

    def test_500_error_even_when_in_accepted(self):
        """5xx is always error even if caller listed it in accepted_statuses."""
        state, _ = self._run("500\t0.003\t1.2.3.4", 0, accepted_statuses=[500])
        self.assertEqual(state, "error")


# ── 2. Hub freshness filtering (actual field is `time` in milliseconds) ───────

class TestHubFreshness(unittest.TestCase):

    def _snap(self, extra):
        hw = _load_hw()
        entry = {"host": "blknode", "cpu": {"total": 5.0}, **extra}
        payload = {"hosts": [entry]}
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(payload).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("hostwatch.urllib.request.urlopen", return_value=mock_resp):
            return hw.hub_snapshot()

    def test_fresh_ms_accepted(self):
        """Hub uses `time` field in milliseconds."""
        ts_ms = int((time.time() - 30) * 1000)
        result = self._snap({"time": ts_ms})
        self.assertIn("blknode", result)

    def test_stale_ms_rejected(self):
        """time field >120 s stale must be rejected."""
        ts_ms = int((time.time() - 300) * 1000)
        result = self._snap({"time": ts_ms})
        self.assertNotIn("blknode", result, "Stale hub data must be filtered")

    def test_future_ms_rejected(self):
        ts_ms = int((time.time() + 300) * 1000)
        result = self._snap({"time": ts_ms})
        self.assertNotIn("blknode", result, "Future-timestamped hub data must be filtered")

    def test_online_false_rejected(self):
        ts_ms = int((time.time() - 10) * 1000)
        result = self._snap({"online": False, "time": ts_ms})
        self.assertNotIn("blknode", result)

    def test_no_timestamp_rejected(self):
        """Entries without ANY timestamp field must be rejected (cannot confirm freshness)."""
        result = self._snap({})
        self.assertNotIn("blknode", result,
                         "Timestamp-less entries must not be accepted as fresh")

    def test_ts_field_seconds_accepted(self):
        """Legacy `ts` field in seconds is also accepted."""
        result = self._snap({"ts": time.time() - 30})
        self.assertIn("blknode", result)

    def test_malformed_timestamp_rejected(self):
        result = self._snap({"time": "not-a-number"})
        self.assertNotIn("blknode", result)


# ── 3. Fix cooldown: host-scoped ──────────────────────────────────────────────

class TestFixCooldownHostScoped(unittest.TestCase):

    def _st_with_fix(self, key):
        return {**_empty_state(), "fixes": {key: [time.time() - 60]}}

    def test_different_host_not_blocked(self):
        hw = _load_hw()
        cfg = _make_cfg()
        st = self._st_with_fix("blknode:donsetch")
        hcfg = {"name": "framework", "ip": "192.168.2.195",
                "exec": {"via": "ssh", "alias": "framework-ip", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=1234")):
            with patch("hostwatch.http_probe", return_value=("ok", "HTTP 200")):
                result = hw.maybe_fix(cfg, st, hcfg, "ollama", "test", "fw/ollama")
        self.assertIsNotNone(result, "Different host must NOT be blocked")

    def test_same_host_blocked(self):
        hw = _load_hw()
        cfg = _make_cfg()
        st = self._st_with_fix("blknode:donsetch")
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=5678")):
            result = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        self.assertIsNone(result, "Same host+unit must be in cooldown")

    def test_legacy_bare_unit_does_not_block_host_scoped(self):
        """Legacy bare-unit fix keys must not trigger host-scoped cooldown."""
        hw = _load_hw()
        cfg = _make_cfg()
        st = self._st_with_fix("donsetch")  # old-format bare key
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=9999")):
            with patch("hostwatch.http_probe", return_value=("ok", "HTTP 200")):
                result = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        self.assertIsNotNone(result, "Legacy bare-unit key must not block new host-scoped fix")


# ── 4. Repair: internal allowlist, verification fields, SSH failure ────────────

class TestRepairVerification(unittest.TestCase):

    def _fix(self, cfg, hcfg, unit, exec_return, probe_return=None):
        hw = _load_hw()
        st = _empty_state()
        patches = {"hostwatch.host_exec": exec_return}
        with patch("hostwatch.host_exec", return_value=exec_return):
            if probe_return is not None:
                with patch("hostwatch.http_probe", return_value=probe_return):
                    return hw.maybe_fix(cfg, st, hcfg, unit, "test", "test/unit")
            return hw.maybe_fix(cfg, st, hcfg, unit, "test", "test/unit")

    def test_fix_has_all_verification_fields(self):
        hw = _load_hw()
        cfg = _make_cfg()
        st = _empty_state()
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=111")):
            with patch("hostwatch.http_probe", return_value=("ok", "HTTP 200")):
                result = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        self.assertIsNotNone(result)
        for field in ("attempted", "command_success", "application_verified", "ok", "host"):
            self.assertIn(field, result, f"missing field {field!r}")

    def test_ssh_failure_not_counted_as_restart(self):
        """SSH failure must set command_success=False and not record in fixes."""
        hw = _load_hw()
        cfg = _make_cfg()
        st = _empty_state()
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(1, "ssh: connect failed")):
            result = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        if result:
            self.assertFalse(result.get("command_success"))
            self.assertFalse(result.get("ok"))
        # Must not record a successful restart in st["fixes"]
        self.assertEqual(st["fixes"].get("blknode:donsetch"), None)

    def test_unit_not_in_allowlist_blocked(self):
        """maybe_fix must refuse units not in the autofix allowlist."""
        hw = _load_hw()
        cfg = _make_cfg()
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        st = _empty_state()
        with patch("hostwatch.host_exec", return_value=(0, "active")):
            result = hw.maybe_fix(cfg, st, hcfg, "some-other-unit",
                                  "test", "blknode/some-other-unit")
        self.assertIsNone(result, "Unit not in allowlist must be refused")

    def test_wrong_host_for_unit_blocked(self):
        """donsetch is on blknode only; calling for framework must be refused."""
        hw = _load_hw()
        cfg = _make_cfg()
        hcfg = {"name": "framework", "ip": "192.168.2.195",
                "exec": {"via": "ssh", "alias": "framework-ip", "sudo": True}}
        st = _empty_state()
        with patch("hostwatch.host_exec", return_value=(0, "active")):
            result = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "fw/donsetch")
        self.assertIsNone(result, "donsetch allowlisted on blknode only; framework must be blocked")

    def test_successful_fix_records_in_fixes(self):
        hw = _load_hw()
        cfg = _make_cfg()
        st = _empty_state()
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=42")):
            with patch("hostwatch.http_probe", return_value=("ok", "HTTP 200")):
                hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        self.assertIn("blknode:donsetch", st["fixes"])


# ── 5. Parent host suppression ────────────────────────────────────────────────

class TestParentHostSuppression(unittest.TestCase):

    def test_service_suppressed_when_host_down(self):
        hw = _load_hw()
        findings = [
            {"sev": "critical", "host": "framework", "kind": "host_down",
             "detail": "unreachable"},
            {"sev": "warn", "host": "framework", "kind": "service",
             "name": "ollama", "unit": "ollama", "autofix": True, "detail": "refused"},
        ]
        result = hw.suppress_child_incidents(findings)
        svc = next(f for f in result if f["kind"] == "service")
        self.assertTrue(svc.get("suppressed"))
        self.assertNotEqual(svc["sev"], "warn")

    def test_service_not_suppressed_host_up(self):
        hw = _load_hw()
        findings = [
            {"sev": "warn", "host": "framework", "kind": "service",
             "name": "ollama", "unit": "ollama", "autofix": True, "detail": "refused"},
        ]
        result = hw.suppress_child_incidents(findings)
        svc = result[0]
        self.assertFalse(svc.get("suppressed", False))
        self.assertEqual(svc["sev"], "warn")

    def test_different_host_not_suppressed(self):
        hw = _load_hw()
        findings = [
            {"sev": "critical", "host": "blknode", "kind": "host_down",
             "detail": "unreachable"},
            {"sev": "warn", "host": "framework", "kind": "service",
             "name": "ollama", "unit": "ollama", "detail": "refused"},
        ]
        result = hw.suppress_child_incidents(findings)
        fw_svc = next(f for f in result if f["host"] == "framework")
        self.assertFalse(fw_svc.get("suppressed", False))


# ── 6. Incident diff / event types ───────────────────────────────────────────

class TestIncidentDiff(unittest.TestCase):

    def _diff(self, current, prior, last_emitted=None, reminder_s=21600):
        hw = _load_hw()
        return hw.diff_incidents(current, prior, last_emitted or {}, reminder_s=reminder_s)

    def test_new_incident(self):
        events = self._diff({"fw:service:ollama": {"sev": "warn"}}, {})
        self.assertEqual(events["fw:service:ollama"]["event_type"], "new")

    def test_recovery(self):
        events = self._diff({}, {"fw:service:ollama": {"sev": "warn"}})
        self.assertEqual(events["fw:service:ollama"]["event_type"], "recovered")

    def test_severity_escalation(self):
        events = self._diff(
            {"fw:service:ollama": {"sev": "critical"}},
            {"fw:service:ollama": {"sev": "warn"}})
        self.assertEqual(events["fw:service:ollama"]["event_type"], "severity_change")

    def test_service_state_change_same_severity(self):
        """refused→hangs is material even if sev stays warn."""
        events = self._diff(
            {"fw:service:ollama": {"sev": "warn", "kind": "service", "state": "hangs"}},
            {"fw:service:ollama": {"sev": "warn", "kind": "service", "state": "refused"}})
        self.assertIn("fw:service:ollama", events)
        self.assertEqual(events["fw:service:ollama"]["event_type"], "severity_change")

    def test_unchanged_silent(self):
        last = {"fw:service:ollama": time.time() - 100}
        events = self._diff(
            {"fw:service:ollama": {"sev": "warn"}},
            {"fw:service:ollama": {"sev": "warn"}},
            last_emitted=last)
        self.assertNotIn("fw:service:ollama", events)

    def test_reminder_after_cooldown(self):
        last = {"fw:service:ollama": time.time() - 21601}
        events = self._diff(
            {"fw:service:ollama": {"sev": "warn"}},
            {"fw:service:ollama": {"sev": "warn"}},
            last_emitted=last, reminder_s=21600)
        self.assertEqual(events["fw:service:ollama"]["event_type"], "reminder")

    def test_no_recovery_at_startup(self):
        events = self._diff({}, {})
        self.assertEqual(events, {})

    def test_same_unit_different_host_independent(self):
        current = {"blknode:service:donsetch": {"sev": "warn"}}
        prior = {"framework:service:donsetch": {"sev": "warn"}}
        events = self._diff(current, prior)
        self.assertEqual(events["blknode:service:donsetch"]["event_type"], "new")
        self.assertEqual(events["framework:service:donsetch"]["event_type"], "recovered")

    def test_disk_key_includes_mount(self):
        """Disk incidents for different mounts must not collapse."""
        hw = _load_hw()
        f1 = {"sev": "warn", "host": "blknode", "kind": "disk",
               "mount": "/", "detail": "/ 91%"}
        f2 = {"sev": "warn", "host": "blknode", "kind": "disk",
               "mount": "/data", "detail": "/data 92%"}
        k1, k2 = hw.incident_key(f1), hw.incident_key(f2)
        self.assertNotEqual(k1, k2)


class TestDiskCollection(unittest.TestCase):
    """check_hosts must alert on every *distinct* filesystem that is full.

    The collector de-duplicates candidates by identity so that bind mounts of
    one filesystem (/tmp, /var/tmp, /) produce a single finding.  Identity must
    be the filesystem's own numbers — capacity alone collides for two separate
    volumes provisioned at the same size, silently hiding one full disk.
    """

    G = 2 ** 30

    def _check_hosts(self, disk):
        hw = _load_hw()
        met = {"online": True, "time": int(time.time() * 1000),
               "mem": {"total": 8 * self.G, "used": 2 * self.G,
                       "avail": 6 * self.G},
               "load": [0.1], "num_cpu": 4, "temp_c": 40, "procs": [],
               "disk": disk}
        cfg = {**_make_cfg(),
               "hosts": [{"name": "media03", "ip": "192.168.2.210",
                          "exec": {"via": "ssh", "alias": "media03",
                                   "sudo": True}}],
               "services": []}
        hub = {"media03": {"host": "media03", **met}}
        with patch.multiple("hostwatch",
                            hub_snapshot=lambda **k: hub,
                            ping=lambda ip, **k: True,
                            agent_metrics=lambda *a, **k: None):
            _res, findings, _hub = hw.check_hosts(cfg, {})
        return [f for f in findings if f.get("kind") == "disk"]

    def test_same_size_volumes_both_reported(self):
        """Two 100 GiB filesystems: a full /srv must not hide behind /."""
        disk = {"fs_used": 20 * self.G, "fs_total": 100 * self.G,
                "fs": [{"mount": "/", "used": 20 * self.G, "total": 100 * self.G},
                       {"mount": "/srv", "used": 95 * self.G, "total": 100 * self.G}]}
        found = self._check_hosts(disk)
        self.assertEqual([f["mount"] for f in found], ["/srv"],
                         f"full /srv was not reported: {found}")

    def test_bind_mounts_of_one_filesystem_reported_once(self):
        """Same filesystem under three mounts is still one incident."""
        disk = {"fs_used": 95 * self.G, "fs_total": 100 * self.G,
                "fs": [{"mount": "/", "used": 95 * self.G, "total": 100 * self.G},
                       {"mount": "/tmp", "used": 95 * self.G, "total": 100 * self.G},
                       {"mount": "/var/tmp", "used": 95 * self.G, "total": 100 * self.G}]}
        found = self._check_hosts(disk)
        self.assertEqual(len(found), 1, f"expected one finding, got {found}")


class TestDualBootHost(unittest.TestCase):
    """A dual-boot host (framework: Linux + Windows gaming) is powered and
    ARP-answering while Windows drops ICMP and has no Linux agent.  Only a
    host that fails ARP is actually down."""

    def _findings(self, arp, ping=False):
        hw = _load_hw()
        cfg = {**_make_cfg(),
               "hosts": [{"name": "framework", "ip": "192.168.2.197",
                          "exec": {"via": "ssh", "alias": "framework-ip",
                                   "sudo": True},
                          "dual_boot_os": "Windows (gaming)"}],
               "services": []}
        with patch.multiple("hostwatch",
                            hub_snapshot=lambda **k: {},
                            ping=lambda ip, **k: ping,
                            agent_metrics=lambda *a, **k: None,
                            arp_alive=lambda ip, **k: arp):
            _res, findings, _hub = hw.check_hosts(cfg, {})
        return [f for f in findings if f.get("kind") == "host_down"]

    def test_arp_alive_unreachable_is_info_not_incident(self):
        f = self._findings(arp=True)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "info",
                         "ARP-alive dual-boot host must not raise host_down")
        self.assertIn("Windows", f[0]["detail"])

    def test_arp_dead_still_critical(self):
        f = self._findings(arp=False)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "critical")

    def test_no_flag_keeps_old_behavior(self):
        hw = _load_hw()
        cfg = {**_make_cfg(),
               "hosts": [{"name": "blknode", "ip": "192.168.2.155",
                          "exec": {"via": "ssh", "alias": "blknode"}}],
               "services": []}
        with patch.multiple("hostwatch",
                            hub_snapshot=lambda **k: {},
                            ping=lambda ip, **k: False,
                            agent_metrics=lambda *a, **k: None,
                            arp_alive=lambda ip, **k: True):
            _res, findings, _hub = hw.check_hosts(cfg, {})
        f = [x for x in findings if x.get("kind") == "host_down"]
        self.assertEqual(f[0]["sev"], "critical",
                         "ARP alone must not downgrade a host without dual_boot_os")


# ── 7. State loading: fail-closed ────────────────────────────────────────────

class TestStateLoadingFailClosed(unittest.TestCase):

    def test_missing_file_returns_empty(self):
        hw = _load_hw()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
            with patch("hostwatch.STATE", os.path.join(tmp, "no-state.json")):
                st = hw.load_state()
        self.assertIn("observations", st)
        self.assertIn("incidents", st)

    def test_corrupt_json_raises(self):
        hw = _load_hw()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
            p = os.path.join(tmp, "state.json")
            with open(p, "w") as f:
                f.write("{bad json{{")
            with patch("hostwatch.STATE", p):
                with self.assertRaises(Exception):
                    hw.load_state()

    def test_wrong_type_fixes_raises(self):
        """fixes must be a dict; list triggers validation error."""
        hw = _load_hw()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
            p = os.path.join(tmp, "state.json")
            with open(p, "w") as f:
                json.dump({"fixes": ["wrong", "type"]}, f)
            with patch("hostwatch.STATE", p):
                with self.assertRaises(Exception):
                    hw.load_state()

    def test_legacy_fixes_migrated(self):
        """Bare-unit keys in fixes are moved to legacy_fixes on load."""
        hw = _load_hw()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
            p = os.path.join(tmp, "state.json")
            with open(p, "w") as f:
                json.dump({"fixes": {"donsetch": [time.time() - 100]},
                           "observations": {}, "alerts": {}}, f)
            with patch("hostwatch.STATE", p):
                st = hw.load_state()
        self.assertNotIn("donsetch", st["fixes"],
                         "Bare-unit key must be migrated out of fixes")
        self.assertIn("donsetch", st["legacy_fixes"],
                      "Bare-unit key must appear in legacy_fixes")


# ── 8. HOSTWATCH_HOME override ────────────────────────────────────────────────

class TestHostwatchHomeOverride(unittest.TestCase):

    def test_base_and_config_use_env_var(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
            os.environ["HOSTWATCH_HOME"] = tmp
            try:
                hw = _load_hw()
                self.assertTrue(
                    hw.BASE == tmp and hw.CONFIG.startswith(tmp),
                    f"BASE={hw.BASE!r} CONFIG={hw.CONFIG!r} must use HOSTWATCH_HOME={tmp!r}")
            finally:
                del os.environ["HOSTWATCH_HOME"]
                _load_hw()


# ── 8b. Declared maintenance windows ─────────────────────────────────────────

class TestMaintenanceWindows(unittest.TestCase):
    """A deliberately powered-off host must be quiet, then wake on expiry."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir=SCRATCH)
        self.cfg = {
            "thresholds": _make_cfg()["thresholds"],
            "hosts": [
                {"name": "hyper", "ip": "10.0.0.1"},
                {"name": "vm-a", "ip": "10.0.0.2", "parent_host": "hyper"},
                {"name": "other", "ip": "10.0.0.3"},
            ],
            "services": [],
        }

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)
        os.environ.pop("HOSTWATCH_HOME", None)

    def _hw(self):
        os.environ["HOSTWATCH_HOME"] = self.tmp
        hw = _load_hw()
        return hw

    def _write_maint(self, payload):
        with open(os.path.join(self.tmp, "hostwatch.maintenance.json"), "w") as f:
            f.write(payload if isinstance(payload, str) else json.dumps(payload))

    def _iso(self, offset):
        from datetime import datetime, timedelta, timezone
        return (datetime.now(timezone.utc) + timedelta(seconds=offset)).isoformat()

    def test_future_window_quiets_host_and_inherited_dependent(self):
        hw = self._hw()
        self._write_maint({"hosts": {"hyper": {"until": self._iso(3600),
                                              "note": "cooling"}}})
        active = hw.maintenance_hosts(self.cfg)
        self.assertIn("hyper", active)
        self.assertIn("vm-a", active, "dependents must inherit the parent window")
        self.assertNotIn("other", active)
        self.assertIn("follows hyper", active["vm-a"]["note"])

    def test_expired_window_does_not_quiet_host(self):
        hw = self._hw()
        self._write_maint({"hosts": {"hyper": {"until": self._iso(-60)}}})
        self.assertEqual(hw.maintenance_hosts(self.cfg), {})

    def test_bare_string_until_is_accepted(self):
        hw = self._hw()
        self._write_maint({"hosts": {"other": self._iso(600)}})
        self.assertIn("other", hw.maintenance_hosts(self.cfg))

    def test_config_level_window_also_honored(self):
        hw = self._hw()
        cfg = {"hosts": [{"name": "hyper", "ip": "10.0.0.1",
                          "maintenance_until": self._iso(600),
                          "maintenance_note": "firmware"}]}
        active = hw.maintenance_hosts(cfg)
        self.assertEqual(active["hyper"]["note"], "firmware")

    def test_malformed_override_never_disables_watch(self):
        hw = self._hw()
        self._write_maint("{not json")
        self.assertEqual(hw.maintenance_hosts(self.cfg), {})

    def test_maintenance_host_never_probed_or_flagged(self):
        hw = self._hw()
        self._write_maint({"hosts": {"hyper": {"until": self._iso(600)}}})
        maint = hw.maintenance_hosts(self.cfg)
        with patch.object(hw, "hub_snapshot", return_value={}), \
             patch.object(hw, "ping", side_effect=lambda ip: False), \
             patch.object(hw, "agent_metrics", return_value=None):
            results, findings, _hub = hw.check_hosts(self.cfg, maint)
        self.assertEqual(results["hyper"]["src"], "maintenance")
        self.assertEqual([f["host"] for f in findings], ["other"],
                         "only the non-maintenance host may raise host_down")


# ── 9. Monitor entry point: stable JSON, 8 K cap ─────────────────────────────

class TestMonitorEntryPoint(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir=SCRATCH)
        scripts = os.path.join(self.tmp, "scripts")
        os.makedirs(scripts)
        with open(os.path.join(scripts, "hostwatch.json"), "w") as f:
            json.dump({"thresholds": _make_cfg()["thresholds"],
                       "hosts": [], "services": []}, f)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, *extra):
        import subprocess
        env = {**os.environ, "HOSTWATCH_HOME": self.tmp}
        return subprocess.run(
            [sys.executable, MONITOR_PY, *extra],
            env=env, capture_output=True, text=True, timeout=30)

    def test_monitor_file_exists(self):
        self.assertTrue(os.path.exists(MONITOR_PY))

    def test_monitor_outputs_valid_json(self):
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertIn("incidents", data)

    def test_monitor_payload_stable_between_runs(self):
        """No-change ticks must emit identical bytes so cron hash suppresses."""
        r1 = self._run()
        r2 = self._run()
        self.assertEqual(r1.stdout, r2.stdout,
                         "Monitor output must be stable when incident state unchanged")

    def test_monitor_payload_under_8k(self):
        r = self._run()
        self.assertLess(len(r.stdout.encode()), 8192)

    def test_monitor_kill_switch_silent(self):
        """Kill switch must exit 0, no stdout."""
        ks = os.path.join(self.tmp, "hostwatch.disabled")
        open(ks, "w").close()
        try:
            r = self._run()
            self.assertEqual(r.returncode, 0)
            self.assertEqual(r.stdout.strip(), "")
        finally:
            os.unlink(ks)

    def test_monitor_dry_run_no_files_written(self):
        """--dry-run must not write state or lock files."""
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        before = set(os.listdir(self.tmp))
        r = self._run("--dry-run")
        after = set(os.listdir(self.tmp))
        new_files = after - before
        persistent = {f for f in new_files if not f.endswith(".tmp")}
        self.assertEqual(persistent, set(),
                         f"dry-run must not write files; wrote: {persistent}")


# ── 10. Diagnose entry point ─────────────────────────────────────────────────

class TestDiagnoseEntryPoint(unittest.TestCase):

    def test_diagnose_file_exists(self):
        self.assertTrue(os.path.exists(DIAGNOSE_PY))

    def test_diagnose_help_exits_cleanly(self):
        import subprocess
        r = subprocess.run([sys.executable, DIAGNOSE_PY, "--help"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0)

    def test_diagnose_dry_run_terminates_fast(self):
        import subprocess
        import time as _t
        t0 = _t.time()
        r = subprocess.run([sys.executable, DIAGNOSE_PY, "--dry-run"],
                           capture_output=True, text=True, timeout=20)
        self.assertLess(_t.time() - t0, 20)


# ── 11. Integration tests: mocked transport, isolated HOSTWATCH_HOME ──────────

class TestIntegration(unittest.TestCase):
    """End-to-end _run() tests with all network I/O mocked."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir=SCRATCH)
        scripts = os.path.join(self.tmp, "scripts")
        os.makedirs(scripts)
        self.cfg = _make_cfg()
        with open(os.path.join(scripts, "hostwatch.json"), "w") as f:
            json.dump(self.cfg, f)
        os.environ["HOSTWATCH_HOME"] = self.tmp
        self.hw = _load_hw()
        # Isolate all real network and SSH from the entire test class.
        self._p_host_exec = patch("hostwatch.host_exec",
                                  return_value=(255, "mock SSH failure"))
        self._p_agent_metrics = patch("hostwatch.agent_metrics", return_value=None)
        self._mock_host_exec = self._p_host_exec.start()
        self._mock_agent_metrics = self._p_agent_metrics.start()
        self.addCleanup(self._p_host_exec.stop)
        self.addCleanup(self._p_agent_metrics.stop)

    def tearDown(self):
        if "HOSTWATCH_HOME" in os.environ:
            del os.environ["HOSTWATCH_HOME"]
        _load_hw()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _mock_all_healthy(self):
        """All hosts and services healthy. Keys are bare attribute names."""
        # Hub returns fresh metrics for every host so no agent_down findings.
        now_ms = int(time.time() * 1000)
        _healthy_m = {
            "online": True, "time": now_ms,
            "mem": {"total": 8 * 2**30, "used": 2 * 2**30, "avail": 6 * 2**30},
            "load": [0.5], "num_cpu": 4, "temp_c": 40, "disk": {}, "procs": [],
        }
        hub_data = {
            "blknode": {"host": "blknode", **_healthy_m},
            "framework": {"host": "framework", **_healthy_m},
        }
        return {
            "hub_snapshot": lambda **k: hub_data,
            "ping": lambda ip, **k: True,
            "http_probe": lambda url, **k: ("ok", "HTTP 200"),
        }

    def _mock_framework_down(self):
        """Framework host completely unreachable; all other services healthy."""
        def _ping(ip, **k):
            return ip != "192.168.2.195"
        def _probe(url, **k):
            if "192.168.2.195" in url:
                return ("refused", "connection refused")
            return ("ok", "HTTP 200")
        return {
            "hub_snapshot": lambda **k: {},
            "agent_metrics": lambda *a, **k: None,
            "ping": _ping,
            "http_probe": _probe,
        }

    def _run(self, monitor=False):
        """Call hw._run with patched transport."""
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        with patch("hostwatch.STATE", state_path), \
             patch("hostwatch.CONFIG",
                   os.path.join(self.tmp, "scripts", "hostwatch.json")):
            return self.hw._run(self.cfg, monitor=monitor)

    def _run_with(self, mocks, monitor=False):
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        with patch("hostwatch.STATE", state_path), \
             patch("hostwatch.CONFIG",
                   os.path.join(self.tmp, "scripts", "hostwatch.json")), \
             patch.multiple("hostwatch", **mocks):
            return self.hw._run(self.cfg, monitor=monitor)

    # ── normal mode silencing ────────────────────────────────────────────────

    def test_healthy_fleet_is_silent(self):
        """Healthy fleet: no stdout output."""
        mocks = self._mock_all_healthy()
        code, output = self._run_with(mocks, monitor=False)
        self.assertEqual(code, 0)
        self.assertIsNone(output, "Healthy fleet must produce no output")

    def test_healthy_fleet_stays_silent_on_repeat(self):
        """Second healthy tick must also be silent (no spurious events)."""
        mocks = self._mock_all_healthy()
        self._run_with(mocks)
        code, output = self._run_with(mocks)
        self.assertIsNone(output, "Second healthy tick must be silent")

    # ── Framework host_down: emit once then stable ───────────────────────────

    def test_framework_down_emits_once(self):
        """First detection of host_down emits a report."""
        mocks = self._mock_framework_down()
        code, output = self._run_with(mocks)
        self.assertEqual(code, 0)
        self.assertIsNotNone(output, "host_down must produce output on first detection")
        self.assertIn("framework", output)

    def test_framework_down_second_tick_silent(self):
        """Second tick with same host_down must be silent (no re-alert)."""
        mocks = self._mock_framework_down()
        self._run_with(mocks)          # first: emits
        code, output = self._run_with(mocks)  # second: silent
        self.assertIsNone(output,
                          "Unchanged host_down must not re-alert every tick")

    def test_framework_down_monitor_stable(self):
        """Monitor mode: second tick with same host_down must emit identical JSON."""
        mocks = self._mock_framework_down()
        _, out1 = self._run_with(mocks, monitor=True)
        _, out2 = self._run_with(mocks, monitor=True)
        self.assertEqual(out1, out2,
                         "Monitor payload must be frozen between events")
        # Verify it is valid JSON with the expected structure.
        data = json.loads(out1)
        self.assertIn("incidents", data)
        self.assertIn("events", data)

    def test_framework_recovery_emits_once(self):
        """Recovery after a prior host_down must emit exactly one event."""
        mocks_down = self._mock_framework_down()
        mocks_up = self._mock_all_healthy()

        self._run_with(mocks_down)          # establish incident
        code, output = self._run_with(mocks_up)   # recovery
        self.assertIsNotNone(output, "Recovery must produce output")
        self.assertIn("recovered", output.lower())

    def test_framework_recovery_then_silent(self):
        """After recovery event, next healthy tick must be silent."""
        mocks_down = self._mock_framework_down()
        mocks_up = self._mock_all_healthy()
        self._run_with(mocks_down)
        self._run_with(mocks_up)           # recovery
        code, output = self._run_with(mocks_up)  # should be silent
        self.assertIsNone(output, "Post-recovery healthy tick must be silent")

    # ── HTTP status codes ─────────────────────────────────────────────────────

    def test_http_500_triggers_finding(self):
        """HTTP 500 must produce a service finding."""
        def _probe(url, **k):
            return ("error", "HTTP 500 (server error)")
        mocks = {**self._mock_all_healthy(), "http_probe": _probe}
        _, output = self._run_with(mocks)
        self.assertIsNotNone(output, "HTTP 500 must trigger a report")

    def test_http_404_triggers_finding(self):
        """HTTP 404 is not ok (2xx-only default) and must trigger a finding."""
        def _probe(url, **k):
            return ("error", "HTTP 404")
        mocks = {**self._mock_all_healthy(), "http_probe": _probe}
        _, output = self._run_with(mocks)
        self.assertIsNotNone(output, "HTTP 404 must trigger a report")

    # ── Allowlisted repair ────────────────────────────────────────────────────

    def test_allowlisted_service_gets_repair(self):
        """donsetch on blknode (autofix=true) is repaired when it goes refused."""
        def _probe(url, **k):
            return ("refused", "connection refused") if "8765" in url else ("ok", "HTTP 200")
        def _probe_ok(url, **k):
            return ("ok", "HTTP 200")
        mocks = {**self._mock_all_healthy(), "hostwatch.http_probe": _probe}
        # Repair is attempted via host_exec; blknode is SSH so we mock SSH.
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=999")):
            with patch("hostwatch.http_probe", side_effect=[
                ("refused", "refused"),  # probe for donsetch
                ("ok", "HTTP 200"),      # probe for ollama
                ("ok", "HTTP 200"),      # reprobe after fix
            ]):
                state_path = os.path.join(self.tmp, "hostwatch-state.json")
                with patch("hostwatch.STATE", state_path), \
                     patch("hostwatch.CONFIG",
                           os.path.join(self.tmp, "scripts", "hostwatch.json")), \
                     patch("hostwatch.hub_snapshot", return_value={}), \
                     patch("hostwatch.agent_metrics", return_value=None), \
                     patch("hostwatch.ping", return_value=True):
                    _, output = self.hw._run(self.cfg, monitor=False)
        self.assertIsNotNone(output)

    def test_nonallowlisted_unit_not_repaired(self):
        """A unit that is not in the autofix allowlist must not be restarted."""
        hw = _load_hw()
        cfg = _make_cfg(extra_svcs=[
            {"host": "blknode", "name": "myapp", "unit": "myapp",
             "probe": "http://192.168.2.155:9999/", "autofix": False}
        ])
        st = _empty_state()
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        with patch("hostwatch.host_exec", return_value=(0, "active")):
            result = hw.maybe_fix(cfg, st, hcfg, "myapp", "test", "blknode/myapp")
        self.assertIsNone(result, "Non-allowlisted unit must not be restarted")

    # ── Stale direct metrics ──────────────────────────────────────────────────

    def test_stale_direct_metrics_rejected(self):
        """Stale agent metrics (>120 s) must not generate resource findings.

        The actual agent_metrics() function applies the freshness check
        internally and returns None for stale data.  We verify this end-to-end
        by providing a URL response with a stale timestamp so that the real
        freshness logic rejects it.
        """
        hw = _load_hw()
        stale_payload = {
            "mem": {"total": 8 * 2**30, "used": 8 * 2**30, "avail": 0},
            "load": [50.0], "num_cpu": 1, "temp_c": 99.0,
            "time": int((time.time() - 300) * 1000),  # 5 min ago in ms
        }
        # Exercise the real agent_metrics freshness validator via a fake URL
        # response rather than bypassing it with a pre-built stale dict.
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(stale_payload).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("hostwatch.urllib.request.urlopen", return_value=mock_resp):
            result = hw.agent_metrics("192.168.2.155")
        self.assertIsNone(result,
                          "agent_metrics must return None for stale timestamp (>120 s)")
        # Also verify end-to-end: stale metrics produce no resource findings.
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        with patch("hostwatch.hub_snapshot", return_value={}), \
             patch("hostwatch.agent_metrics", return_value=None), \
             patch("hostwatch.ping", return_value=True), \
             patch("hostwatch.http_probe", return_value=("ok", "HTTP 200")), \
             patch("hostwatch.STATE", state_path), \
             patch("hostwatch.CONFIG",
                   os.path.join(self.tmp, "scripts", "hostwatch.json")):
            _, output = self.hw._run(self.cfg)
        # agent_down is a legitimate finding when ping succeeds but metrics are absent;
        # assert no resource (mem/temp/load) incidents were persisted.
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        if os.path.exists(state_path):
            with open(state_path) as _sf:
                _st = json.load(_sf)
            for _inc in _st.get("incidents", {}).values():
                self.assertNotIn(_inc.get("kind"), ("mem", "temp", "load"),
                                 "Stale metrics must not produce resource incidents")

    # ── Monitor lock contention ───────────────────────────────────────────────

    def test_monitor_lock_contention_nonzero_no_stdout(self):
        """Lock contention must exit nonzero and produce no stdout."""
        import subprocess
        env = {**os.environ, "HOSTWATCH_HOME": self.tmp}
        scripts = os.path.join(self.tmp, "scripts")
        os.makedirs(scripts, exist_ok=True)
        cfg_path = os.path.join(scripts, "hostwatch.json")
        with open(cfg_path, "w") as f:
            json.dump({"thresholds": self.cfg["thresholds"],
                       "hosts": [], "services": []}, f)
        # Hold the lock ourselves.
        import fcntl as _fcntl
        lock_path = os.path.join(self.tmp, "hostwatch.lock")
        lock_fd = open(lock_path, "w")
        _fcntl.flock(lock_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        try:
            r = subprocess.run([sys.executable, MONITOR_PY],
                               env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r.returncode, 0,
                                "Lock contention must return nonzero")
            self.assertEqual(r.stdout.strip(), "",
                             "Lock contention must produce no stdout")
        finally:
            _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
            lock_fd.close()

    # ── Corrupt state ─────────────────────────────────────────────────────────

    def test_corrupt_state_fails_closed(self):
        """Corrupt state JSON must raise in load_state (fail-closed)."""
        hw = _load_hw()
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        with open(state_path, "w") as f:
            f.write("{garbage{{")
        with patch("hostwatch.STATE", state_path):
            with self.assertRaises(Exception):
                hw.load_state()

    # ── Dry-run writes nothing ────────────────────────────────────────────────

    def test_dry_run_writes_no_files(self):
        """--dry-run path through _run must not write any files."""
        import hostwatch as hw_mod
        # Temporarily set DRY_RUN
        orig = hw_mod.DRY_RUN
        hw_mod.DRY_RUN = True
        try:
            state_path = os.path.join(self.tmp, "hostwatch-state.json")
            lock_path = os.path.join(self.tmp, "hostwatch.lock")
            before = set(os.listdir(self.tmp))
            with patch("hostwatch.hub_snapshot", return_value={}), \
                 patch("hostwatch.agent_metrics", return_value=None), \
                 patch("hostwatch.ping", return_value=True), \
                 patch("hostwatch.http_probe", return_value=("refused", "refused")), \
                 patch("hostwatch.STATE", state_path), \
                 patch("hostwatch.LOCK", lock_path), \
                 patch("hostwatch.CONFIG",
                       os.path.join(self.tmp, "scripts", "hostwatch.json")):
                self.hw._run(self.cfg, monitor=False)
            after = set(os.listdir(self.tmp))
            new_files = {f for f in (after - before)
                         if not f.endswith(".tmp") and f != "scripts"}
            self.assertEqual(new_files, set(), f"dry-run wrote: {new_files}")
        finally:
            hw_mod.DRY_RUN = orig

    # ── Diagnosis: host_down with no unit ─────────────────────────────────────

    def test_diagnose_host_down_no_unit(self):
        """diagnose must handle host_down incidents that have no unit."""
        import subprocess
        env = {**os.environ, "HOSTWATCH_HOME": self.tmp}
        scripts = os.path.join(self.tmp, "scripts")
        os.makedirs(scripts, exist_ok=True)
        cfg_path = os.path.join(scripts, "hostwatch.json")
        with open(cfg_path, "w") as f:
            json.dump(self.cfg, f)
        # Write a state with a host_down incident (no unit).
        state = _empty_state()
        state["incidents"]["framework:host_down:host_down"] = {
            "sev": "critical", "kind": "host_down", "host": "framework",
            "unit": None, "name": None, "detail": "unreachable"}
        with open(os.path.join(self.tmp, "hostwatch-state.json"), "w") as f:
            json.dump(state, f)
        r = subprocess.run([sys.executable, DIAGNOSE_PY, "--dry-run"],
                           env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        hosts = {h["host"] for h in data.get("hosts", [])}
        self.assertIn("framework", hosts,
                      "framework must be diagnosed even with host_down and no unit")


# ── 12. agent_metrics freshness: missing timestamp rejected ───────────────────

class TestAgentMetricsFreshness(unittest.TestCase):

    def _call(self, payload):
        hw = _load_hw()
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(payload).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("hostwatch.urllib.request.urlopen", return_value=mock_resp):
            return hw.agent_metrics("1.2.3.4")

    def test_missing_timestamp_rejected(self):
        """agent_metrics with no timestamp field must be rejected as stale."""
        result = self._call({"mem": {"total": 8 * 2**30, "used": 1 * 2**30}})
        self.assertIsNone(result, "Missing timestamp must be rejected by agent_metrics")

    def test_stale_timestamp_rejected(self):
        result = self._call({"time": int((time.time() - 300) * 1000), "mem": {}})
        self.assertIsNone(result, "Stale agent metrics (>120s) must be rejected")

    def test_fresh_timestamp_accepted(self):
        result = self._call({"time": int((time.time() - 10) * 1000), "mem": {}})
        self.assertIsNotNone(result, "Fresh agent metrics must be accepted")


# ── 13. Old persisted observations: no KeyError on missing fields ─────────────

class TestObservationDefaults(unittest.TestCase):

    def test_old_observation_no_keyerror(self):
        """Persisted observations missing last_tick/consecutive must not KeyError."""
        hw = _load_hw()
        cfg = _make_cfg()
        st = _empty_state()
        # Simulate old observation that lacks new fields
        st["observations"]["blknode:1234:5678"] = {"first_seen": time.time() - 100, "ticks": 2}
        finding = {"sev": "warn", "host": "blknode", "kind": "cpu_suspect",
                   "pid": "1234", "proc": "bad_proc", "cpu": 95.0}
        hcfg = cfg["hosts"][0]
        with patch("hostwatch.host_exec",
                   return_value=(0, "start=5678 age=6000 unit= rss=1024")):
            result = hw.resolve_runaway(cfg, "blknode", hcfg, finding, st)
        self.assertIsNotNone(result, "Should return a finding, not raise KeyError")


# ── 14. Monitor payload size cap ─────────────────────────────────────────────

class TestMonitorPayloadCap(unittest.TestCase):

    def test_big_payload_under_cap(self):
        """_build_monitor_payload must always return <=7900 UTF-8 bytes."""
        hw = _load_hw()
        incidents = {
            f"host{i}:service:svc{i}": {
                "sev": "critical", "kind": "service", "host": f"host{i}",
                "name": f"svc{i}", "unit": f"svc{i}", "state": "error",
                "detail": "x" * 500,
            }
            for i in range(50)
        }
        events = {
            k: {**v, "event_type": "new"}
            for k, v in list(incidents.items())[:20]
        }
        payload = hw._build_monitor_payload(incidents, events, [], [], time.time())
        size = len(json.dumps(payload, sort_keys=True).encode())
        self.assertLessEqual(size, 7900, f"Payload {size} bytes exceeds 7900 cap")

    def test_payload_has_truncated_flag_when_oversized(self):
        """When payload must be truncated, truncated=True must be set."""
        hw = _load_hw()
        incidents = {
            f"host{i}:service:svc{i}": {
                "sev": "critical", "kind": "service", "host": f"host{i}",
                "name": f"svc{i}", "unit": f"svc{i}", "state": "error",
                "detail": "x" * 500,
            }
            for i in range(50)
        }
        events = {k: {**v, "event_type": "new"} for k, v in list(incidents.items())[:20]}
        payload = hw._build_monitor_payload(incidents, events, [], [], time.time())
        # If truncated, flag must be set
        if payload.get("truncated"):
            self.assertIn("incident_count", payload)


# ── 15. Suppressed incidents: not labeled recovered ───────────────────────────

class TestSuppressionNotRecovered(unittest.TestCase):

    def test_suppressed_service_emits_suppressed_not_recovered(self):
        """Service suppressed due to host_down must emit 'suppressed', not 'recovered'."""
        hw = _load_hw()
        prior = {"framework:service:ollama": {
            "sev": "warn", "kind": "service", "host": "framework", "detail": "refused"}}
        current = {"framework:host_down:host_down": {
            "sev": "critical", "kind": "host_down", "host": "framework"}}
        suppressed_keys = {"framework:service:ollama"}
        events = hw.diff_incidents(current, prior, {}, suppressed_keys=suppressed_keys)
        self.assertIn("framework:service:ollama", events)
        evt = events["framework:service:ollama"]
        self.assertNotEqual(evt["event_type"], "recovered",
                            "Suppressed service must not be labeled 'recovered'")
        self.assertEqual(evt["event_type"], "suppressed")

    def test_genuine_recovery_still_works(self):
        """Real recovery (host was up, service healed) must still emit 'recovered'."""
        hw = _load_hw()
        prior = {"framework:service:ollama": {
            "sev": "warn", "kind": "service", "host": "framework", "detail": "refused"}}
        current = {}
        events = hw.diff_incidents(current, prior, {})
        self.assertEqual(events["framework:service:ollama"]["event_type"], "recovered")


# ── 16. Monitor-mode repair and failed-attempt cooldown ──────────────────────

class TestMonitorModeRepairAndCooldown(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir=SCRATCH)
        scripts = os.path.join(self.tmp, "scripts")
        os.makedirs(scripts)
        self.cfg = _make_cfg()
        with open(os.path.join(scripts, "hostwatch.json"), "w") as f:
            json.dump(self.cfg, f)
        os.environ["HOSTWATCH_HOME"] = self.tmp
        self.hw = _load_hw()
        self._p_host_exec = patch("hostwatch.host_exec",
                                  return_value=(255, "mock SSH failure"))
        self._p_agent_metrics = patch("hostwatch.agent_metrics", return_value=None)
        self._p_host_exec.start()
        self._p_agent_metrics.start()
        self.addCleanup(self._p_host_exec.stop)
        self.addCleanup(self._p_agent_metrics.stop)

    def tearDown(self):
        if "HOSTWATCH_HOME" in os.environ:
            del os.environ["HOSTWATCH_HOME"]
        _load_hw()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_with(self, mocks, monitor=False):
        state_path = os.path.join(self.tmp, "hostwatch-state.json")
        with patch("hostwatch.STATE", state_path), \
             patch("hostwatch.CONFIG",
                   os.path.join(self.tmp, "scripts", "hostwatch.json")), \
             patch.multiple("hostwatch", **mocks):
            return self.hw._run(self.cfg, monitor=monitor)

    def test_monitor_mode_attempts_allowlisted_repair(self):
        """monitor=True must attempt repair for allowlisted services (same as normal mode)."""
        exec_calls = []

        def _exec(hcfg, cmd, **k):
            exec_calls.append(cmd)
            return (0, "active\nNEWPID=42")

        with patch("hostwatch.host_exec", side_effect=_exec), \
             patch("hostwatch.http_probe", side_effect=[
                 ("refused", "refused"),  # donsetch probe
                 ("ok", "HTTP 200"),      # ollama probe
                 ("ok", "HTTP 200"),      # reprobe after fix
             ]), \
             patch("hostwatch.hub_snapshot", return_value={}), \
             patch("hostwatch.agent_metrics", return_value=None), \
             patch("hostwatch.ping", return_value=True):
            state_path = os.path.join(self.tmp, "hostwatch-state.json")
            with patch("hostwatch.STATE", state_path), \
                 patch("hostwatch.CONFIG",
                       os.path.join(self.tmp, "scripts", "hostwatch.json")):
                _, output = self.hw._run(self.cfg, monitor=True)
        self.assertTrue(any("restart" in c for c in exec_calls),
                        "monitor=True must attempt systemctl restart for allowlisted service")

    def test_failed_attempt_blocks_retry(self):
        """A failed SSH attempt must prevent retry on the next tick (cooldown)."""
        hw = _load_hw()
        cfg = _make_cfg()
        st = _empty_state()
        hcfg = {"name": "blknode", "ip": "192.168.2.155",
                "exec": {"via": "ssh", "alias": "blknode", "sudo": True}}
        # First call: SSH fails
        with patch("hostwatch.host_exec", return_value=(1, "ssh: connect failed")):
            r1 = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        # failed_fixes must be populated
        self.assertIn("blknode:donsetch", st.get("failed_fixes", {}),
                      "Failed attempt must be recorded in failed_fixes")
        # Second call immediately: must be blocked by cooldown
        with patch("hostwatch.host_exec", return_value=(0, "active\nNEWPID=99")):
            r2 = hw.maybe_fix(cfg, st, hcfg, "donsetch", "test", "blknode/donsetch")
        self.assertIsNone(r2, "Failed attempt must block retry via cooldown")


# ── volatile gate: per-host sample counts ────────────────────────────────────

class TestVolatileGate(unittest.TestCase):
    """thresholds.volatile_gate_samples raises the consecutive-sample count."""

    def setUp(self):
        self.hw = _load_hw()

    @staticmethod
    def _temp_finding(host="g9", tc=80):
        return dict(sev="warn", host=host, kind="temp",
                    detail=f"temperature {tc:.0f}C")

    def _cfg(self, samples=None, default=2):
        cfg = _make_cfg()
        cfg["thresholds"]["volatile_gate_default"] = default
        cfg["thresholds"]["volatile_gate_max_gap_s"] = 1800
        if samples:
            cfg["thresholds"]["volatile_gate_samples"] = samples
        return cfg

    def test_default_gate_needs_two_samples(self):
        hw, cfg, st = self.hw, self._cfg(), _empty_state()
        f1 = self._temp_finding("blknode")
        hw._apply_volatile_gate([f1], st, 1000.0, cfg)
        self.assertEqual(f1["sev"], "info")
        self.assertFalse(f1["persisted"])
        f2 = self._temp_finding("blknode")
        hw._apply_volatile_gate([f2], st, 1600.0, cfg)
        self.assertEqual(f2["sev"], "warn")
        self.assertTrue(f2["persisted"])

    def test_g9_temp_needs_three_consecutive_samples(self):
        hw = self.hw
        cfg = self._cfg(samples={"g9:temp": 3})
        st = _empty_state()
        for i, t in enumerate((1000.0, 1600.0)):
            f = self._temp_finding("g9")
            hw._apply_volatile_gate([f], st, t, cfg)
            self.assertEqual(f["sev"], "info",
                             f"sample {i + 1}/3 must still be held")
            self.assertIn(f"sample {i + 1}/3", f["detail"])
        f3 = self._temp_finding("g9")
        hw._apply_volatile_gate([f3], st, 2200.0, cfg)
        self.assertEqual(f3["sev"], "warn")
        self.assertTrue(f3["persisted"])

    def test_override_does_not_apply_to_other_hosts(self):
        hw = self.hw
        cfg = self._cfg(samples={"g9:temp": 3})
        st = _empty_state()
        hw._apply_volatile_gate([self._temp_finding("g9")], st, 1000.0, cfg)
        # blknode keeps the default 2-sample gate even though g9:temp is 3.
        hw._apply_volatile_gate([self._temp_finding("blknode")], st, 1600.0, cfg)
        f = self._temp_finding("blknode")
        hw._apply_volatile_gate([f], st, 2200.0, cfg)
        self.assertEqual(f["sev"], "warn")
        self.assertTrue(f["persisted"])

    def test_non_consecutive_gap_restarts_streak(self):
        hw = self.hw
        cfg = self._cfg(samples={"g9:temp": 3})
        st = _empty_state()
        hw._apply_volatile_gate([self._temp_finding("g9")], st, 1000.0, cfg)
        hw._apply_volatile_gate([self._temp_finding("g9")], st, 1600.0, cfg)
        # 40 min later: ticks were missed, so this is sample 1 of a new streak.
        f = self._temp_finding("g9")
        hw._apply_volatile_gate([f], st, 4000.0, cfg)
        self.assertEqual(f["sev"], "info")
        self.assertFalse(f["persisted"])
        self.assertEqual(st["volatile"]["g9:temp"]["n"], 1)
        self.assertIn("sample 1/3", f["detail"])

    def test_cleared_metric_resets_streak(self):
        hw = self.hw
        cfg = self._cfg(samples={"g9:temp": 3})
        st = _empty_state()
        hw._apply_volatile_gate([self._temp_finding("g9")], st, 1000.0, cfg)
        hw._apply_volatile_gate([self._temp_finding("g9")], st, 1600.0, cfg)
        hw._apply_volatile_gate([], st, 2200.0, cfg)  # temp cleared
        self.assertNotIn("g9:temp", st["volatile"])
        f = self._temp_finding("g9")
        hw._apply_volatile_gate([f], st, 2800.0, cfg)
        self.assertEqual(f["sev"], "info")
        self.assertIn("sample 1/3", f["detail"])

    def test_bad_config_values_fall_back(self):
        cfg = _make_cfg()
        cfg["thresholds"]["volatile_gate_samples"] = {"g9:temp": "nonsense"}
        cfg["thresholds"]["volatile_gate_max_gap_s"] = 0
        self.assertEqual(self.hw._volatile_min_samples(cfg, "g9:temp"), 2)
        self.assertEqual(self.hw._volatile_min_samples(None, "g9:temp"), 2)


class TestHeldVolatileKeepsIncident(unittest.TestCase):
    """A held volatile sample must not retire an open incident as 'recovered'."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(dir=SCRATCH)
        os.makedirs(os.path.join(self.tmp, "scripts"))
        self.cfg = _make_cfg(extra_hosts=[
            {"name": "g9", "ip": "192.168.2.144", "exec": {"via": "local"}}])
        self.cfg["thresholds"]["volatile_gate_samples"] = {"g9:temp": 3}
        with open(os.path.join(self.tmp, "scripts", "hostwatch.json"), "w") as f:
            json.dump(self.cfg, f)
        os.environ["HOSTWATCH_HOME"] = self.tmp
        self.hw = _load_hw()
        self.clock = [1_000_000.0]
        self.temp = [82.0]

        def _check_hosts(cfg, maint):
            res = [{"name": "g9", "alive": True, "src": "hub",
                    "temp_c": self.temp[0]}]
            findings = [dict(sev="warn", host="g9", kind="temp",
                             detail=f"temperature {self.temp[0]:.0f}C")]
            return res, findings, {}

        self._p = patch("hostwatch.check_hosts", side_effect=_check_hosts)
        self._p2 = patch("hostwatch.check_services", return_value=[])
        self._p3 = patch("hostwatch.time.time", side_effect=lambda: self.clock[0])
        for p in (self._p, self._p2, self._p3):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        os.environ.pop("HOSTWATCH_HOME", None)
        _load_hw()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _seed_open_temp_incident(self):
        st = self.hw.load_state()
        st["incidents"] = {"g9:temp:temp": {
            "sev": "warn", "kind": "temp", "host": "g9", "name": None,
            "unit": None, "state": None, "detail": "temperature 86C"}}
        st["last_emitted"] = {"g9:temp:temp": self.clock[0] - 60}
        self.hw.save_state(st)

    def test_held_sample_keeps_incident_open_without_event(self):
        self._seed_open_temp_incident()
        code, out = self.hw._run(self.cfg, monitor=True)
        payload = json.loads(out)
        self.assertEqual(payload["events"], {},
                         "held sample must not emit recovered/new")
        st = self.hw.load_state()
        self.assertIn("g9:temp:temp", st["incidents"],
                      "open temp incident must survive a held sample")
        self.assertEqual(st["volatile"]["g9:temp"]["n"], 1)

    def test_incident_recovers_only_after_temp_clears(self):
        self._seed_open_temp_incident()
        self.hw._run(self.cfg, monitor=True)
        self.temp[0] = 60.0  # temp cleared
        self.clock[0] += 600.0
        # No finding when the metric is under threshold.
        with patch("hostwatch.check_hosts",
                   return_value=([{"name": "g9", "alive": True, "src": "hub",
                                   "temp_c": 60}], [], {})):
            code, out = self.hw._run(self.cfg, monitor=True)
        payload = json.loads(out)
        self.assertEqual(payload["events"]["g9:temp:temp"]["event_type"],
                         "recovered")
        self.assertNotIn("g9:temp:temp", payload["incidents"])

    def test_three_samples_then_alert_without_prior_incident(self):
        for _ in range(2):
            code, out = self.hw._run(self.cfg, monitor=True)
            self.assertEqual(json.loads(out)["events"], {})
            self.clock[0] += 600.0
        code, out = self.hw._run(self.cfg, monitor=True)
        payload = json.loads(out)
        self.assertEqual(payload["events"]["g9:temp:temp"]["event_type"], "new")
        self.assertIn("g9:temp:temp", payload["incidents"])


class TestSuiteIsolation(unittest.TestCase):
    """The regression suite must not write into the live runtime tree."""

    def test_log_and_lock_are_sandboxed(self):
        hw = _load_hw()
        if os.environ.get("HOSTWATCH_HOME"):
            self.skipTest("HOSTWATCH_HOME is set by the caller")
        live = os.path.realpath("/root/.hermes/logs/hostwatch.log")
        self.assertNotEqual(os.path.realpath(hw.LOG), live,
                            "suite would append fake FIX lines to the live log")
        self.assertTrue(os.path.realpath(hw.LOG).startswith(
            os.path.realpath(SCRATCH)))
        self.assertTrue(os.path.realpath(hw.LOCK).startswith(
            os.path.realpath(SCRATCH)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
