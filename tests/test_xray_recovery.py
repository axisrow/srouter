"""Only disposable files and inert service observations. No host commands."""
import json
import os
import tempfile
import unittest
from pathlib import Path

import local_state
import xray_recovery as recovery


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "xray.json"
        self.path = recovery.desired_path(self.root / "state.json")
        self.now = 100.0
        self.uid = os.getuid()
        self.observed = recovery.Observation(
            self.uid, str(self.config), "sh.brew.xray", True, "running", "open")
        self.commands = []

    def lock(self, config, blocking=False):
        return local_state._routing_config_lock(config, blocking=blocking)

    def set_desired(self, enabled, owned=True):
        with self.lock(self.config, blocking=True):
            return recovery.set_desired_locked(
                self.path, self.uid, str(self.config), enabled, ownership_confirmed=owned)

    def tick(self):
        return recovery.recovery_tick(
            self.path, self.config, lock=self.lock, observe=lambda: self.observed,
            start=lambda obs: self.commands.append((self.now, obs.label, obs.service)),
            clock=lambda: self.now)

    def observation(self, **kw):
        from dataclasses import replace
        self.observed = replace(self.observed, **kw)

    def test_explicit_enable_and_missing_off_no_inference(self):
        self.observation(service="unloaded", port="closed")
        self.assertEqual(self.tick(), "desired_unknown")
        self.assertFalse(self.set_desired(True, False))
        self.assertEqual(self.tick(), "desired_unknown")
        self.assertTrue(self.set_desired(True))
        self.assertEqual(self.tick(), "start_attempted")
        self.assertEqual(len(self.commands), 1)
        self.assertTrue(self.set_desired(False))
        self.now += 120
        self.assertEqual(self.tick(), "desired_off")
        self.assertEqual(len(self.commands), 1)
        # Another process opening the same persistent state sees explicit OFF.
        self.assertFalse(recovery.read_desired(self.path).enabled)
        self.assertTrue(self.set_desired(True))
        self.assertEqual(self.tick(), "start_attempted")

    def test_healthy_never_touched_on_regular_ticks(self):
        self.assertTrue(self.set_desired(True))
        before = self.path.read_bytes()
        for _ in range(10):
            self.now += recovery.TICK_SECONDS
            self.assertEqual(self.tick(), "healthy")
        self.assertEqual(self.commands, [])
        self.assertEqual(self.path.read_bytes(), before)

    def test_unintended_stop_and_unload_detection_under_fake_time(self):
        for service in ("stopped", "unloaded"):
            with self.subTest(service=service):
                self.assertTrue(self.set_desired(True))
                self.observation(service="running", port="open")
                self.assertEqual(self.tick(), "healthy")
                stopped_at = self.now + 0.001  # just after poll
                self.observation(service=service, port="closed")
                self.now += recovery.TICK_SECONDS
                self.assertEqual(self.tick(), "start_attempted")
                self.assertLessEqual(self.commands[-1][0] - stopped_at, 5)
                self.assertEqual(self.commands[-1][2], service)

    def test_unknown_foreign_or_open_port_no_action(self):
        self.assertTrue(self.set_desired(True))
        for kw, expected in (
            ({"owned": False, "service": "unloaded", "port": "closed"}, "ownership_unknown"),
            ({"owned": True, "label": "foreign", "service": "unloaded", "port": "closed"}, "ownership_unknown"),
            ({"label": "sh.brew.xray", "uid": self.uid + 1}, "ownership_unknown"),
            ({"uid": self.uid, "config_path": str(self.config) + "-foreign"}, "ownership_unknown"),
            ({"config_path": str(self.config), "service": "unknown"}, "service_unknown"),
            ({"service": "unloaded", "port": "unknown"}, "port_unconfirmed"),
            ({"port": "open"}, "port_unconfirmed"),
        ):
            with self.subTest(kw=kw):
                self.observation(**kw)
                self.assertEqual(self.tick(), expected)
        self.assertEqual(self.commands, [])

    def test_same_config_lock_skips_during_intentional_transaction(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        with self.lock(self.config, blocking=True):
            self.assertEqual(self.tick(), "transaction_busy")
            self.assertEqual(self.commands, [])
        self.assertEqual(self.tick(), "start_attempted")

    def test_attempt_receipt_before_effect_and_backoff_after_worker_death(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        def lost_initiator(obs):
            receipt = recovery.read_desired(self.path)
            self.assertEqual(receipt.attempts, 1)
            self.assertGreater(receipt.not_before, self.now)
            self.commands.append((self.now, obs.label, obs.service))
            raise OSError("synthetic worker died")
        result = recovery.recovery_tick(
            self.path, self.config, lock=self.lock, observe=lambda: self.observed,
            start=lost_initiator, clock=lambda: self.now)
        self.assertEqual(result, "recovery_unavailable")
        self.now += 3
        self.assertEqual(self.tick(), "backoff")
        self.assertEqual(len(self.commands), 1)
        self.now += 7
        self.assertEqual(self.tick(), "start_attempted")
        self.assertEqual(recovery.read_desired(self.path).attempts, 2)
        self.now += 3
        self.assertEqual(self.tick(), "backoff")
        self.observation(service="running", port="open")
        self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).attempts, 2)
        # A transient running observation does not erase crash-loop backoff.
        self.observation(service="stopped", port="closed")
        self.now += 3
        self.assertEqual(self.tick(), "backoff")
        self.assertEqual(recovery.read_desired(self.path).stable_since, 0)
        self.observation(service="running", port="open")
        self.assertEqual(self.tick(), "healthy")
        for _ in range(10):
            self.now += recovery.TICK_SECONDS
            self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).attempts, 0)
        self.assertEqual(len(self.commands), 2)

    def test_missed_healthy_cadence_and_busy_tick_keep_backoff(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        self.assertEqual(self.tick(), "start_attempted")
        self.now += 1
        self.observation(service="running", port="open")
        self.assertEqual(self.tick(), "healthy")
        # No observations during a sleep, crash or keeper interruption.
        self.now += 120
        self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).attempts, 1)
        self.now += recovery.TICK_SECONDS
        with self.lock(self.config, blocking=True):
            self.assertEqual(self.tick(), "transaction_busy")
        self.now += recovery.TICK_SECONDS
        self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).stable_since, self.now)
        for _ in range(9):
            self.now += recovery.TICK_SECONDS
            self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).attempts, 1)
        self.now += recovery.TICK_SECONDS
        self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).attempts, 0)
        self.assertEqual(len(self.commands), 1)

    def test_slow_observation_completion_breaks_healthy_cadence(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        self.assertEqual(self.tick(), "start_attempted")
        self.now += 1
        self.observation(service="running", port="open")
        self.assertEqual(self.tick(), "healthy")
        # A regular start time is not proof of a timely completed observation.
        self.now += recovery.TICK_SECONDS
        def slow_observation():
            self.now += 3
            return self.observed
        result = recovery.recovery_tick(
            self.path, self.config, lock=self.lock, observe=slow_observation,
            start=lambda obs: self.commands.append(obs), clock=lambda: self.now)
        self.assertEqual(result, "healthy")
        receipt = recovery.read_desired(self.path)
        self.assertEqual(receipt.stable_since, self.now)
        self.assertEqual(receipt.last_healthy, self.now)
        self.assertEqual(receipt.attempts, 1)
        self.assertEqual(len(self.commands), 1)

    def test_clock_rollback_during_observation_refuses_start(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        def rollback():
            self.now -= 1
            return self.observed
        result = recovery.recovery_tick(
            self.path, self.config, lock=self.lock, observe=rollback,
            start=lambda obs: self.commands.append(obs), clock=lambda: self.now)
        self.assertEqual(result, "clock_unknown")
        self.assertEqual(recovery.read_desired(self.path).attempts, 0)
        self.assertEqual(self.commands, [])

    def test_legacy_receipt_without_last_observation_starts_new_window(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        self.assertEqual(self.tick(), "start_attempted")
        self.now += 1
        self.observation(service="running", port="open")
        self.assertEqual(self.tick(), "healthy")
        record = json.loads(self.path.read_text())
        record.pop("last_healthy", None)
        self.path.write_text(json.dumps(record))
        self.now += 120
        self.assertEqual(self.tick(), "healthy")
        self.assertEqual(recovery.read_desired(self.path).attempts, 1)
        self.assertEqual(recovery.read_desired(self.path).stable_since, self.now)
        self.assertEqual(len(self.commands), 1)

    def test_corrupt_or_foreign_state_refused_and_not_overwritten(self):
        self.observation(service="unloaded", port="closed")
        target = self.root / "foreign"
        target.write_text("foreign")
        self.path.symlink_to(target)
        self.assertEqual(self.tick(), "desired_unknown")
        self.assertFalse(self.set_desired(True))
        self.assertEqual(target.read_text(), "foreign")
        self.path.unlink()
        self.path.write_text('{"version":1,"version":1}')
        self.path.chmod(0o600)
        before = self.path.read_bytes()
        self.assertEqual(self.tick(), "desired_unknown")
        self.assertFalse(self.set_desired(True))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.commands, [])

    def test_desired_changed_during_observation_never_rearmed(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        def changed():
            # A hostile out-of-band edit ignores the lock. The exact state CAS
            # must not overwrite newly observed OFF or start the old decision.
            self.assertTrue(recovery.set_desired_locked(
                self.path, self.uid, str(self.config), False))
            return self.observed
        result = recovery.recovery_tick(
            self.path, self.config, lock=self.lock, observe=changed,
            start=lambda obs: self.commands.append(obs), clock=lambda: self.now)
        self.assertEqual(result, "state_unavailable")
        self.assertFalse(recovery.read_desired(self.path).enabled)
        self.assertEqual(self.commands, [])

    def test_explicit_stop_persists_off_even_without_prior_receipt(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        env = SimpleNamespace(state_path=self.root / "state.json")
        target = recovery.LocalTarget(self.uid, str(self.config), str(env.state_path),
                                      str(self.root), str(self.root))
        with patch.object(recovery, "target_for_env", return_value=target):
            self.assertTrue(recovery.set_env_desired(env, False))
            self.assertFalse(recovery.read_desired(self.path).enabled)
            self.observation(service="unloaded", port="closed")
            self.assertEqual(self.tick(), "desired_off")
            with patch.object(recovery, "managed_xray_target", return_value=True):
                self.assertTrue(recovery.set_env_desired(env, True))
            self.assertEqual(self.tick(), "start_attempted")

    def test_scope_and_clock_change_fail_closed(self):
        self.assertTrue(self.set_desired(True))
        self.observation(service="unloaded", port="closed")
        self.assertEqual(self.tick(), "start_attempted")
        self.now -= 1
        self.assertEqual(self.tick(), "clock_unknown")
        with self.lock(self.config, blocking=True):
            self.assertFalse(recovery.set_desired_locked(
                self.path, self.uid, str(self.config) + "-foreign", True, ownership_confirmed=True))
        self.assertEqual(len(self.commands), 1)

    def test_first_receipt_cannot_be_forged_by_unknown_schema(self):
        self.assertTrue(self.set_desired(True))
        with self.path.open("r+") as stream:
            raw = json.load(stream)
            raw["version"] = True
            stream.seek(0)
            json.dump(raw, stream)
            stream.truncate()
        self.observation(service="unloaded", port="closed")
        self.assertEqual(self.tick(), "desired_unknown")
        self.assertEqual(self.commands, [])


class LocalAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.prefix = root / "brew"
        self.config = self.prefix / "etc/xray/config.json"
        self.config.parent.mkdir(parents=True)
        self.state = root / "state.json"
        self.agents = root / "LaunchAgents"
        self.agents.mkdir()
        self.uid = os.getuid()
        self.target = recovery.LocalTarget(
            self.uid, str(self.config), str(self.state), str(self.prefix), str(self.agents), 12345)
        self.config.write_text(json.dumps({"srouter": {"marker": "srouter-managed"}}))
        self.state.write_text(json.dumps({"detected_environment": {"xray": {
            "config_path": str(self.config), "management": {"mode": "managed", "managed": True}}}}))
        self.commands = []
        self.probes = []
        self.responses = {label: {"rc": 113, "err": "Could not find service"} for label in recovery._LABELS}

    def runner(self, argv, timeout):
        self.commands.append((argv, timeout))
        if argv[:2] == ["/bin/launchctl", "print"]:
            return self.responses[argv[-1].split("/")[-1]]
        if argv[:2] == ["/bin/launchctl", "kickstart"] or argv[1:] == ["services", "start", "xray"]:
            return {"rc": 0}
        self.fail("unexpected fake command")

    def observe(self, port="closed"):
        def probe(port_number):
            self.probes.append(port_number)
            return port
        return recovery.observe_xray(self.target, runner=self.runner, port_probe=probe)

    def plist(self, label, args=None):
        import plistlib
        path = self.agents / (label + ".plist")
        path.write_bytes(plistlib.dumps({"Label": label, "ProgramArguments": args or recovery._brew_args(self.target)}))

    def loaded(self, state, args=None):
        expected = args or recovery._brew_args(self.target)
        out = "state = " + state + "\nprogram = " + expected[0] + "\narguments = {\n"
        out += "\n".join(expected) + "\n}\n"
        return {"rc": 0, "out": out}

    def test_brew_removed_both_plists_but_owned_config_can_start(self):
        observed = self.observe()
        self.assertTrue(observed.owned)
        self.assertEqual(observed.service, "unloaded")
        self.assertEqual(self.probes, [12345])
        recovery.start_proven_xray(self.target, observed, runner=self.runner)
        self.assertEqual(self.commands[-1], ([str(self.prefix / "bin/brew"), "services", "start", "xray"], 15))

    def test_exact_loaded_stopped_uses_kickstart_without_kill(self):
        self.plist("sh.brew.xray")
        self.responses["sh.brew.xray"] = self.loaded("stopped")
        observed = self.observe()
        self.assertTrue(observed.owned)
        self.assertEqual(observed.service, "stopped")
        recovery.start_proven_xray(self.target, observed, runner=self.runner)
        self.assertEqual(self.commands[-1], (["/bin/launchctl", "kickstart", f"gui/{self.uid}/sh.brew.xray"], 5))

    def test_running_does_not_probe_port_or_start(self):
        self.plist("sh.brew.xray")
        self.responses["sh.brew.xray"] = self.loaded("running")
        observed = self.observe()
        self.assertTrue(observed.owned)
        self.assertEqual(observed.service, "running")
        self.assertEqual(self.probes, [])
        self.assertRaises(ValueError, recovery.start_proven_xray, self.target, observed, runner=self.runner)
        self.assertEqual(len(self.commands), 2)

    def test_permission_timeout_and_waiting_not_positive_stop(self):
        for result in ({"rc": 1, "err": "Permission denied"}, {"rc": None, "timeout": True},
                       self.loaded("waiting"), self.loaded("exiting")):
            with self.subTest(result=result):
                self.responses["sh.brew.xray"] = result
                self.assertEqual(self.observe().service, "unknown")
        self.assertEqual(self.probes, [])

    def test_foreign_plist_or_ambiguous_jobs_are_unknown(self):
        self.plist("sh.brew.xray", ["/foreign/xray"])
        self.assertFalse(self.observe().owned)
        self.plist("sh.brew.xray")
        self.plist("homebrew.mxcl.xray")
        self.responses = {label: self.loaded("stopped") for label in recovery._LABELS}
        self.assertFalse(self.observe().owned)
        self.assertEqual(self.probes, [])

    def test_loaded_foreign_argv_refused_despite_owned_disk_plist(self):
        self.plist("sh.brew.xray")
        self.responses["sh.brew.xray"] = self.loaded("stopped", ["/foreign/xray"])
        self.assertFalse(self.observe().owned)
        self.assertEqual(self.probes, [])

    def test_adopted_config_or_path_mismatch_has_no_service_actions(self):
        for management, config in (({"mode": "adopted", "managed": False}, str(self.config)),
                                   ({"mode": "managed", "managed": True}, str(self.config) + "-foreign")):
            with self.subTest(management=management, config=config):
                self.state.write_text(json.dumps({"detected_environment": {
                    "xray": {"config_path": config, "management": management}}}))
                self.assertFalse(self.observe().owned)
        self.assertEqual(self.commands, [])
