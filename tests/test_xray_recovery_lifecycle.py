"""Lifecycle wiring checks only. All launchd/Homebrew effects are mocked."""
import plistlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import install_cleanup
import install_plist
import srouter_cli
import xray_recovery


class RecoveryLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        from install_config import InstallEnv
        self.env = InstallEnv(root=self.root, prefix=self.root / "brew",
                              state_path=self.root / "state.json",
                              launchagent_dir=self.root / "agents",
                              log_out=self.root / "logs/out", log_err=self.root / "logs/err")
        self.target = xray_recovery.LocalTarget(501, str(self.env.prefix / "etc/xray/config.json"),
                                               str(self.env.state_path), str(self.env.prefix),
                                               str(self.env.launchagent_dir))
        self.runner = Mock()

    def test_activation_requires_owned_target_and_successful_agent_install(self):
        events = []
        def install(*args, **kwargs):
            events.append(("install", kwargs["label"]))
            self.assertEqual(kwargs["script_path"], self.root / "xray_recovery.py")
            return True, ""
        def desired(env, enabled):
            events.append(("desired", enabled))
            return True
        with patch.object(xray_recovery, "target_for_env", return_value=self.target), \
             patch.object(xray_recovery, "managed_xray_target", return_value=False) as owned, \
             patch.object(srouter_cli, "_install_generic_launchagent", side_effect=install) as agent, \
             patch.object(xray_recovery, "set_env_desired", side_effect=desired):
            self.assertFalse(srouter_cli._activate_xray_recovery(self.env, self.runner)[0])
            self.assertEqual(events, [])
            owned.return_value = True
            agent.side_effect = None
            agent.return_value = False, "failed"
            self.assertFalse(srouter_cli._activate_xray_recovery(self.env, self.runner)[0])
            self.assertEqual(events, [])
            agent.side_effect = install
            self.assertTrue(srouter_cli._activate_xray_recovery(self.env, self.runner)[0])
            self.assertEqual(events, [("install", "com.srouter.xray-recovery"), ("desired", True)])
        self.runner.assert_not_called()

    def test_incomplete_legacy_install_env_cannot_activate_recovery(self):
        from types import SimpleNamespace
        for env in (
            SimpleNamespace(),
            SimpleNamespace(state_path=self.env.state_path),
            SimpleNamespace(prefix=Path("/opt/homebrew"), state_path=self.env.state_path),
        ):
            with self.subTest(env=env):
                with patch.object(srouter_cli, "_install_generic_launchagent") as agent, \
                     patch.object(xray_recovery, "set_env_desired") as desired:
                    self.assertIsNone(xray_recovery.target_for_env(env))
                    self.assertFalse(srouter_cli._activate_xray_recovery(env, self.runner)[0])
                    agent.assert_not_called()
                    desired.assert_not_called()
        self.assertFalse(xray_recovery.set_env_desired(SimpleNamespace(), True))
        self.assertFalse(xray_recovery.set_env_desired(SimpleNamespace(), False))
        # Unsupported legacy installations retain explicit Stop when no
        # managed desired record exists; they cannot arm recovery.
        legacy = SimpleNamespace(state_path=self.env.state_path)
        self.assertTrue(xray_recovery.set_env_desired(legacy, False))
        self.assertFalse(xray_recovery.set_env_desired(legacy, True))
        self.assertFalse(xray_recovery.desired_path(self.env.state_path).exists())
        # Construct only a descriptor: no access to the actual prefix.
        standard = replace(self.env, prefix=Path("/opt/homebrew"))
        target = xray_recovery.target_for_env(standard)
        self.assertEqual(target.config_path, "/opt/homebrew/etc/xray/config.json")
        self.assertEqual(target.state_path, str(self.env.state_path))
        self.assertEqual(target.launchagents_dir, str(self.env.launchagent_dir))
        self.runner.assert_not_called()

    def test_stop_records_off_before_existing_dashboard_lifecycle(self):
        events = []
        def desired(env, enabled):
            events.append(("desired", enabled))
            return True
        def loaded():
            events.append(("loaded",))
            return False
        with patch.object(srouter_cli, "_env_from_args", return_value=self.env), \
             patch.object(xray_recovery, "set_env_desired", side_effect=desired) as setting, \
             patch.object(srouter_cli, "_is_loaded", side_effect=loaded), \
             patch.object(srouter_cli, "run", self.runner):
            self.assertEqual(srouter_cli.cmd_stop(object()), 0)
            self.assertEqual(events, [("desired", False), ("loaded",)])
            setting.side_effect = None
            setting.return_value = False
            self.assertEqual(srouter_cli.cmd_stop(object()), 2)
            self.assertEqual(events, [("desired", False), ("loaded",)])
        self.runner.assert_not_called()

    def test_uninstall_off_failure_prevents_all_teardown(self):
        plan = {"state_readable": True, "launchagent": {}, "extra_launchagents": []}
        with patch.object(xray_recovery, "set_env_desired", return_value=False) as setting, \
             patch.object(install_cleanup, "_unload_launchagent") as unload, \
             patch.object(install_cleanup, "build_uninstall_plan", return_value=plan):
            result = install_cleanup.stop_uninstall_agents(self.env, self.runner, plan=plan)
            self.assertFalse(result["ok"])
            result = install_cleanup.apply_uninstall(self.env, confirmations={"services": True}, runner=self.runner)
            self.assertFalse(result["ok"])
            self.assertEqual(setting.call_count, 2)
            unload.assert_not_called()
        self.runner.assert_not_called()

    def test_recovery_plist_uses_exact_existing_env_and_fast_interval(self):
        template_root = Path(__file__).resolve().parents[1]
        env = replace(self.env, root=template_root)
        rendered = install_plist._render_generic_launchagent(
            env, template_name="com.srouter.xray-recovery.plist",
            label="com.srouter.xray-recovery", marker="srouter-managed-xray-recovery-v1",
            script_path=template_root / "xray_recovery.py")
        self.assertNotIn("__SROUTER_", rendered)
        plist = plistlib.loads(rendered.encode())
        self.assertEqual(plist["Label"], "com.srouter.xray-recovery")
        self.assertEqual(plist["StartInterval"], xray_recovery.TICK_SECONDS)
        self.assertEqual(plist["ThrottleInterval"], xray_recovery.TICK_SECONDS)
        self.assertTrue(plist["RunAtLoad"])
        self.assertNotIn("KeepAlive", plist)
        self.assertEqual(plist["EnvironmentVariables"]["SROUTER_STATE_PATH"], str(env.state_path))
        self.assertEqual(plist["EnvironmentVariables"]["SROUTER_PREFIX"], str(env.prefix))
        self.assertEqual(plist["EnvironmentVariables"]["SROUTER_LAUNCHAGENTS_DIR"], str(env.launchagent_dir))


if __name__ == "__main__":
    unittest.main()
