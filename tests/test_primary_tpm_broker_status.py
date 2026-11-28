"""Read-only broker status contract; no real service calls."""
import importlib.util
import pathlib
import tempfile
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "linux/inspect-primary-tpm-broker-status.py"
spec = importlib.util.spec_from_file_location("broker_status", str(path))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class BrokerStatusTests(unittest.TestCase):
    def test_active_is_observation_not_readiness(self):
        def run(name, args):
            if name == "systemctl":
                return "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=42\n"
            if args == ("-h", "config_directory"):
                return "/etc/postfix\n"
            self.assertEqual(args, ("-M", "m365xoauth2/unix"))
            return S.NEW + "\n"
        result = S.collect("a" * 64, run, lambda *args: "present", lambda: "enforcing")
        self.assertEqual(result["service"], "active_observed")
        self.assertEqual(result["route"], "broker")
        self.assertTrue(all(result[k] is False for k in ("runtime_verified", "write_allowed",
                       "changes_applied", "mail_sent", "network_attempted")))

    def test_ambiguous_service_and_foreign_config_refused(self):
        self.assertEqual(S.service_state(lambda *args:
            "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=42\nMainPID=43\n"),
            "unverified")
        self.assertEqual(S.route_state(lambda *args: "/etc/other\n"), "unverified")

    def test_exact_legacy_and_custom_route(self):
        for value, expected in ((S.OLD, "legacy"), (S.NEW + " extra", "other")):
            self.assertEqual(S.route_state(lambda _, args:
                "/etc/postfix\n" if args[0] == "-h" else value), expected)

    def test_missing_and_symlink_do_not_count_as_present(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "unit"
            self.assertEqual(S.file_state(str(path), "file"), "absent")
            path.symlink_to("/etc/passwd")
            self.assertEqual(S.file_state(str(path), "file"), "unverified")

    def test_changed_samples_refused(self):
        modes = iter(("enforcing", "permissive"))
        with self.assertRaisesRegex(ValueError, "observation_changed"):
            S.collect("a" * 64, lambda *args: "", lambda *args: "absent", lambda: next(modes))
        with self.assertRaisesRegex(ValueError, "nonce"):
            S.collect("invalid")


if __name__ == "__main__":
    unittest.main()
