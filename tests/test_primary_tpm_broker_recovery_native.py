"""Native reboot rollback dispatch and normalized lifecycle guards."""
import pathlib
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_recovery_native as N

C, T, V = N.C, N.T, N.V


class NativeRecoveryTests(unittest.TestCase):
    def cursor(self, completed, pending=None, phase="rollback"):
        plan = {"preview": "a" * 64, "stages": [
            {"name": n, "before": "b" * 64, "after": "c" * 64} for n in T.STAGES]}
        return {"schema": 1, "id": "d" * 32, "plan": plan,
                "approval": T.digest(plan), "phase": phase,
                "completed": completed, "pending": pending, "revision": 0}

    def inventory(self):
        return {str(p): {"state": "present", "files": {}} for p in V.RULE_DIRS}

    def rule(self, data):
        return {"kind": "regular", "uid": 0, "gid": 0, "mode": 0o644,
                "bytes": len(data), "sha256": C.files.sha_bytes(data)}

    def test_only_pending_inverse_stage_allows_both_states(self):
        n = T.STAGES.index("device") + 1
        cur = self.cursor(n, {"name": "device", "direction": "rollback"})
        self.assertEqual(N.allowed(cur, "device"), {False, True})
        self.assertEqual(N.allowed(cur, "account"), {True})
        self.assertEqual(N.allowed(cur, "activation"), {False})
        self.assertEqual(N.allowed(self.cursor(0, phase="rolled_back"), "account"), {False})

    def test_udev_normalizes_only_exact_rule_removal(self):
        data = b"reviewed rule"
        rows = self.inventory()
        rows["/etc/udev/rules.d"]["files"][C.files.RULE] = self.rule(data)
        installed = N.normalized_udev(rows, data, {True})
        del rows["/etc/udev/rules.d"]["files"][C.files.RULE]
        self.assertEqual(N.normalized_udev(rows, data, {False}), installed)
        rows["/run/udev/rules.d"]["files"]["10-other.rules"] = self.rule(b"other")
        self.assertNotEqual(N.normalized_udev(rows, data, {False}), installed)

    def test_udev_wrong_rule_or_lifecycle_refused(self):
        rows = self.inventory()
        with self.assertRaisesRegex(T.Refused, "udev_lifecycle"):
            N.normalized_udev(rows, b"rule", {True})
        rows["/run/udev/rules.d"]["files"][C.files.RULE] = self.rule(b"rule")
        with self.assertRaises(T.Refused):
            N.normalized_udev(rows, b"rule", {True, False})
        rows = self.inventory()
        rows["/etc/udev/rules.d"]["files"][C.files.RULE] = self.rule(b"foreign")
        with self.assertRaises(T.Refused):
            N.normalized_udev(rows, b"rule", {True})

    def test_route_and_client_references_are_refused(self):
        N.no_broker_reference((b"relayhost = example.invalid", b"smtp unix"))
        for marker in N.MARKERS:
            with self.assertRaisesRegex(T.Refused, "postfix_cutover_present"):
                N.no_broker_reference((b"argv=/usr/local/libexec/" + marker.upper(),))
        with self.assertRaises(T.Refused):
            N.no_broker_reference(("not bytes",))

    def backend(self):
        b = object.__new__(N.NativeBackend)
        b.adapter_guard = Mock()
        b.files, b.device, b.udev, b.systemctl = Mock(), Mock(), Mock(), Mock()
        b.adapters = {"device": b.device, "account": Mock(),
                      "policy": Mock(), "activation": Mock()}
        return b

    def test_device_requires_removed_rule_and_reload_before_dac(self):
        b = self.backend()
        b.files.stage_plan.return_value = {"before": "absent"}
        b.files.probe.return_value = "present"
        with self.assertRaisesRegex(T.Refused, "rule_still_present"):
            b.mutate("device", "rollback")
        b.device.mutate.assert_not_called()
        b.udev.assert_not_called()
        b.files.probe.return_value = "absent"
        b.device.stage_plan.return_value = {"after": "installed"}
        b.device.probe.return_value = "installed"
        events = []
        b.udev.side_effect = lambda args: events.append(tuple(args))
        b.device.mutate.side_effect = lambda direction: events.append(("device", direction))
        b.mutate("device", "rollback")
        self.assertEqual(events, [("control", "--reload-rules"),
                                  ("settle", "--timeout=30"), ("device", "rollback")])

    def test_unit_removal_reloads_systemd_and_no_forward_dispatch(self):
        b = self.backend()
        events = []
        b.files.mutate.side_effect = lambda *args: events.append(args)
        b.systemctl.side_effect = lambda tool, args: events.append(tuple(args))
        b.mutate("unit", "rollback")
        self.assertEqual(events, [("unit", "rollback"), ("daemon-reload",)])
        with self.assertRaisesRegex(T.Refused, "reverse_only"):
            b.mutate("activation", "install")
        b.adapters["activation"].mutate.assert_not_called()

    def test_native_entrypoint_rejects_wrong_confirmation(self):
        with patch.object(N.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(T.Refused, "explicit_root_guard_required"):
                N.execute_native(Mock(owner=0), "a" * 64, "b" * 64, T.ROLLBACK, Mock())


if __name__ == "__main__":
    unittest.main()
