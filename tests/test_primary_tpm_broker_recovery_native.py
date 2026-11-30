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


    def interrupted_guard_fixture(self, count, pending=None, revision=0):
        from contextlib import ExitStack
        from types import SimpleNamespace
        backend = object.__new__(N.InterruptedNativeBackend)
        cursor = self.cursor(count, pending)
        cursor["revision"] = revision
        backend.cursor = cursor
        backend.plan = cursor["plan"]
        backend.target = N.D.Evidence("22222222-2222-4222-8222-222222222222",
            12, 33, 253, "/sys/devices/platform/tpm/tpmrm/tpmrm0",
            "system_u:object_r:tpm_device_t:s0", 0, 816, 0o600)
        installed = backend.target._replace(gid=813, mode=0o660)
        backend.device = SimpleNamespace(before=backend.target, after=installed)
        backend.current = installed if count > T.STAGES.index("device") else backend.target
        backend.binding = {"current_boot": backend.target.boot, "identity_sha256": "1"*64}
        backend.account_spec = Mock()
        backend.inspector = Mock()
        backend.inspector.platform.return_value = backend.target.boot
        backend.primary = Mock()
        backend.history_check = Mock(return_value=cursor)
        backend.anchors, backend.exclusive = Mock(), Mock()
        backend.rule_bytes = b"reviewed rule"
        inventory = self.inventory()
        group = {"name": "m365mailer", "gid": 816}
        running = count == len(T.STAGES)
        status = {"InvocationID": "2"*32} if running else {}
        backend.target_review = {"activation_invocation": status.get("InvocationID"),
            "target_group_sha256": T.digest(group), "normalized_udev_sha256": "3"*64,
            "udev_inventory_sha256": T.digest(inventory)}
        stack = ExitStack()
        self.addCleanup(stack.close)
        def replace(obj, name, **kwargs):
            return stack.enter_context(patch.object(obj, name, **kwargs))
        identity = replace(C.identity, "read_primary_snapshot")
        identity.return_value.approval_digest.return_value = backend.binding["identity_sha256"]
        route = replace(N, "verify_route_free")
        device = replace(N.D, "observe_native", return_value=backend.current)
        show = replace(N.A, "show", return_value=status)
        active = replace(N.A, "active", return_value=running)
        inactive = replace(N.A, "inactive", return_value=not running)
        idle = replace(C.account, "ensure_idle")
        groups = replace(N, "normalized_group", return_value=group)
        rules = replace(N.V, "udev_inventory", return_value=inventory)
        normalized = replace(N, "normalized_udev", return_value="3"*64)
        return SimpleNamespace(b=backend, device=device, installed=installed,
            show=show, active=active, inactive=inactive, idle=idle, groups=groups,
            rules=rules, normalized=normalized, route=route, identity=identity)

    def test_interrupted_native_early_prefix_uses_baseline_as_before(self):
        x = self.interrupted_guard_fixture(2)
        self.assertEqual(x.b.current, x.b.target)
        x.b.adapter_guard(None, None)
        x.groups.assert_called_once_with(x.b.account_spec, x.b.target, {True})
        x.normalized.assert_called_once_with(x.rules.return_value, x.b.rule_bytes, {False})
        x.idle.assert_called_once_with(x.b.account_spec)
        x.device.return_value = x.installed
        with self.assertRaisesRegex(T.Refused, "device_lifecycle"):
            x.b.adapter_guard(None, None)

    def test_interrupted_native_device_pending_permits_reviewed_inverse_only(self):
        x = self.interrupted_guard_fixture(4, {"name": "device", "direction": "rollback"}, 1)
        x.b.adapter_guard("device", "rollback")
        x.device.return_value = x.b.target
        x.b.adapter_guard("device", "rollback")
        with self.assertRaisesRegex(T.Refused, "intent_required"):
            x.b.adapter_guard("device", "install")
        with self.assertRaisesRegex(T.Refused, "intent_required"):
            x.b.adapter_guard("account", "rollback")
        x.device.return_value = x.b.target._replace(inode=999)
        with self.assertRaisesRegex(T.Refused, "device_lifecycle"):
            x.b.adapter_guard("device", "rollback")

    def test_interrupted_native_rejects_changed_invocation_and_target_evidence(self):
        x = self.interrupted_guard_fixture(len(T.STAGES))
        x.b.adapter_guard(None, None)
        x.show.return_value = {"InvocationID": "4"*32}
        with self.assertRaisesRegex(T.Refused, "invocation_changed"):
            x.b.adapter_guard(None, None)
        x.show.return_value = {"InvocationID": "2"*32}
        x.groups.return_value = {"name": "foreign", "gid": 816}
        with self.assertRaisesRegex(T.Refused, "target_evidence_changed"):
            x.b.adapter_guard(None, None)
        x.groups.return_value = {"name": "m365mailer", "gid": 816}
        x.normalized.return_value = "4"*64
        with self.assertRaisesRegex(T.Refused, "target_evidence_changed"):
            x.b.adapter_guard(None, None)

    def test_interrupted_native_rejects_changed_initial_inventory_and_history(self):
        x = self.interrupted_guard_fixture(2)
        x.rules.return_value = {"foreign": {}}
        with self.assertRaisesRegex(T.Refused, "initial_observation_changed"):
            x.b.adapter_guard(None, None)
        x.rules.return_value = self.inventory()
        x.b.history_check.return_value = dict(x.b.cursor, revision=2)
        with self.assertRaisesRegex(T.Refused, "identity_or_boot_changed"):
            x.b.adapter_guard(None, None)
        x.b.history_check.return_value = x.b.cursor
        x.b.anchors.side_effect = T.Refused("package_anchor_lost")
        with self.assertRaisesRegex(T.Refused, "package_anchor_lost"):
            x.b.adapter_guard(None, None)

    def test_interrupted_native_requires_explicit_confirmation_before_io(self):
        import m365_tpm_broker_maintenance as M
        from types import SimpleNamespace
        original = Mock(owner=0)
        child = Mock(owner=0)
        anchors = Mock()
        with patch.object(N.os, "geteuid", return_value=0), \
             patch.object(N.os, "getegid", return_value=0):
            with self.assertRaisesRegex(T.Refused, "explicit_root_guard_required"):
                N.execute_interrupted_native(original, SimpleNamespace(child=child),
                    "1"*64, "2"*64, T.ROLLBACK, M.CONFIRM,
                    "EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS",
                    anchors, Mock())
        original.check.assert_not_called()
        child.check.assert_not_called()
        anchors.assert_not_called()


if __name__ == "__main__":
    unittest.main()
