"""Reboot review: actual durable journal, mocked native observations."""
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_reboot as B

C, T, D = B.C, B.T, B.D


class RebootReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        fd = os.open(temp.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.journal = T.Journal(fd, owner=os.getuid())
        self.old_boot = "12345678-1234-4234-8234-123456789abc"
        self.new_boot = "22345678-1234-4234-8234-123456789abc"
        self.pp = b"fixture compiled policy"
        sources = {"runtime/" + name: "a" * 64 for name in C.files.MODES["runtime"]}
        sources.update({"systemd/" + C.files.UNIT: "b" * 64,
                        "udev/" + C.files.RULE: "c" * 64,
                        "policy/" + C.policy.MODULE + ".te": "d" * 64,
                        "policy/" + C.policy.MODULE + ".fc": "e" * 64})
        account = C.account.Spec(812, 813, 815, 816, ())
        policy = C.policy.Spec((("100", "base", "pp", True, "a" * 64),),
            "system_u:object_r:bin_t:s0", C.policy.sha_bytes(self.pp), "f" * 64,
            sources["runtime/python3"])
        self.device = D.Spec(D.Evidence(self.old_boot, 12, 33, 253,
            "/sys/devices/platform/tpm/tpmrm/tpmrm0", "system_u:object_r:tpm_device_t:s0",
            0, 810, 0o600), 812, 813)
        activation = C.activation.Spec(sources["systemd/" + C.files.UNIT],
                                     policy.python_sha, 812, 813, 816)
        self.review = C.make_review({"boot": self.old_boot, "identity": "1" * 64,
                                      "sources": sources}, account, policy, self.device,
                                     activation, "9" * 32)
        stages = [{"name": name, "before": T.digest([name, False]),
                   "after": T.digest([name, True])} for name in T.STAGES]
        stages[T.STAGES.index("device")] = D.DeviceStage(self.device, Mock()).stage_plan()
        self.plan = {"preview": T.digest(self.review), "stages": stages}
        self.approved = T.digest(self.plan)
        self.before = {s["name"]: s["before"] for s in stages}
        self.after = {s["name"]: s["after"] for s in stages}
        self.values = dict(self.before)
        self.coordinator = Mock()
        self.coordinator.review = self.review
        self.coordinator.policy.spec = policy
        self.coordinator.device.spec = self.device
        self.coordinator.plan.return_value = self.plan
        def probe(name):
            if name == "device":
                self.fail("old boot-bound device probe must not be called")
            return self.values[name]
        self.coordinator.probe.side_effect = probe
        self.current = self.device.baseline._replace(
            boot=self.new_boot, fsdev=99, inode=77, rdev=254, gid=813, mode=0o660)
        self.guard = Mock()
        self.boot = Mock(return_value=self.new_boot)
        self.observe = Mock(side_effect=lambda: self.current)
        self.invocation = Mock(return_value="3" * 32)

    def installed(self):
        C.save_review(self.journal, self.review, self.pp)
        T.begin(self.journal, self.plan, self.approved, T.APPLY, lambda: None,
                self.values.__getitem__, transaction_id=self.review["id"])
        def mutate(name, direction):
            self.values[name] = self.after[name]
        T.resume_install(self.journal, self.approved, T.APPLY, lambda: None,
                         self.values.__getitem__, mutate)

    def assess(self):
        return B.assess(self.journal, self.approved, self.coordinator, self.guard,
                        self.boot, self.observe, self.invocation)

    def test_recreated_device_and_current_invocation_without_journal_write(self):
        with self.journal.exclusive():
            self.installed()
            state = self.journal.read()
            files = C.read_review(self.journal)
            result = self.assess()
            evidence = result["evidence"]
            self.assertEqual(evidence["state"], "installed_observed_after_reboot")
            self.assertEqual(evidence["current_boot"], self.new_boot)
            self.assertEqual(evidence["observed"]["device"]["inode"], 77)
            self.assertFalse(evidence["rollback_supported"])
            self.assertFalse(evidence["apply_supported"])
            self.assertFalse(evidence["cloud_delivery_verified"])
            self.assertEqual(T.digest(evidence), result["digest"])
            self.assertEqual(self.journal.read(), state)
            self.assertEqual(C.read_review(self.journal), files)
        self.coordinator.mutate.assert_not_called()
        self.coordinator.apply.assert_not_called()
        self.coordinator.rollback.assert_not_called()
        self.assertEqual(self.coordinator.probe.call_count, 2 * (len(T.STAGES) - 1))

    def test_same_boot_or_wrong_device_identity_refused(self):
        with self.journal.exclusive():
            self.installed()
            self.boot.return_value = self.old_boot
            with self.assertRaisesRegex(B.Refused, "new_boot_required"):
                self.assess()
            self.boot.return_value = self.new_boot
            original = self.current
            for changes in ({"boot": self.old_boot}, {"gid": 810}, {"mode": 0o600},
                            {"sysfs": "/sys/devices/other/tpmrm0"},
                            {"label": "other_u:object_r:tpm_device_t:s0"}):
                self.current = original._replace(**changes)
                with self.assertRaises(B.Refused):
                    self.assess()
            self.current = original
            self.assertFalse(self.assess()["evidence"]["rollback_supported"])

    def test_persistent_stage_drift_and_missing_ready_are_refused(self):
        with self.journal.exclusive():
            self.installed()
            self.values["runtime"] = self.before["runtime"]
            with self.assertRaisesRegex(B.Refused, "persistent_stage_changed"):
                self.assess()
            self.values["runtime"] = self.after["runtime"]
            self.values["activation"] = self.before["activation"]
            with self.assertRaisesRegex(B.Refused, "persistent_stage_changed"):
                self.assess()

    def test_changing_invocation_or_device_is_not_ready(self):
        with self.journal.exclusive():
            self.installed()
            self.invocation.side_effect = ["3" * 32, "4" * 32]
            with self.assertRaisesRegex(B.Refused, "observation_changed"):
                self.assess()
            self.invocation.side_effect = None
            self.observe.side_effect = [self.current, self.current._replace(inode=88)]
            with self.assertRaisesRegex(B.Refused, "observation_changed"):
                self.assess()

    def test_unfinished_or_wrong_approval_and_guard_refused(self):
        with self.journal.exclusive():
            C.save_review(self.journal, self.review, self.pp)
            T.begin(self.journal, self.plan, self.approved, T.APPLY, lambda: None,
                    self.values.__getitem__, transaction_id=self.review["id"])
            with self.assertRaisesRegex(B.Refused, "installed_review_unverified"):
                self.assess()
            T.resume_install(self.journal, self.approved, T.APPLY, lambda: None,
                self.values.__getitem__, lambda n, d: self.values.update({n: self.after[n]}))
            with self.assertRaisesRegex(B.Refused, "installed_review_unverified"):
                B.assess(self.journal, "0" * 64, self.coordinator, self.guard,
                         self.boot, self.observe, self.invocation)
            self.guard.side_effect = B.Refused("maintenance_required")
            with self.assertRaisesRegex(B.Refused, "maintenance_required"):
                self.assess()

    def test_native_reboot_review_never_calls_old_mutation_coordinator(self):
        # Keep the test explicit: old device plan itself remains boot-bound.
        stage = D.DeviceStage(self.device, Mock(), observe=lambda: self.current)
        with self.assertRaisesRegex(B.Refused, "foreign_or_partial"):
            stage.probe()


if __name__ == "__main__":
    unittest.main()
