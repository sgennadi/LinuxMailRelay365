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
            0, 816, 0o600), 812, 813)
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


    def rollback_preview(self, authorize=None, observe=None):
        from m365_tpm_broker_reboot_rollback import preview
        return preview(self.journal, self.approved,
                       self.assess if observe is None else observe,
                       (lambda current, target: "7" * 64) if authorize is None else authorize)

    def test_new_boot_rollback_preview_rebases_only_device(self):
        with self.journal.exclusive():
            self.installed()
            before = self.journal.read()
            files = C.read_review(self.journal)
            authority = Mock(return_value="7" * 64)
            result = self.rollback_preview(authority)
            proposal = result["proposal"]
            binding = proposal["binding"]
            self.assertEqual(result["digest"], T.digest(proposal))
            self.assertEqual(binding["install_state"], T.digest(before))
            self.assertEqual(binding["install_approval"], self.approved)
            self.assertEqual(binding["current_device"], self.current._asdict())
            target = self.current._replace(gid=self.device.baseline.gid,
                                           mode=self.device.baseline.mode)
            self.assertEqual(binding["target_device"], target._asdict())
            self.assertEqual(binding["current_boot"], self.new_boot)
            self.assertEqual(binding["target_review"], "7" * 64)
            self.assertEqual(proposal["rollback_order"], list(reversed(T.STAGES)))
            self.assertEqual(proposal["plan"]["preview"], T.digest(binding))
            for old, new in zip(self.plan["stages"], proposal["plan"]["stages"]):
                if old["name"] == "device":
                    self.assertNotEqual(old, new)
                    self.assertEqual(new, D.DeviceStage(D.Spec(target, 812, 813),
                                                        Mock()).stage_plan())
                else:
                    self.assertEqual(old, new)
            self.assertNotEqual(T.digest(proposal["plan"]), self.approved)
            self.assertFalse(proposal["rollback_supported"])
            self.assertFalse(proposal["native_target_verifier_implemented"])
            self.assertFalse(proposal["physical_tpm_verified"])
            self.assertEqual(authority.call_count, 2)
            authority.assert_called_with(self.current, target)
            self.assertEqual(self.journal.read(), before)
            self.assertEqual(C.read_review(self.journal), files)
        self.coordinator.mutate.assert_not_called()
        self.coordinator.apply.assert_not_called()
        self.coordinator.rollback.assert_not_called()

    def test_reboot_rollback_preview_refuses_missing_or_changing_target_review(self):
        with self.journal.exclusive():
            self.installed()
            before = self.journal.read()
            with self.assertRaisesRegex(B.Refused, "target_review_required"):
                self.rollback_preview(Mock(return_value=None))
            with self.assertRaisesRegex(B.Refused, "review_changed"):
                self.rollback_preview(Mock(side_effect=["7" * 64, "8" * 64]))
            self.assertEqual(self.journal.read(), before)

    def test_reboot_rollback_preview_refuses_changed_invocation_or_recreated_node(self):
        with self.journal.exclusive():
            self.installed()
            first = self.assess()
            self.invocation.return_value = "4" * 32
            second = self.assess()
            with self.assertRaisesRegex(B.Refused, "review_changed"):
                self.rollback_preview(observe=Mock(side_effect=[first, second]))
            self.invocation.return_value = "3" * 32
            self.current = self.current._replace(inode=999)
            second = self.assess()
            with self.assertRaisesRegex(B.Refused, "review_changed"):
                self.rollback_preview(observe=Mock(side_effect=[first, second]))

    def test_reboot_rollback_preview_refuses_forged_or_other_install_receipt(self):
        with self.journal.exclusive():
            self.installed()
            receipt = self.assess()
            receipt["evidence"]["install_approval"] = "8" * 64
            receipt["digest"] = T.digest(receipt["evidence"])
            with self.assertRaisesRegex(B.Refused, "receipt_unverified"):
                self.rollback_preview(observe=Mock(return_value=receipt))
            receipt = self.assess()
            receipt["evidence"]["observed"]["persistent_stages"]["runtime"] = "0" * 64
            receipt["digest"] = T.digest(receipt["evidence"])
            with self.assertRaisesRegex(B.Refused, "persistent_stage_mismatch"):
                self.rollback_preview(observe=Mock(return_value=receipt))

    def test_reboot_rollback_preview_refuses_same_boot_and_drift(self):
        with self.journal.exclusive():
            self.installed()
            self.boot.return_value = self.old_boot
            with self.assertRaisesRegex(B.Refused, "new_boot_required"):
                self.rollback_preview()
            self.boot.return_value = self.new_boot
            self.values["policy"] = self.before["policy"]
            with self.assertRaisesRegex(B.Refused, "persistent_stage_changed"):
                self.rollback_preview()


    def recovery_report(self):
        # Simulate the already independently reviewed native target evidence.
        report = self.rollback_preview()
        proposal = report["proposal"]
        proposal["native_target_verifier_implemented"] = True
        proposal["udev_rule_semantics_verified"] = False
        proposal["future_device_dac_verified"] = False
        return {"proposal": proposal, "digest": T.digest(proposal)}

    def test_recovery_journal_separate_durable_reverse_only(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            original = self.journal.read()
            review = C.read_review(self.journal)
            report = self.recovery_report()
            result = J.prepare(self.journal, self.approved, report["digest"],
                               J.PREPARE, self.recovery_report, self.boot)
            self.assertEqual(result["state"], "rollback_prepared")
            self.assertFalse(result["rollback_supported"])
            self.assertFalse(result["changes_applied"])
            self.assertNotEqual(result["plan"], self.approved)
            with J.open_recovery(self.journal, self.approved, report["digest"], self.boot) as r:
                saved, state = r.read()
                self.assertEqual(saved, report)
                self.assertEqual(state["phase"], "rollback")
                self.assertEqual(state["completed"], len(T.STAGES))
                self.assertEqual(state["revision"], 0)
                self.assertIsNone(state["pending"])
                with self.assertRaises(T.Refused):
                    T.resume_install(r.child, state["approval"], T.APPLY,
                                     Mock(), Mock(), Mock())
            # Repeated prepare is idempotent before any execution.
            self.assertEqual(J.prepare(self.journal, self.approved, report["digest"],
                                       J.PREPARE, self.recovery_report, self.boot), result)
            self.assertEqual(self.journal.read(), original)
            self.assertEqual(C.read_review(self.journal), review)
        self.coordinator.mutate.assert_not_called()
        self.coordinator.rollback.assert_not_called()

    def test_recovery_journal_requires_explicit_distinct_approval(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report = self.recovery_report()
            with self.assertRaisesRegex(T.Refused, "prepare_not_confirmed"):
                J.prepare(self.journal, self.approved, report["digest"],
                          T.ROLLBACK, self.recovery_report, self.boot)
            with self.assertRaisesRegex(T.Refused, "proposal_approval_required"):
                J.prepare(self.journal, self.approved, self.approved,
                          J.PREPARE, self.recovery_report, self.boot)
            with self.assertRaisesRegex(T.Refused, "proposal_unverified"):
                J.prepare(self.journal, self.approved, "f" * 64,
                          J.PREPARE, self.recovery_report, self.boot)
            self.assertFalse(C.files.exists(self.journal.fd, J.DIRECTORY))

    def test_recovery_journal_rejects_changed_plan_and_reboot(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report = self.recovery_report()
            forged = C.plain(report)
            forged["proposal"]["plan"]["stages"][0]["before"] = "f" * 64
            forged["digest"] = T.digest(forged["proposal"])
            with self.assertRaisesRegex(T.Refused, "plan_mismatch"):
                J.prepare(self.journal, self.approved, forged["digest"], J.PREPARE,
                          Mock(return_value=forged), self.boot)
            J.prepare(self.journal, self.approved, report["digest"], J.PREPARE,
                      self.recovery_report, self.boot)
            self.boot.return_value = "32345678-1234-4234-8234-123456789abc"
            with J.open_recovery(self.journal, self.approved, report["digest"], self.boot) as r:
                with self.assertRaisesRegex(T.Refused, "boot_mismatch"):
                    r.read()

    def test_recovery_journal_refuses_symlink_and_unexpected_artifact(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report = self.recovery_report()
            os.symlink("/tmp", J.DIRECTORY, dir_fd=self.journal.fd)
            with self.assertRaises(OSError):
                J.prepare(self.journal, self.approved, report["digest"], J.PREPARE,
                          self.recovery_report, self.boot)
            os.unlink(J.DIRECTORY, dir_fd=self.journal.fd)
            os.mkdir(J.DIRECTORY, 0o700, dir_fd=self.journal.fd)
            fd = os.open(J.DIRECTORY, C.files.DIR_FLAGS, dir_fd=self.journal.fd)
            try:
                C.files.write_regular(fd, ".proposal-orphan", b"orphan",
                                      os.getuid(), os.getegid(), 0o600)
            finally:
                os.close(fd)
            with self.assertRaisesRegex(T.Refused, "unexpected_artifact"):
                J.prepare(self.journal, self.approved, report["digest"], J.PREPARE,
                          self.recovery_report, self.boot)

    def test_recovery_journal_resume_after_proposal_before_cursor(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report = self.recovery_report()
            with J.open_recovery(self.journal, self.approved, report["digest"],
                                 self.boot, create=True) as r:
                C.files.write_regular(r.child.fd, J.PROPOSAL, T.canonical(report),
                                      os.getuid(), os.getegid(), 0o600)
                os.fsync(r.child.fd)
                self.assertEqual(r.read(), (report, None))
            result = J.prepare(self.journal, self.approved, report["digest"], J.PREPARE,
                               self.recovery_report, self.boot)
            self.assertEqual(result["completed"], len(T.STAGES))
            self.assertFalse(result["changes_applied"])

    def test_recovery_journal_refuses_changed_fresh_proposal(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            first = self.recovery_report()
            self.invocation.return_value = "4" * 32
            second = self.recovery_report()
            with self.assertRaisesRegex(T.Refused, "fresh_proposal_changed"):
                J.prepare(self.journal, self.approved, first["digest"], J.PREPARE,
                          Mock(side_effect=[first, second]), self.boot)
            with J.open_recovery(self.journal, self.approved, first["digest"], self.boot) as r:
                self.assertEqual(r.read(), (None, None))


    def executor_fixture(self):
        import m365_tpm_broker_recovery_journal as J
        report = self.recovery_report()
        J.prepare(self.journal, self.approved, report["digest"], J.PREPARE,
                  self.recovery_report, self.boot)
        plan = report["proposal"]["plan"]
        values = {s["name"]: s["after"] for s in plan["stages"]}
        before = {s["name"]: s["before"] for s in plan["stages"]}
        backend = Mock()
        backend.probe.side_effect = values.__getitem__
        backend.mutate.side_effect = lambda name, direction: values.update({name: before[name]})
        return report, backend, values, before

    def execute_recovery(self, report, backend, fresh=None, confirmation=None):
        import m365_tpm_broker_recovery_executor as E
        return E.execute(self.journal, self.approved, report["digest"],
                         E.EXECUTE if confirmation is None else confirmation,
                         self.boot, self.recovery_report if fresh is None else fresh, backend)

    def test_recovery_executor_reverses_all_stages_and_preserves_history(self):
        with self.journal.exclusive():
            self.installed()
            original = self.journal.read()
            review = C.read_review(self.journal)
            report, backend, values, before = self.executor_fixture()
            result = self.execute_recovery(report, backend)
            self.assertEqual(result["state"], "rollback_verified_current_boot")
            self.assertTrue(result["progressed"])
            self.assertFalse(result["production_ready"])
            self.assertEqual(values, before)
            self.assertEqual([call[0] for call in backend.mutate.call_args_list],
                             [(name, "rollback") for name in reversed(T.STAGES)])
            backend.mutate.reset_mock()
            again = self.execute_recovery(report, backend, fresh=Mock(side_effect=AssertionError))
            self.assertFalse(again["progressed"])
            backend.mutate.assert_not_called()
            self.assertEqual(self.journal.read(), original)
            self.assertEqual(C.read_review(self.journal), review)

    def test_recovery_executor_requires_fresh_proposal_and_confirmation(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report, backend, values, before = self.executor_fixture()
            with self.assertRaisesRegex(T.Refused, "not_confirmed"):
                self.execute_recovery(report, backend, confirmation=T.ROLLBACK)
            self.invocation.return_value = "4" * 32
            with self.assertRaisesRegex(T.Refused, "proposal_changed"):
                self.execute_recovery(report, backend)
            backend.mutate.assert_not_called()
            with J.open_recovery(self.journal, self.approved, report["digest"], self.boot) as r:
                self.assertEqual(r.read()[1]["revision"], 0)

    def test_recovery_executor_reconciles_interruption_after_native_change(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report, backend, values, before = self.executor_fixture()
            def crash(name, direction):
                values[name] = before[name]
                raise RuntimeError("simulated interruption")
            backend.mutate.side_effect = crash
            with self.assertRaisesRegex(RuntimeError, "interruption"):
                self.execute_recovery(report, backend)
            with J.open_recovery(self.journal, self.approved, report["digest"], self.boot) as r:
                state = r.read()[1]
                self.assertEqual(state["pending"], {"name": "activation", "direction": "rollback"})
                self.assertEqual(state["completed"], len(T.STAGES))
            backend.mutate.reset_mock()
            backend.mutate.side_effect = lambda name, direction: values.update({name: before[name]})
            result = self.execute_recovery(report, backend, fresh=Mock(side_effect=AssertionError))
            self.assertEqual(result["completed"], 0)
            self.assertEqual([call[0] for call in backend.mutate.call_args_list],
                             [(name, "rollback") for name in reversed(T.STAGES[:-1])])
            self.assertEqual(values, before)

    def test_recovery_executor_first_intent_without_change_needs_fresh_review(self):
        with self.journal.exclusive():
            self.installed()
            report, backend, values, before = self.executor_fixture()
            backend.mutate.side_effect = RuntimeError("interrupted before mutation")
            with self.assertRaises(RuntimeError):
                self.execute_recovery(report, backend)
            backend.mutate.reset_mock()
            self.invocation.return_value = "4" * 32
            with self.assertRaisesRegex(T.Refused, "proposal_changed"):
                self.execute_recovery(report, backend)
            backend.mutate.assert_not_called()

    def test_recovery_executor_partial_stage_and_new_boot_fail_closed(self):
        with self.journal.exclusive():
            self.installed()
            report, backend, values, before = self.executor_fixture()
            values["device"] = "f" * 64
            with self.assertRaisesRegex(T.Refused, "partial_or_foreign"):
                self.execute_recovery(report, backend)
            backend.mutate.assert_not_called()
            self.boot.return_value = "32345678-1234-4234-8234-123456789abc"
            with self.assertRaisesRegex(T.Refused, "boot_mismatch"):
                self.execute_recovery(report, backend)
            backend.mutate.assert_not_called()

    def test_recovery_executor_lost_maintenance_guard_preserves_intent(self):
        import m365_tpm_broker_recovery_journal as J
        with self.journal.exclusive():
            self.installed()
            report, backend, values, before = self.executor_fixture()
            def guard(proposal, cursor, stage, direction):
                if stage == "activation":
                    raise T.Refused("maintenance_lost")
            backend.guard.side_effect = guard
            with self.assertRaisesRegex(T.Refused, "maintenance_lost"):
                self.execute_recovery(report, backend)
            backend.mutate.assert_not_called()
            with J.open_recovery(self.journal, self.approved, report["digest"], self.boot) as r:
                self.assertEqual(r.read()[1]["pending"],
                                 {"name": "activation", "direction": "rollback"})

    def test_recovery_cursor_refuses_skipped_stage_and_forward_cursor(self):
        import m365_tpm_broker_recovery_journal as J
        import m365_tpm_broker_recovery_executor as E
        with self.journal.exclusive():
            self.installed()
            report, backend, values, before = self.executor_fixture()
            with J.open_recovery(self.journal, self.approved, report["digest"], self.boot) as r:
                cursor = E.Cursor(r, report)
                state = cursor.read()
                for value in (dict(state, revision=1, completed=5),
                              dict(state, revision=1, phase="install")):
                    with self.assertRaises(T.Refused):
                        cursor.save(state, value)
                self.assertEqual(cursor.read(), state)


    def test_native_recovery_rebases_only_temporary_device_and_boot(self):
        import m365_tpm_broker_recovery_backend as N
        with self.journal.exclusive():
            self.installed()
            historical = C.plain(self.review)
            report = self.recovery_report()
            p = report["proposal"]
            rebased = N.rebase_review(self.review, p)
            self.assertEqual(rebased["boot"], self.new_boot)
            self.assertEqual(rebased["device"]["baseline"], p["binding"]["target_device"])
            self.assertEqual(self.review, historical)
            for key in historical:
                if key not in ("boot", "device"):
                    self.assertEqual(rebased[key], historical[key])
            _, _, spec, _ = C.decode_review(rebased)
            self.assertEqual(D.DeviceStage(spec, Mock()).stage_plan(),
                             p["plan"]["stages"][T.STAGES.index("device")])
            changed = C.plain(p)
            changed["binding"]["target_device"]["inode"] += 1
            with self.assertRaises(T.Refused):
                N.rebase_review(self.review, changed)
            changed = C.plain(p)
            changed["plan"]["stages"][T.STAGES.index("device")]["before"] = "f" * 64
            with self.assertRaises(T.Refused):
                N.rebase_review(self.review, changed)

    def test_native_recovery_device_guard_tracks_reverse_cursor(self):
        import m365_tpm_broker_recovery_backend as N
        with self.journal.exclusive():
            self.installed()
            report, mock, values, before = self.executor_fixture()
            p = report["proposal"]
            current = D.Evidence(**p["binding"]["current_device"])
            target = D.Evidence(**p["binding"]["target_device"])
            state = {"schema": 1, "id": p["binding"]["id"], "plan": p["plan"],
                     "approval": T.digest(p["plan"]), "phase": "rollback",
                     "completed": len(T.STAGES), "pending": None, "revision": 0}
            N.verify_device(p, state, current)
            with self.assertRaises(T.Refused):
                N.verify_device(p, state, target)
            index = T.STAGES.index("device")
            pending = dict(state, completed=index + 1, pending={
                "name": "device", "direction": "rollback"})
            N.verify_device(p, pending, current)
            N.verify_device(p, pending, target)
            for actual in (current._replace(inode=current.inode + 1),
                           current._replace(gid=999), current._replace(boot=self.old_boot)):
                with self.assertRaises(T.Refused):
                    N.verify_device(p, pending, actual)
            done = dict(state, completed=index)
            N.verify_device(p, done, target)
            with self.assertRaises(T.Refused):
                N.verify_device(p, done, current)

    def test_native_recovery_dispatch_reuses_all_seven_reverse_stages(self):
        import m365_tpm_broker_recovery_backend as N
        with self.journal.exclusive():
            self.installed()
            original = self.journal.read()
            report, coordinator, values, before = self.executor_fixture()
            p = report["proposal"]
            coordinator.plan.return_value = {"preview": "e" * 64,
                                               "stages": p["plan"]["stages"]}
            lifecycle = Mock()
            backend = N.Backend(p, coordinator, lifecycle)
            with self.assertRaises(T.Refused):
                backend.mutate("device", "install")
            with self.assertRaises(T.Refused):
                backend.mutate("device", "rollback")
            coordinator.mutate.assert_not_called()
            result = self.execute_recovery(report, backend)
            self.assertEqual(result["state"], "rollback_verified_current_boot")
            self.assertEqual(values, before)
            self.assertEqual([call[0] for call in coordinator.mutate.call_args_list],
                             [(name, "rollback") for name in reversed(T.STAGES)])
            self.assertEqual(self.journal.read(), original)
            self.assertFalse(result["production_ready"])
            self.assertGreater(lifecycle.call_count, len(T.STAGES))

    def test_native_recovery_guard_refuses_drift_and_wrong_intent(self):
        import m365_tpm_broker_recovery_backend as N
        with self.journal.exclusive():
            self.installed()
            report, coordinator, values, before = self.executor_fixture()
            p = report["proposal"]
            coordinator.plan.return_value = p["plan"]
            lifecycle = Mock()
            backend = N.Backend(p, coordinator, lifecycle)
            state = {"schema": 1, "id": p["binding"]["id"], "plan": p["plan"],
                     "approval": T.digest(p["plan"]), "phase": "rollback",
                     "completed": len(T.STAGES), "pending": {
                         "name": "activation", "direction": "rollback"}, "revision": 1}
            backend.guard(p, state, "activation", "rollback")
            with self.assertRaises(T.Refused):
                backend.mutate("device", "rollback")
            coordinator.mutate.assert_not_called()
            self.assertIsNone(backend.state)
            backend.guard(p, state, "activation", "rollback")
            lifecycle.side_effect = T.Refused("maintenance_lost")
            with self.assertRaisesRegex(T.Refused, "maintenance_lost"):
                backend.mutate("activation", "rollback")
            coordinator.mutate.assert_not_called()
            self.assertIsNone(backend.state)
            changed = C.plain(p["plan"])
            changed["stages"][0]["before"] = "f" * 64
            coordinator.plan.return_value = changed
            with self.assertRaises(T.Refused):
                N.Backend(p, coordinator, lifecycle)


if __name__ == "__main__":
    unittest.main()
