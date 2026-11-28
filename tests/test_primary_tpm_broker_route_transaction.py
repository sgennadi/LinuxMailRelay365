"""Real temporary config writes, durable intent, interruption and exact restore."""
import copy
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_route_transaction as X


class Interrupted(BaseException):
    pass


class RouteTransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.config = self.root / "config"
        self.backup = self.root / "backup"
        self.config.mkdir(mode=0o700)
        self.backup.mkdir(mode=0o700)
        self.raw = (b"mydestination = localhost\n", X.route.OLD_PIPE +
                    b"local unix - n n - - local\n")
        self.candidate = X.route.compile_candidate(*self.raw)
        for name, data in zip(X.NAMES, self.raw):
            path = self.config / name
            path.write_bytes(data)
            path.chmod(0o640)
        self.fd = os.open(str(self.config), os.O_RDONLY | os.O_DIRECTORY)
        self.jfd = os.open(str(self.backup), os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.addCleanup(os.close, self.jfd)
        self.journal = X.tx.Journal(self.jfd, owner=os.getuid())
        expanded = dict(X.route.REQUIRED)
        limits = {k:expanded.pop(k) for k in list(expanded)
                  if k.startswith("m365xoauth2_destination_")}
        expanded.update((k, "") for k in X.route.MAPS)
        self.before = {"explicit": {"mydestination":"localhost"}, "expanded": expanded,
                       "limits": limits, "services": {X.route.PIPE_KEY: X.route.OLD_TOKENS}}
        self.after = copy.deepcopy(self.before)
        self.after["services"][X.route.PIPE_KEY] = X.route.NEW_TOKENS
        self.proof = {"identity": "a" * 64, "broker": "b" * 64,
                      "client": dict((k, "c" * 64) for k in X.route.launcher.MODULES)}
        self.review = X.route.approved_plan(self.raw, self.before, self.after,
                                         self.proof["identity"], self.proof["client"])
        self.guard, self.metadata_guard, self.restore_guard = Mock(), Mock(), Mock()
        self.runtime = Mock(side_effect=lambda: copy.deepcopy(self.proof))
        self.core = X.RouteTransaction(self.fd, self.journal, self.guard,
            self.metadata_guard, lambda: self.review, self.native, self.runtime,
            self.restore_guard, uid=os.getuid())

    def native(self):
        return self.after if (self.config / "master.cf").read_bytes() == self.candidate[1] else self.before

    def prepare(self):
        return self.core.prepare()

    def test_exact_apply_and_restore_never_replace_main(self):
        main = self.config / "main.cf"
        before = main.stat()
        with self.journal.exclusive():
            approved = self.prepare()
            self.assertEqual(self.core.apply(approved, X.APPLY), approved)
            self.assertEqual(self.core.phase(approved)["phase"], "installed")
            self.assertEqual((self.config / "master.cf").read_bytes(), self.candidate[1])
            self.assertEqual(self.core.apply(approved, X.APPLY), approved)
            self.assertEqual(self.core.restore(approved, X.RESTORE), approved)
            self.assertEqual(self.core.restore(approved, X.RESTORE), approved)
            self.assertEqual(self.core.phase(approved)["phase"], "restored")
            with self.assertRaises(X.Refused):
                self.core.apply(approved, X.APPLY)
        self.assertEqual((self.config / "master.cf").read_bytes(), self.raw[1])
        self.assertEqual((self.config / "master.cf").stat().st_mode & 0o777, 0o640)
        self.assertEqual(main.read_bytes(), self.raw[0])
        self.assertEqual(main.stat().st_ino, before.st_ino)
        self.assertEqual(main.stat().st_mtime_ns, before.st_mtime_ns)

    def test_interruption_after_write_reconciles_without_second_write(self):
        writer = X.T.atomic_write
        def interrupt(*args, **kwargs):
            writer(*args, **kwargs)
            raise Interrupted()
        with self.journal.exclusive():
            approved = self.prepare()
            with patch.object(X.T, "atomic_write", side_effect=interrupt):
                with self.assertRaises(Interrupted):
                    self.core.apply(approved, X.APPLY)
            self.assertEqual(self.core.phase(approved)["phase"], "apply_pending")
        with self.journal.exclusive(), patch.object(X.T, "atomic_write") as write:
            self.assertEqual(self.core.apply(approved, X.APPLY), approved)
            write.assert_not_called()
        with self.journal.exclusive():
            self.core.restore(approved, X.RESTORE)

    def test_restore_pending_apply_without_requiring_live_broker(self):
        with self.journal.exclusive():
            approved = self.prepare()
            with patch.object(X.T, "atomic_write", side_effect=Interrupted):
                with self.assertRaises(Interrupted):
                    self.core.apply(approved, X.APPLY)
            self.runtime.side_effect = X.Refused("broker_unavailable")
            with patch.object(X.T, "atomic_write") as write:
                self.core.restore(approved, X.RESTORE)
                write.assert_not_called()
            self.assertEqual(self.core.phase(approved)["phase"], "restored")

    def test_interrupted_restore_reconciles_exact_original(self):
        writer = X.T.atomic_write
        def interrupt(*args, **kwargs):
            writer(*args, **kwargs)
            raise Interrupted()
        with self.journal.exclusive():
            approved = self.prepare()
            self.core.apply(approved, X.APPLY)
            with patch.object(X.T, "atomic_write", side_effect=interrupt):
                with self.assertRaises(Interrupted):
                    self.core.restore(approved, X.RESTORE)
            self.assertEqual(self.core.phase(approved)["phase"], "restore_pending")
        with self.journal.exclusive(), patch.object(X.T, "atomic_write") as write:
            self.core.restore(approved, X.RESTORE)
            write.assert_not_called()

    def test_foreign_bytes_metadata_and_runtime_drift_are_refused(self):
        with self.journal.exclusive():
            approved = self.prepare()
            master = self.config / "master.cf"
            master.write_bytes(b"foreign\n")
            with self.assertRaisesRegex(X.Refused, "foreign_configuration"):
                self.core.apply(approved, X.APPLY)
            master.write_bytes(self.raw[1])
            master.chmod(0o600)
            with self.assertRaisesRegex(X.Refused, "metadata_changed"):
                self.core.apply(approved, X.APPLY)
            master.chmod(0o640)
            self.proof["broker"] = "d" * 64
            with self.assertRaisesRegex(X.Refused, "runtime_changed"):
                self.core.apply(approved, X.APPLY)
            self.assertIsNone(self.core.phase(approved))

    def test_requires_reviewed_approval_and_old_runtime_guard(self):
        with self.journal.exclusive():
            approved = self.prepare()
            with self.assertRaises(X.Refused):
                self.core.apply("0" * 64, X.APPLY)
            with self.assertRaises(X.Refused):
                self.core.apply(approved, "yes")
            self.core.apply(approved, X.APPLY)
            self.restore_guard.side_effect = X.Refused("old_runtime_unverified")
            with self.assertRaisesRegex(X.Refused, "old_runtime_unverified"):
                self.core.restore(approved, X.RESTORE)
            self.assertEqual((self.config / "master.cf").read_bytes(), self.candidate[1])

    def test_native_readback_mismatch_retains_pending_recovery(self):
        with self.journal.exclusive():
            approved = self.prepare()
            self.core.native = lambda: self.before
            with self.assertRaisesRegex(X.Refused, "native_readback_changed"):
                self.core.apply(approved, X.APPLY)
            self.assertEqual(self.core.phase(approved)["phase"], "apply_pending")
            self.core.native = self.native
            self.core.restore(approved, X.RESTORE)

    def test_guard_failure_and_tampered_backup_never_mutate(self):
        with self.journal.exclusive():
            approved = self.prepare()
            self.guard.side_effect = X.Refused("maintenance_required")
            with self.assertRaisesRegex(X.Refused, "maintenance_required"):
                self.core.apply(approved, X.APPLY)
            self.guard.side_effect = None
            (self.backup / X.REVIEW).write_bytes(b"{}")
            with self.assertRaisesRegex(X.Refused, "approval_or_review_changed"):
                self.core.apply(approved, X.APPLY)
            self.assertEqual((self.config / "master.cf").read_bytes(), self.raw[1])


if __name__ == "__main__":
    unittest.main()
