"""Combined cutover, real temporary client files, route writer and journals."""
import copy
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_cutover as C

R = C.route_tx
F = C.client_files


class Interrupted(BaseException):
    pass


class CutoverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = pathlib.Path(self.temp.name)
        self.config, journal, parent = (root / n for n in ("config", "journal", "client"))
        for directory in (self.config, journal, parent):
            directory.mkdir(mode=0o700)
        def opened(path):
            fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, fd)
            return fd
        self.journal = C.tx.Journal(opened(journal), owner=os.getuid())
        self.raw = (b"mydestination = localhost\n", R.route.OLD_PIPE +
                    b"local unix - n n - - local\n")
        self.candidate = R.route.compile_candidate(*self.raw)
        for name, data in zip(R.NAMES, self.raw):
            path = self.config / name
            path.write_bytes(data)
            path.chmod(0o640)
        payloads = {name: ("# fixture " + name + "\n").encode("ascii") for name in F.L.MODULES}
        self.client_path = parent / F.TARGET
        self.events = []
        def client_guard(stage, direction):
            self.events.append((stage, direction))
            if direction == "rollback":
                self.assertEqual((self.config / "master.cf").read_bytes(), self.raw[1])
        self.client = F.ClientFiles(opened(parent), payloads, F.payload_hashes(payloads),
            "a" * 32, client_guard, Mock(), Mock(), Mock(), os.getuid(), os.getgid())
        expanded = dict(R.route.REQUIRED)
        limits = {k: expanded.pop(k) for k in list(expanded)
                  if k.startswith("m365xoauth2_destination_")}
        expanded.update((k, "") for k in R.route.MAPS)
        self.before = {"explicit": {"mydestination": "localhost"}, "expanded": expanded,
                       "limits": limits, "services": {R.route.PIPE_KEY: R.route.OLD_TOKENS}}
        self.after = copy.deepcopy(self.before)
        self.after["services"][R.route.PIPE_KEY] = R.route.NEW_TOKENS
        self.proof = {"identity": "b" * 64, "broker": "c" * 64}
        self.review = R.route.approved_plan(self.raw, self.before, self.after,
                                           self.proof["identity"], self.client.hashes)
        self.guard, self.old = Mock(), Mock()
        self.broker = Mock(side_effect=lambda: dict(self.proof))
        self.core = C.Cutover(opened(self.config), self.journal, self.client, self.guard,
            Mock(), lambda: self.review, self.native, self.broker, self.old, uid=os.getuid())

    def native(self):
        return self.after if (self.config / "master.cf").read_bytes() == self.candidate[1] else self.before

    def test_review_apply_restore_and_idempotency(self):
        main = self.config / "main.cf"
        inode = main.stat().st_ino
        with self.journal.exclusive():
            approval = self.core.prepare()
            self.assertFalse(self.client_path.exists())
            self.assertEqual(self.events, [])
            self.assertEqual(self.core.apply(approval, C.APPLY)["phase"], "installed")
            self.assertEqual(self.core.apply(approval, C.APPLY)["phase"], "installed")
            self.assertTrue(self.client_path.is_dir())
            self.assertEqual((self.config / "master.cf").read_bytes(), self.candidate[1])
            self.broker.side_effect = C.Refused("broker_down")
            self.assertEqual(self.core.restore(approval, C.RESTORE)["phase"], "restored")
            self.assertEqual(self.core.restore(approval, C.RESTORE)["phase"], "restored")
        self.assertFalse(self.client_path.exists())
        self.assertEqual((self.config / "master.cf").read_bytes(), self.raw[1])
        self.assertEqual(main.stat().st_ino, inode)

    def test_crash_after_client_publication_reuses_exact_client(self):
        original = self.client.mutate
        def interrupt(direction):
            original(direction)
            raise Interrupted()
        with self.journal.exclusive():
            approval = self.core.prepare()
            with patch.object(self.client, "mutate", side_effect=interrupt):
                with self.assertRaises(Interrupted):
                    self.core.apply(approval, C.APPLY)
            self.assertEqual(self.core.phase(approval)["phase"], "install_pending")
            self.assertEqual((self.config / "master.cf").read_bytes(), self.raw[1])
        with self.journal.exclusive(), patch.object(self.client, "mutate") as mutate:
            self.assertEqual(self.core.apply(approval, C.APPLY)["phase"], "installed")
            mutate.assert_not_called()

    def test_interrupted_route_apply_restores_before_removing_client(self):
        original = R.T.atomic_write
        def interrupt(*args, **kwargs):
            original(*args, **kwargs)
            raise Interrupted()
        with self.journal.exclusive():
            approval = self.core.prepare()
            with patch.object(R.T, "atomic_write", side_effect=interrupt):
                with self.assertRaises(Interrupted):
                    self.core.apply(approval, C.APPLY)
            self.assertEqual(self.core.phase(approval)["phase"], "client_installed")
            self.assertTrue(self.client_path.exists())
            self.broker.side_effect = C.Refused("broker_down")
            self.assertEqual(self.core.restore(approval, C.RESTORE)["phase"], "restored")
        self.assertFalse(self.client_path.exists())

    def test_restore_after_client_remove_crash_does_not_remove_twice(self):
        original = self.client.mutate
        def interrupt(direction):
            original(direction)
            raise Interrupted()
        with self.journal.exclusive():
            approval = self.core.prepare()
            self.core.apply(approval, C.APPLY)
            with patch.object(self.client, "mutate", side_effect=interrupt):
                with self.assertRaises(Interrupted):
                    self.core.restore(approval, C.RESTORE)
            self.assertEqual(self.core.phase(approval)["phase"], "rollback_pending")
        with self.journal.exclusive(), patch.object(self.client, "mutate") as mutate:
            self.assertEqual(self.core.restore(approval, C.RESTORE)["phase"], "restored")
            mutate.assert_not_called()

    def test_old_runtime_failure_never_removes_client(self):
        with self.journal.exclusive():
            approval = self.core.prepare()
            self.core.apply(approval, C.APPLY)
            self.old.side_effect = C.Refused("old_runtime_unverified")
            with self.assertRaisesRegex(C.Refused, "old_runtime_unverified"):
                self.core.restore(approval, C.RESTORE)
            self.assertTrue(self.client_path.exists())
            self.assertEqual((self.config / "master.cf").read_bytes(), self.candidate[1])

    def test_review_binding_and_broker_drift_prevent_mutations(self):
        with self.journal.exclusive():
            approval = self.core.prepare()
            with self.assertRaises(C.Refused):
                self.core.apply("0" * 64, C.APPLY)
            self.proof["broker"] = "d" * 64
            with self.assertRaisesRegex(C.Refused, "broker_changed"):
                self.core.apply(approval, C.APPLY)
            self.assertEqual(self.events, [])
            self.assertFalse(self.client_path.exists())

    def test_unjournaled_client_and_foreign_route_refused(self):
        with self.journal.exclusive():
            approval = self.core.prepare()
            self.client.mutate("install")
            with self.assertRaisesRegex(C.Refused, "unjournaled_client"):
                self.core.apply(approval, C.APPLY)
            self.client.mutate("rollback")
            (self.config / "master.cf").write_bytes(b"foreign\n")
            with self.assertRaisesRegex(C.Refused, "foreign_configuration"):
                self.core.apply(approval, C.APPLY)
            self.assertFalse(self.client_path.exists())

    def test_partial_client_install_refused_without_route_write(self):
        self.client.normalize_labels.side_effect = C.Refused("partial_label")
        with self.journal.exclusive():
            approval = self.core.prepare()
            with self.assertRaisesRegex(C.Refused, "partial_label"):
                self.core.apply(approval, C.APPLY)
            self.client.verify_labels.side_effect = C.Refused("partial_label")
            with self.assertRaisesRegex(C.Refused, "partial_label"):
                self.core.restore(approval, C.RESTORE)
            self.assertEqual((self.config / "master.cf").read_bytes(), self.raw[1])
            self.assertTrue(self.client_path.exists())


if __name__ == "__main__":
    unittest.main()
