"""Read-only broker status contract; no real service calls."""
import importlib.util
import os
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
        result = S.collect("a" * 64, run, lambda *args: "present", lambda: "enforcing",
                           lambda: S.inventory_result())
        self.assertEqual(result["version"], 2)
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

    def test_read_only_recovery_inventory_and_wrong_boot(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            old_boot = "12345678-1234-4234-8234-123456789abc"
            current = "22345678-1234-4234-8234-123456789abc"
            third = "32345678-1234-4234-8234-123456789abc"
            def write(path, value=None):
                path.write_bytes(b"" if value is None else S.canonical(value))
                path.chmod(0o600)
            review = {"id": "a" * 32, "boot": old_boot}
            plan = {"preview": S.digest(review), "stages": [
                {"name": n, "before": "b" * 64, "after": "c" * 64} for n in S.STAGES]}
            original = {"schema": 1, "id": review["id"], "plan": plan,
                        "approval": S.digest(plan), "phase": "installed",
                        "completed": 7, "pending": None, "revision": 15}
            write(root / "transaction.lock")
            write(root / "transaction.json", original)
            write(root / "review.json", review)
            fd = os.open(folder, S.DIR_FLAGS)
            try:
                def inspect(boot):
                    return S.read_inventory(fd, boot, os.getuid(), os.getgid())
                self.assertEqual(inspect(current)["recovery"], "not_recorded")
                child = root / "reboot-rollback"
                child.mkdir(mode=0o700)
                write(child / "transaction.lock")
                binding = {"id": original["id"], "install_approval": original["approval"],
                           "install_state": S.digest(original), "install_review": S.digest(review),
                           "previous_boot": old_boot, "current_boot": current}
                new_plan = dict(plan, preview=S.digest(binding))
                proposal = {"binding": binding, "plan": new_plan}
                report = {"proposal": proposal, "digest": S.digest(proposal)}
                write(child / "proposal.json", report)
                self.assertEqual(inspect(current)["recovery"], "proposal_only")
                reverse = dict(original, plan=new_plan, approval=S.digest(new_plan),
                               phase="rollback", revision=0)
                write(child / "transaction.json", reverse)
                self.assertEqual(inspect(current)["recovery"], "recorded_prepared")
                self.assertEqual(inspect(third)["recovery"], "different_boot_review_required")
                reverse.update(completed=0, phase="rolled_back", revision=15)
                write(child / "transaction.json", reverse)
                self.assertEqual(inspect(third)["recovery"], "recorded_complete")
                self.assertEqual(inspect(third)["remaining"], 0)
                self.assertEqual((root / "transaction.json").read_bytes(), S.canonical(original))
                (child / "transaction.json").unlink()
                (child / "transaction.json").symlink_to(root / "transaction.json")
                with self.assertRaises(OSError):
                    inspect(current)
            finally:
                os.close(fd)

    def test_inventory_never_creates_missing_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            fd = os.open(folder, S.DIR_FLAGS)
            try:
                with self.assertRaises(FileNotFoundError):
                    S.read_inventory(fd, "12345678-1234-4234-8234-123456789abc",
                                     os.getuid(), os.getgid())
                self.assertEqual(os.listdir(folder), [])
            finally:
                os.close(fd)

    def test_prepared_install_inventory_verifies_binding_without_creating_state(self):
        import hashlib
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            current = "12345678-1234-4234-8234-123456789abc"
            other = "22345678-1234-4234-8234-123456789abc"
            package = b"fixture policy"
            sha = hashlib.sha256(package).hexdigest()
            review = {"id":"a"*32,"boot":current,"policy":{"package_sha":sha}}
            binding = {"schema":1,"maintenance":"b"*64,"approval":"c"*64,
                       "review":S.digest(review),"policy":sha}
            def write(name,raw):
                path = root / name
                path.write_bytes(raw)
                path.chmod(0o600)
            write("transaction.lock",b"")
            write("review.json",S.canonical(review))
            write("reviewed-policy.pp",package)
            write("maintenance.json",S.canonical(binding))
            fd = os.open(folder,S.DIR_FLAGS)
            try:
                def inspect(boot):
                    return S.read_inventory(fd,boot,os.getuid(),os.getgid())
                self.assertEqual(inspect(current),S.inventory_result("prepared","same_boot","not_recorded"))
                self.assertEqual(inspect(other)["boot_relation"],"different_boot")
                self.assertFalse((root / "transaction.json").exists())
                write("reviewed-policy.pp",b"changed")
                with self.assertRaisesRegex(ValueError,"prepared_binding"):
                    inspect(current)
                write("reviewed-policy.pp",package)
                write("unexpected",b"fixture")
                with self.assertRaisesRegex(ValueError,"prepared_artifacts"):
                    inspect(current)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
