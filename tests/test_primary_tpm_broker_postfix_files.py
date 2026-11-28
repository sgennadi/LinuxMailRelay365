"""Native temporary-directory file operations, mocked host labels/guard."""
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_postfix_files as C


class ClientFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.fd = os.open(str(self.root), C.F.DIR_FLAGS)
        self.addCleanup(os.close, self.fd)
        self.payloads = {name: ("# fixture " + name + "\n").encode("ascii")
                         for name in C.L.MODULES}
        self.hashes = C.payload_hashes(self.payloads)
        self.guard, self.parent_check = Mock(), Mock()
        self.labels, self.normalize = Mock(), Mock()
        self.client = C.ClientFiles(self.fd, self.payloads, self.hashes, "a" * 32,
            self.guard, self.parent_check, self.labels, self.normalize,
            os.getuid(), os.getgid())
        self.target = self.root / C.TARGET

    def test_install_and_exact_removal(self):
        plan = self.client.stage_plan()
        self.assertEqual(self.client.probe(), plan["before"])
        self.client.mutate("install")
        self.assertEqual(self.client.probe(), plan["after"])
        self.normalize.assert_called_once_with()
        self.assertEqual(set(p.name for p in self.target.iterdir()), set(C.L.MODULES))
        for name, raw in self.payloads.items():
            self.assertEqual((self.target / name).read_bytes(), raw)
            self.assertEqual((self.target / name).stat().st_mode & 0o777, 0o644)
        self.client.mutate("rollback")
        self.assertEqual(self.client.probe(), plan["before"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_refuse_unknown_existing_directory_or_links(self):
        self.target.mkdir()
        (self.target / "foreign").write_bytes(b"keep")
        with self.assertRaises(C.Refused):
            self.client.mutate("install")
        self.assertEqual((self.target / "foreign").read_bytes(), b"keep")
        (self.target / "foreign").unlink()
        self.target.rmdir()
        self.target.symlink_to(self.root)
        with self.assertRaises((C.Refused, OSError)):
            self.client.mutate("install")
        self.assertTrue(self.target.is_symlink())

    def test_changed_hash_or_extra_file_never_removed(self):
        self.client.mutate("install")
        path = self.target / "launcher.py"
        path.write_bytes(b"foreign")
        with self.assertRaisesRegex(C.Refused, "hash_changed"):
            self.client.mutate("rollback")
        self.assertEqual(path.read_bytes(), b"foreign")
        path.write_bytes(self.payloads["launcher.py"])
        extra = self.target / "__pycache__"
        extra.mkdir()
        with self.assertRaisesRegex(C.Refused, "runtime_inventory"):
            self.client.mutate("rollback")
        self.assertTrue(extra.is_dir())

    def test_guard_prevents_install_or_removal_while_route_in_use(self):
        self.guard.side_effect = C.Refused("maintenance_required")
        with self.assertRaises(C.Refused):
            self.client.mutate("install")
        self.assertEqual(list(self.root.iterdir()), [])
        self.guard.side_effect = None
        self.client.mutate("install")
        self.guard.side_effect = C.Refused("old_route_not_restored")
        with self.assertRaisesRegex(C.Refused, "old_route_not_restored"):
            self.client.mutate("rollback")
        self.assertTrue(self.target.is_dir())

    def test_label_failure_leaves_partial_state_not_success(self):
        self.normalize.side_effect = C.Refused("label_failure")
        with self.assertRaisesRegex(C.Refused, "label_failure"):
            self.client.mutate("install")
        self.labels.side_effect = C.Refused("label_changed")
        with self.assertRaisesRegex(C.Refused, "label_changed"):
            self.client.probe()
        self.assertTrue(self.target.is_dir())

    def test_exclusive_publish_never_overwrites_collision(self):
        original = C.F.rename_exclusive
        def collide(fd, old, new):
            self.target.mkdir()
            (self.target / "foreign").write_bytes(b"keep")
            original(fd, old, new)
        with patch.object(C.F, "rename_exclusive", side_effect=collide):
            with self.assertRaises(OSError):
                self.client.mutate("install")
        self.assertEqual((self.target / "foreign").read_bytes(), b"keep")
        with self.assertRaisesRegex(C.Refused, "partial_stage_requires_review"):
            self.client.probe()

    def test_exact_hash_inventory_required(self):
        bad = dict(self.hashes)
        del bad["launcher.py"]
        with self.assertRaises(C.Refused):
            C.validate_hashes(bad)
        bad = dict(self.hashes, **{"launcher.py": "b" * 64})
        with self.assertRaises(C.Refused):
            C.ClientFiles(self.fd, self.payloads, bad, "a" * 32,
                self.guard, self.parent_check, self.labels, self.normalize,
                os.getuid(), os.getgid())

    def test_native_normalization_targets_only_exact_fixed_paths(self):
        expected = C.label_paths()
        with patch.object(C.P, "enforcing"), \
             patch.object(C, "expected_label", return_value="system_u:object_r:bin_t:s0") as label, \
             patch.object(C.P, "run_native") as run, patch.object(C, "check_native_labels") as verify:
            C.normalize_native_labels()
            self.assertEqual([call[0][0] for call in label.call_args_list], list(expected))
            self.assertEqual([call[0] for call in run.call_args_list],
                [("restorecon", ["-F", str(path)]) for path in expected])
            verify.assert_called_once_with()
        self.assertNotIn(C.L.NATIVE_PYTHON, expected)


if __name__ == "__main__":
    unittest.main()
