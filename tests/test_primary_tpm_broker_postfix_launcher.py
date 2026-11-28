"""Explicit isolated client launcher tests; no Postfix/TPM/network mutation."""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_postfix_launcher as L
import m365_tpm_broker_postfix as adapter


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = pathlib.Path(self.temp.name)
        self.folder.chmod(0o755)
        self.owner = os.getuid()
        self.group = self.folder.stat().st_gid
        for name in L.MODULES:
            path = self.folder / name
            path.write_bytes(b"# fixture\n")
            path.chmod(0o644)
        self.fd = os.open(str(self.folder), L.DIRECTORY_FLAGS)
        self.addCleanup(os.close, self.fd)

    def verify(self):
        L.verify_inventory(self.fd, self.owner, self.group)

    def test_exact_source_only_inventory(self):
        self.verify()
        (self.folder / "__pycache__").mkdir()
        with self.assertRaisesRegex(L.LaunchError, "inventory"):
            self.verify()
        (self.folder / "__pycache__").rmdir()
        (self.folder / "launcher.py").unlink()
        with self.assertRaisesRegex(L.LaunchError, "inventory"):
            self.verify()

    def test_refuses_symlink_hardlink_modes_and_oversize(self):
        path = self.folder / "launcher.py"
        path.chmod(0o666)
        with self.assertRaisesRegex(L.LaunchError, "file_unsafe"):
            self.verify()
        path.chmod(0o644)
        link = self.folder / "m365_tpm_broker_service.py"
        link.unlink()
        link.symlink_to(path)
        with self.assertRaisesRegex(L.LaunchError, "file_unsafe"):
            self.verify()
        link.unlink()
        os.link(str(path), str(link))
        with self.assertRaisesRegex(L.LaunchError, "file_unsafe"):
            self.verify()
        link.unlink()
        link.write_bytes(b"x" * (L.MAX_MODULE + 1))
        link.chmod(0o644)
        with self.assertRaisesRegex(L.LaunchError, "file_unsafe"):
            self.verify()

    def test_wrong_directory_permissions_refused(self):
        self.folder.chmod(0o775)
        with self.assertRaisesRegex(L.LaunchError, "directory_unsafe"):
            self.verify()

    def test_only_delivery_and_local_diagnostics(self):
        for args in (["--recipient", "test@example.invalid"],
                     ["--config-check"], ["--signing-check"]):
            self.assertEqual(L.validate_arguments(args), args)
        for args in ([], ["--token-check"], ["--smtp-auth-check"], ["--acceptance-test"],
                     ["--recipient", "test@example.invalid", "--config", "/tmp/key"],
                     ["--recipient", "-test@example.invalid"], ["--recipient", "no-at"],
                     ["--recipient", "x@example.invalid\n"], ["--config-check", "--signing-check"]):
            with self.assertRaisesRegex(L.LaunchError, "arguments"):
                L.validate_arguments(args)

    def test_fails_closed_before_import_and_no_secret_diagnostic(self):
        with patch.object(L, "verify_runtime", side_effect=L.LaunchError("secret fixture")), \
             patch.object(adapter, "run") as run, \
             contextlib.redirect_stderr(io.StringIO()) as out:
            self.assertEqual(L.main(["--signing-check"]), 75)
        run.assert_not_called()
        self.assertEqual(out.getvalue(), "4.3.0 Primary TPM broker launcher unavailable\n")

    def test_only_explicit_verified_adapter_is_invoked(self):
        with patch.object(L, "verify_runtime") as check, \
             patch.object(L.sys, "path", list(sys.path)), \
             patch.object(adapter, "run", return_value=75) as run:
            self.assertEqual(L.main(["--recipient", "test@example.invalid"]), 75)
        check.assert_called_once_with()
        run.assert_called_once_with(["--recipient", "test@example.invalid"])

    def test_refuses_unisolated_or_root_before_path_checks(self):
        for isolated, no_bytecode, uid in ((False, True, 812), (True, False, 812),
                                          (True, True, 0)):
            with patch.object(L.sys, "flags", Mock(isolated=isolated)), \
                 patch.object(L.sys, "dont_write_bytecode", no_bytecode), \
                 patch.object(L.os, "geteuid", return_value=uid), \
                 patch.object(L.os, "getegid", return_value=813), \
                 patch.object(L.os, "readlink") as readlink:
                with self.assertRaisesRegex(L.LaunchError, "isolated_nonroot_required"):
                    L.verify_runtime()
                readlink.assert_not_called()


if __name__ == "__main__":
    unittest.main()
