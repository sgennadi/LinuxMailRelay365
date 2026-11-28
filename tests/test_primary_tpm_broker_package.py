"""Test actual package assembly and independent verification, no host writes."""
import importlib.util
import contextlib
import io
import sys
from unittest.mock import patch
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("builder",str(ROOT/"linux/build-primary-tpm-broker-package.py"))
B=importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
V=B.V


class CandidatePackageTests(unittest.TestCase):
    def unpack(self, archive, target):
        # Only use the trusted test-built archive; never extract arbitrary tar paths.
        target.mkdir(mode=0o755)
        target.chmod(0o755)
        with tarfile.open(str(archive),"r:gz") as tar:
            for member in tar:
                self.assertTrue(member.isdir() or member.isfile())
                self.assertFalse(member.name.startswith("/") or ".." in member.name.split("/"))
                self.assertEqual((member.uid,member.gid,member.mtime),(0,0,0))
                path=target/member.name
                if member.isdir():
                    path.mkdir(mode=0o755)
                    path.chmod(0o755)
                else:
                    path.write_bytes(tar.extractfile(member).read())
                    path.chmod(0o644)

    def verify(self,target,expected):
        fd=os.open(str(target),V.DIR_FLAGS)
        try:
            return V.verify(fd,expected,os.getuid(),os.getgid())
        finally:
            os.close(fd)

    def test_reproducible_real_checkout_package_and_verification(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            a,b=root/"a",root/"b"
            expected=B.build(ROOT/"linux",a)
            self.assertEqual(B.build(ROOT/"linux",b),expected)
            name="primary-tpm-broker-candidate.tar.gz"
            self.assertEqual((a/name).read_bytes(),(b/name).read_bytes())
            target=root/"unpacked"
            self.unpack(a/name,target)
            result=self.verify(target,expected)
            self.assertEqual(result["files"],len(V.FILES))
            self.assertFalse(result["production_ready"])
            self.assertFalse(result["publisher_verified"])
            self.assertFalse(result["changes_applied"])
            self.assertEqual(result["manifest_sha256"],expected)
            self.assertIn("manage-primary-tpm-broker-candidate.py",V.FILES)
            self.assertFalse(any("rocky_vm" in name for name in V.FILES))

    def test_tampered_payload_extra_file_wrong_digest_symlink_and_writable_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            output=root/"build"
            expected=B.build(ROOT/"linux",output)
            target=root/"unpacked"
            self.unpack(output/"primary-tpm-broker-candidate.tar.gz",target)
            with self.assertRaisesRegex(ValueError,"manifest_digest"):
                self.verify(target,"0"*64)
            with self.assertRaisesRegex(ValueError,"external_digest_required"):
                self.verify(target,"")
            extra=target/"unexpected.py"
            extra.write_text("unexpected")
            with self.assertRaisesRegex(ValueError,"extra_or_missing"):
                self.verify(target,expected)
            extra.unlink()
            file=target/"manage-primary-tpm-broker-candidate.py"
            data=file.read_bytes()
            file.write_bytes(data+b"\n# changed")
            with self.assertRaisesRegex(ValueError,"payload_digest"):
                self.verify(target,expected)
            file.write_bytes(data)
            file.chmod(0o666)
            with self.assertRaisesRegex(ValueError,"package_file"):
                self.verify(target,expected)
            file.unlink()
            file.symlink_to(ROOT/"linux/verify-primary-tpm-broker-package.py")
            with self.assertRaises(OSError):
                self.verify(target,expected)

    def test_independent_command_nonce_is_bound_and_optional(self):
        import json
        @contextlib.contextmanager
        def fake_root():
            yield 42
        expected="b"*64
        fixed={"schema":1,"state":"candidate_package_verified","manifest_sha256":expected,
               "files":39,"production_ready":False,"publisher_verified":False,"changes_applied":False}
        with patch.object(V,"trusted_root",side_effect=fake_root), patch.object(V,"verify",return_value=fixed.copy()) as verify:
            for nonce in (None,"a"*64):
                args=["verify","--expected-manifest-sha",expected]
                if nonce is not None:args+=["--nonce",nonce]
                output=io.StringIO()
                with patch.object(sys,"argv",args),contextlib.redirect_stdout(output):
                    self.assertEqual(V.main(),0)
                receipt=json.loads(output.getvalue())
                if nonce is None:self.assertNotIn("nonce",receipt)
                else:self.assertEqual(receipt["nonce"],nonce)
            verify.reset_mock()
            with patch.object(sys,"argv",["verify","--expected-manifest-sha",expected,"--nonce","invalid"]),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(V.main(),1)
            verify.assert_not_called()


if __name__=="__main__":
    unittest.main()
