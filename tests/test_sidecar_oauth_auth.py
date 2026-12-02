"""Sidecar AUTH is isolated from primary config, and failure is never success."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sidecar_auth_test", str(ROOT / "linux/check-sidecar-oauth-auth.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class SidecarAuthTests(unittest.TestCase):
    def test_exact_observation_and_drift(self):
        state = {"target": "sidecar", "certificate_sha256": "a"*64, "runtime": "one"}
        args = ("a@example.org", "tenant", "app", "a"*64)
        auth = Mock()
        sample = Mock(return_value=state)
        self.assertEqual(S.observe(*args, S.CONFIRM, sample=sample, authenticate=auth),
                         S.A.digest(state))
        self.assertEqual(sample.call_count, 2)
        auth.assert_called_once_with(state)
        for samples in ([state, dict(state, runtime="two")],
                        [dict(state, target="primary")],
                        [dict(state, certificate_sha256="b"*64)]):
            with self.assertRaises(S.A.Refused):
                S.observe(*args, S.CONFIRM, sample=Mock(side_effect=samples), authenticate=Mock())
        never = Mock()
        with self.assertRaises(S.A.Refused):
            S.observe(*args, "wrong", sample=never, authenticate=Mock())
        never.assert_not_called()

    def test_fixed_no_mail_child_and_exact_success(self):
        state = {"uid": 1001, "gid": 1001, "groups": [1001]}
        child = Mock(return_value=Mock(returncode=0, stdout=S.A.SUCCESS, stderr=b""))
        with patch.object(S.A, "service_privilege_drop", return_value=lambda: None):
            S.run_auth(state, child)
            argv = child.call_args.args[0]
            self.assertEqual(argv[-3:], ["--smtp-auth-check", "--config",
                                        "/etc/linuxmailrelay365/sidecar-identity/app.json"])
            self.assertIn("linuxmailrelay365-sidecar-transport.py", argv[4])
            self.assertNotIn("--recipient", argv)
            self.assertEqual(child.call_args.kwargs["input"], b"")
            for bad in (Mock(returncode=1, stdout=S.A.SUCCESS, stderr=b""),
                        Mock(returncode=0, stdout=S.A.SUCCESS, stderr=b"warning"),
                        Mock(returncode=0, stdout=b"unexpected", stderr=b"")):
                with self.assertRaises(S.A.Refused):
                    S.run_auth(state, Mock(return_value=bad))


if __name__ == "__main__":
    unittest.main()
