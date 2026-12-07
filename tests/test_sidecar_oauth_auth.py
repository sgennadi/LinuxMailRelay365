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

    def test_optional_diagnostics_require_stable_runtime_even_on_failure(self):
        state={"target":"sidecar","certificate_sha256":"a"*64,"runtime":"one"}
        args=("a@example.org","tenant","app","a"*64,S.CONFIRM)
        auth=Mock(side_effect=S.A.AuthDiagnosticFailure("private detail","entra_token_rejected"))
        sample=Mock(return_value=state)
        result=S.observe(*args,sample=sample,authenticate=auth,diagnostic=True)
        self.assertEqual(result,(S.A.digest(state),"entra_token_rejected"))
        self.assertNotIn("private detail",repr(result))
        self.assertEqual(sample.call_count,2)
        auth.assert_called_once_with(state)
        with self.assertRaises(S.A.Refused):
            S.observe(*args,sample=sample,authenticate=auth)
        with self.assertRaises(S.A.Refused):
            S.observe(*args,sample=Mock(side_effect=[state,dict(state,runtime="two")]),
                      authenticate=auth,diagnostic=True)

    def test_managed_tpm_scope_rejects_primary_and_unmanaged_providers(self):
        root = S.ROOT
        identity = {"tenant_id": "11111111-1111-1111-1111-111111111111",
                    "client_id": "22222222-2222-2222-2222-222222222222",
                    "mailbox": "a@example.org",
                    "certificate": str(root / "hardware-app.crt"),
                    "signer": {"type": "openssl-provider", "provider": "tpm2",
                               "key_ref": "handle:0x81010001",
                               "provider_config": str(root / "tpm2.cnf")}}
        config = S.A.T.PROVIDER_TEMPLATE.encode("ascii")
        public = {"public_key_sha256": "b"*64, "device": [1, 2, 3, 0, 998, 0o20660],
                  "readpublic": ["trusted"]}
        def read(path, *args, **kwargs):
            self.assertIn(str(path), (str(root / "tpm2.cnf"), str(root / "hardware-app.crt")))
            return config if str(path).endswith("tpm2.cnf") else b"certificate"
        with patch.object(S.E, "secure_read", side_effect=read), \
             patch.object(S.E, "der_from_pem", return_value=b"der"), \
             patch.object(S.A, "tpm_public_evidence", return_value=public) as check:
            result = S.A.managed_tpm_snapshot(identity, 998, target="sidecar")
            self.assertEqual(result["hardware"]["key_ref"], "handle:0x81010001")
            self.assertNotIn("key_sha256", result)
            check.assert_called_once_with("0x81010001", identity["certificate"])
            with self.assertRaises(S.A.Refused):
                S.A.managed_tpm_snapshot(identity, 998)
            for change in ({"provider": "pkcs11"},
                           {"provider_config": "/etc/postfix/m365-oauth/tpm2.cnf"},
                           {"key_ref": str(root / "tpm2-app.key")}):
                bad = dict(identity, signer=dict(identity["signer"], **change))
                with self.assertRaises(S.A.Refused):
                    S.A.managed_tpm_snapshot(bad, 998, target="sidecar")
            with self.assertRaises(S.A.Refused):
                S.A.managed_tpm_snapshot(dict(identity, private_key="/tmp/pem"), 998, target="sidecar")
            self.assertEqual(check.call_count, 1)

    def test_sidecar_tpm_snapshot_requires_service_device_access_and_no_pem_fallback(self):
        tenant, client = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
        mail, cert_sha = "a@example.org", "a"*64
        raw = b"active managed hardware fixture"
        identity = {"signer": {"provider": "tpm2"}}
        public = {"identity_sha": S.E.digest(raw), "tenant": tenant, "client": client,
                  "mailbox": mail, "certificate_sha": cert_sha}
        credentials = {"certificate_sha256": cert_sha, "certificate_file_sha256": "b"*64,
                       "hardware": {"device": [1, 2, 3, 0, 998, 0o20660], "provider": "tpm2"}}
        with patch.object(S.os, "geteuid", return_value=0), \
             patch.object(S.os, "getgrouplist", return_value=[998]), \
             patch.object(S.pwd, "getpwnam", return_value=Mock(pw_name="m365mailer", pw_uid=998, pw_gid=998)), \
             patch.object(S.grp, "getgrnam", return_value=Mock(gr_gid=998)), \
             patch.object(S.E, "trusted_directory"), \
             patch.object(S.E, "read_identity", return_value=(raw, identity)), \
             patch.object(S.E, "active_inventory", return_value=public), \
             patch.object(S.E, "secure_read", return_value=b"matching source"), \
             patch.object(S.A, "reject_import_artifacts"), \
             patch.object(S.A, "system_executable", return_value=["trusted"]), \
             patch.object(S.A.C, "verify_pair", side_effect=AssertionError("no PEM fallback")), \
             patch.object(S.A, "managed_tpm_snapshot", return_value=credentials) as managed, \
             patch.object(S.A, "check_service_tpm_access") as access:
            state = S.snapshot(mail, tenant, client, cert_sha)
            self.assertEqual(state["target"], "sidecar")
            self.assertEqual(state["version"], 2)
            self.assertNotIn("key_sha256", state)
            self.assertEqual(managed.call_count, 2)
            managed.assert_called_with(identity, 998, target="sidecar")
            access.assert_called_once_with(998, 998, [998], credentials["hardware"]["device"])
            access.side_effect = S.A.Refused("device blocked")
            with self.assertRaises(S.A.Refused):
                S.snapshot(mail, tenant, client, cert_sha)
            access.side_effect = None
            managed.side_effect = [credentials, dict(credentials, certificate_file_sha256="c"*64)]
            with self.assertRaises(S.A.Refused):
                S.snapshot(mail, tenant, client, cert_sha)

    def test_fixed_no_mail_child_and_exact_success(self):
        state = {"uid": 1001, "gid": 1001, "groups": [1001]}
        child = Mock(return_value=Mock(returncode=0, stdout=S.A.SUCCESS, stderr=b""))
        with patch.object(S.A, "service_privilege_drop", return_value=lambda: None):
            S.run_auth(state, child)
            argv = child.call_args[0][0]
            self.assertEqual(argv[-3:], ["--smtp-auth-check", "--config",
                                        "/etc/linuxmailrelay365/sidecar-identity/app.json"])
            self.assertIn("linuxmailrelay365-sidecar-transport.py", argv[4])
            self.assertNotIn("--recipient", argv)
            self.assertEqual(child.call_args[1]["input"], b"")
            for bad in (Mock(returncode=1, stdout=S.A.SUCCESS, stderr=b""),
                        Mock(returncode=0, stdout=S.A.SUCCESS, stderr=b"warning"),
                        Mock(returncode=0, stdout=b"unexpected", stderr=b"")):
                with self.assertRaises(S.A.Refused):
                    S.run_auth(state, Mock(return_value=bad))


if __name__ == "__main__":
    unittest.main()
