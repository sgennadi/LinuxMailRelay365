"""No-mail primary running AUTH diagnostic contracts."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("primary_running_auth_test", ROOT / "linux/probe-primary-mailbox-delivery.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class PrimaryRunningAuthTests(unittest.TestCase):
    def setUp(self):
        self.req = {"mailbox":"relay@example.org","tenant_id":"11111111-1111-1111-1111-111111111111",
                    "client_id":"22222222-2222-2222-2222-222222222222",
                    "nonce":"b"*64,"backup_sha256":"a"*64}
        self.state = {"version":1,"identity":"fixture"}
        self.info = {"mailbox":self.req["mailbox"],"runtime_sha256":M.A.digest(self.state)}
        self.verify = Mock()
        self.phase = Mock(return_value="after")
        self.context = Mock(return_value=(self.info,self.verify,self.phase,None))
        self.snapshot = Mock(return_value=self.state)
        self.auth = Mock()

    def check(self, confirmation=M.RUNNING_AUTH_CONFIRM):
        with patch.object(M.P,"reserve") as reserve, patch.object(M,"submit") as submit:
            try:
                return M.check_running_auth(self.req,3,4,5,confirmation,
                                            self.context,self.snapshot,self.auth)
            finally:
                reserve.assert_not_called()
                submit.assert_not_called()

    def test_exact_route_and_single_auth(self):
        result=self.check()
        self.assertEqual(result["status"],"running_auth_observed")
        self.assertTrue(result["route_verified"])
        self.assertEqual(result["runtime_sha256"],self.info["runtime_sha256"])
        for flag in ("mail_sent","changes_applied","automatic_retry"):
            self.assertFalse(result[flag])
        self.context.assert_called_once_with("a"*64,3,4,5)
        self.auth.assert_called_once_with(self.state)
        self.assertGreaterEqual(self.verify.call_count,3)

    def test_refusal_preserves_only_reverified_configuration(self):
        self.auth.side_effect=RuntimeError("private-provider-detail")
        result=self.check()
        self.assertEqual(result["smtp_auth"],"unverified")
        self.assertEqual(result["diagnostic"],"auth_unverified")
        self.assertTrue(result["route_verified"])
        self.assertNotIn("private-provider-detail",repr(result))
        self.auth.assert_called_once()

    def test_allowlisted_diagnosis_only_after_route_revalidation(self):
        self.auth.side_effect=M.A.AuthDiagnosticFailure("private detail","exchange_auth_rejected")
        result=self.check()
        self.assertEqual(result["diagnostic"],"exchange_auth_rejected")
        self.assertNotIn("private detail",repr(result))
        self.snapshot.side_effect=[self.state,self.state,{"version":2}]
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_approval_or_runtime_never_reaches_auth(self):
        with self.assertRaises(ValueError):
            self.check("wrong")
        self.context.assert_not_called()
        self.snapshot.return_value={"version":1,"identity":"changed"}
        with self.assertRaises(ValueError):
            self.check()
        self.auth.assert_not_called()

    def test_drift_before_and_after_auth(self):
        self.snapshot.side_effect=[self.state,{"version":1}]
        with self.assertRaises(ValueError):
            self.check()
        self.auth.assert_not_called()
        self.snapshot.side_effect=[self.state,self.state,{"version":1}]
        with self.assertRaises(ValueError):
            self.check()
        self.auth.assert_called_once()

    def test_enforcing_uses_existing_pem_only_snapshot(self):
        self.context.return_value=(self.info,self.verify,self.phase,object())
        with patch.object(M.C,"enforcing_pem_snapshot",return_value=self.state) as enforcing, \
             patch.object(M.A,"installed_snapshot") as ordinary:
            result=M.check_running_auth(self.req,3,4,5,M.RUNNING_AUTH_CONFIRM,
                                        context=self.context,authenticate=self.auth)
        self.assertTrue(result["route_verified"])
        self.assertGreaterEqual(enforcing.call_count,3)
        ordinary.assert_not_called()

    def test_wizard_independent_of_delivery_request(self):
        src=ROOT/"src/LinuxMailRelay365"
        ui=(src/"MainForm.PrimaryMailboxDelivery.cs").read_text(encoding="utf-8")
        model=(src/"PrimaryMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        assets=(src/"EmbeddedAssets.cs").read_text(encoding="utf-8")
        block=ui.split("async Task RunNoMailChecks()",1)[1].split("allChecks.Click+=",1)[0]
        self.assertIn("await DetectRecoveryAsync()",block)
        self.assertLess(block.index("ConfirmDestructive("),block.index("BuildPrimaryRunningAuthCheck"))
        self.assertIn("PrimaryRunningAuthResult.Parse",block)
        self.assertNotIn("TryRequest(",block)
        self.assertNotIn("LockTrace(",block)
        self.assertNotIn('Remote("submit"',block)
        self.assertIn("Live Postfix pipe, recipients and inbox delivery are not verified",block)
        self.assertIn("PrimaryRunningAuthResult.SelfTest()",model)
        self.assertIn("check-running-auth --confirm=",assets)


if __name__=="__main__":
    unittest.main()
