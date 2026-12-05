"""Source contracts for explicit Sidecar wizard submission and trace-only recovery."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/"src/LinuxMailRelay365"

class SidecarWizardContracts(unittest.TestCase):
    def test_submission_is_reviewed_locked_and_exact(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        main=(SRC/"MainForm.cs").read_text(encoding="utf-8")
        send=ui.split("send.Click+=",1)[1].split("trace.Click+=",1)[0]
        self.assertIn("OpenSidecarMailboxDeliveryAsync, false",main)
        self.assertLess(send.index("await Preview(request)"),send.index("ConfirmDestructive("))
        self.assertLess(send.index("ConfirmDestructive("),send.index("LockTrace(request,reviewed.PlanSha)"))
        self.assertLess(send.index("LockTrace(request,reviewed.PlanSha)"),send.index('Remote("submit"'))
        for guard in ("approval!=reviewed","current!=request","autoTrace.Checked!=includeCloud","controlled.Checked"):
            self.assertIn(guard,send)
        remote=ui.split("async Task<SidecarDeliveryReceipt> Remote(",1)[1].split("async Task Execute",1)[0]
        self.assertIn("lockedRequest!=request",remote)
        self.assertIn("BuildSidecarMailboxDeliveryProbe",remote)
        self.assertNotIn("BuildPrimaryMailboxDeliveryProbe",remote)
        self.assertIn("RequireSameArchiveConnection(endpoint)",ui)

    def test_trace_resume_and_exchange_are_read_only(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        refresh=ui.split("async Task Refresh(",1)[1].split("async Task Preview",1)[0]
        self.assertLess(refresh.index('Remote("trace"'),refresh.index("ExchangeTracePayload"))
        self.assertIn("CheckCloudTenant(request.Tenant)",refresh)
        self.assertIn("RunRecordedExchangeTraceAsync(request.Tenant",refresh)
        self.assertNotIn('Remote("submit"',refresh)
        resume=ui.split("resume.Click+=",1)[1].split("foreach(var field",1)[0]
        self.assertIn("MatchesIdentity(request)",resume)
        self.assertIn("LockTrace(request,null)",resume)
        self.assertNotIn('Remote("submit"',resume)
        self.assertIn("trace.Enabled=cloud.Enabled=!busy && valid && traceOnly",ui)
        self.assertIn("Local trace unavailable; prior observations retained.",refresh)

    def test_receipt_is_sidecar_specific_and_requires_matching_ledger(self):
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        for marker in ('"certificate_sha256"', 'requestSha==request.RequestSha()',
                       'smtp==journal','local.RequestSha==request.RequestSha()',
                       '"smtp_queue_id"', '"inbox_verified"', '"automatic_retry"'):
            self.assertIn(marker,model)
        self.assertIn("SidecarMailboxDeliveryClient.SelfTest",(SRC/"Program.cs").read_text(encoding="utf-8"))

if __name__=="__main__":
    unittest.main()
