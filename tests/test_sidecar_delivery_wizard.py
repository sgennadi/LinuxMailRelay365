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

    def test_tls_credentials_are_ephemeral_and_never_in_trace(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        assets=(SRC/"EmbeddedAssets.cs").read_text(encoding="utf-8")
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        self.assertIn("smtpPassword.UseSystemPasswordChar=true",ui)
        self.assertIn("smtpPassword.Clear();Update()",ui)
        self.assertIn("finally{password=null;}",ui)
        self.assertIn('Remote("preview",request,tls:tls)',ui)
        self.assertIn('Remote("submit",request,reviewed.PlanSha,tls,password)',ui)
        self.assertIn('Remote("trace",request,traceSha)',ui)
        self.assertIn("approvedTls!=tls",ui)
        self.assertIn("Host-controlled SSH/sudo input auditing may record it",ui)
        self.assertIn("Clipboard.SetText(request.Json())",ui)
        self.assertIn('action=="trace"',assets.split("BuildSidecarMailboxDeliveryProbe(",1)[1].split("BuildPrimaryMailboxEnforcingReview(",1)[0])
        self.assertIn("SidecarTlsSelection.ValidSecret",assets)
        self.assertIn("tls_certificate_sha256",model)

    def test_auto_detection_is_read_only_and_never_authorizes_send(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        detect=ui.split("async Task DetectIngress()",1)[1].split("async Task Preview",1)[0]
        self.assertIn("dialog.Shown+=async (_,_)=>await DetectIngress()",ui)
        self.assertIn("BuildSidecarDeliveryRouteReview",detect)
        self.assertIn("SidecarIngressObservation.Parse",detect)
        self.assertIn("useTls.Checked=observed.RequiresTls",detect)
        self.assertIn("smtpPassword.Clear()",detect)
        self.assertNotIn('Remote("submit"',detect)
        self.assertIn("ingress is {Supported:true}",ui)
        self.assertIn("useTls.Enabled=false",ui)
        self.assertIn("observed.Port!=receipt.Port",ui)
        self.assertIn('Read("queue")!="/var/spool/linuxmailrelay365-sidecar"',model)
        self.assertIn("SidecarIngressObservation.SelfTest()",model)
        self.assertIn('root.GetProperty("client_auth_tested").ValueKind!=JsonValueKind.False',model)

    def test_detected_candidates_are_hints_and_single_choice_only(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        assets=(SRC/"EmbeddedAssets.cs").read_text(encoding="utf-8")
        self.assertIn("clientHints:true",ui)
        self.assertIn("if(observed.DnsNames.Length==1)tlsName.SelectedIndex=0",ui)
        self.assertIn("if(observed.AccountNames.Length==1)smtpUser.SelectedIndex=0",ui)
        self.assertIn("ComboBoxStyle.DropDown",ui)
        self.assertIn("smtpPassword.Clear()",ui)
        self.assertIn('ReadHints("tls_dns_names",32',model)
        self.assertIn('ReadHints("smtp_account_names",64',model)
        self.assertIn('--client-hints',assets)
        self.assertIn("LinuxMailRelay365.linux.smtp-account-manager.py",assets)

    def test_client_auth_check_is_independent_of_recipients_and_delivery(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        assets=(SRC/"EmbeddedAssets.cs").read_text(encoding="utf-8")
        auth=ui.split("async Task TestClientAuth()",1)[1].split("clientAuth.Click+=",1)[0]
        self.assertIn("BuildSidecarClientAuthCheck",auth)
        self.assertIn("SidecarClientAuthResult.Parse",auth)
        self.assertIn("observed.RouteSha,observed.Port",auth)
        self.assertNotIn("TryRequest(",auth)
        self.assertNotIn("LockTrace(",auth)
        self.assertNotIn('Remote("submit"',auth)
        self.assertIn("if(!receipt.Accepted)smtpPassword.Clear()",auth)
        self.assertIn("finally{password=null;}",auth)
        self.assertIn("CHECK_SIDECAR_CLIENT_AUTH_WITHOUT_MAIL",model)
        self.assertIn("SidecarClientAuthResult.SelfTest()",model)
        self.assertIn('BuildSidecarProbeScript("client-auth",payload,null,SidecarClientAuthRequest.Confirm)',assets)

    def test_combined_checks_require_exact_runtime_and_no_mail(self):
        ui=(SRC/"MainForm.SidecarMailboxDelivery.cs").read_text(encoding="utf-8")
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        combined=ui.split("async Task RunNoMailChecks()",1)[1].split("allChecks.Click+=",1)[0]
        self.assertLess(combined.index("ConfirmDestructive("),combined.index("await TestClientAuth()"))
        self.assertLess(combined.index("await TestClientAuth()"),combined.index("BuildSidecarOAuthAuthOnly"))
        self.assertIn("!clientAuthPassed",combined)
        self.assertIn("!=observed.RuntimeSha",combined)
        self.assertIn("diagnostic:true",combined)
        self.assertIn("SidecarUpstreamAuthResult.Parse",combined)
        self.assertIn("OAuthAuthDiagnostic.Guidance(upstream.Diagnostic)",combined)
        self.assertIn("SidecarUpstreamAuthResult.SelfTest()",model)
        self.assertIn("observed.SameRoute",combined)
        self.assertNotIn('Remote("submit"',combined)
        self.assertNotIn("LockTrace(",combined)
        self.assertIn("Independent delivery review remains required.",combined)
        self.assertIn("RuntimeSha==other.RuntimeSha",model)
        self.assertIn("smtpPassword.TextChanged+=(_,_)=>{clientAuthPassed=false",ui)
        self.assertIn("Delivery: Exchange reported; inbox unverified",ui)

    def test_receipt_is_sidecar_specific_and_requires_matching_ledger(self):
        model=(SRC/"SidecarMailboxDeliveryClient.cs").read_text(encoding="utf-8")
        for marker in ('"certificate_sha256"', 'requestSha==request.RequestSha()',
                       'smtp==journal','local.RequestSha==request.RequestSha()',
                       '"smtp_queue_id"', '"inbox_verified"', '"automatic_retry"'):
            self.assertIn(marker,model)
        self.assertIn("SidecarMailboxDeliveryClient.SelfTest",(SRC/"Program.cs").read_text(encoding="utf-8"))

if __name__=="__main__":
    unittest.main()
