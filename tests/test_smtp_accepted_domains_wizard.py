from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
CS=ROOT/"src/LinuxMailRelay365"

class AcceptedDomainWizardTests(unittest.TestCase):
    def test_read_only_tenant_binding_and_fallback(self):
        script=(ROOT/"windows/Inspect-LinuxMailRelay365AcceptedDomains.ps1").read_text()
        self.assertLess(script.index("    AssertTenant\n    $all"),script.index("Get-AcceptedDomain"))
        for forbidden in ("New-InboundConnector","Set-AcceptedDomain","New-AcceptedDomain","Set-TransportConfig"):
            self.assertNotIn(forbidden,script)
        ui=(CS/"MainForm.SmtpAcceptedDomains.cs").read_text()
        self.assertIn("acceptedDomainApproved.Checked=domains.Contains(chosen)",ui)
        self.assertIn("domains.Clear();problem=",ui)
        self.assertIn("changesApplied",ui)
        wizard=(CS/"SmtpCertificateWizardDialog.cs").read_text()
        self.assertLess(wizard.index("!await SelectDomainAsync()"),wizard.index("sessionMx = await publicIpConnector"))
        self.assertIn("ExchangePowerShell.Guidance(ex)",wizard)
        self.assertIn("Read / select Accepted Domain",wizard)

    def test_exchange_launch_preflight(self):
        for file in ("MainForm.cs","MainForm.CloudObjects.cs","MainForm.PrimaryCloudMailbox.cs","MainForm.CloudConnectorChanges.cs"):
            source=(CS/file).read_text()
            self.assertIn("ExchangePowerShell.EnsureAvailableAsync()",source)
            self.assertIn("ExchangePowerShell.Start(psi)",source)
        helper=(CS/"ExchangePowerShell.cs").read_text()
        self.assertIn("NativeErrorCode",helper)
        self.assertIn("ExchangeOnlineManagement",helper)
        self.assertNotIn("ExecutionPolicy Bypass",helper)

    def test_public_ip_selection_is_explicit_and_unapproved(self):
        ui=(CS/"SmtpPublicIpConnectorDialog.cs").read_text()
        main=(CS/"MainForm.SmtpPublicIpConnector.cs").read_text()
        self.assertIn("Shown += async (_, _) => { if (!busy) await DiscoverMxAsync(); }",ui)
        self.assertIn("if (mxField.Text.Trim().Length == 0) mxField.Text = suggestion!",ui)
        self.assertIn("createButton.Enabled = inspectButton.Enabled && acceptedDomainVerified",ui)
        self.assertIn("if (busy || (create && !acceptedDomainVerified)) return;",ui)
        self.assertIn("Use IP and MX in route",ui)
        self.assertIn("SelectionConfirmed = true",ui)
        self.assertNotIn("SessionMx = mxField.Text.Trim();",ui)
        copy=main.split("if (dialog.ShowDialog(owner)",1)[1].split("private async Task ReviewPublicIpConnectorAsync",1)[0]
        self.assertIn("!dialog.SelectionConfirmed",copy)
        self.assertIn("return Task.FromResult(sessionMx)",copy)
        self.assertIn("Guard();",copy)
        self.assertLess(copy.index("connectorApproved.Checked = false"),copy.index("outboundPublicIp.Text = chosenIp"))
        self.assertIn("outboundMxHost.Text = chosenMx",copy)
        self.assertIn("SaveRoutingChoices();",copy)
        self.assertNotIn("connectorApproved.Checked = true",copy)
        self.assertNotIn("outboundCertPath.Clear()",copy)
        self.assertNotIn("outboundCertKeyPath.Clear()",copy)

    def test_auto_diagnostics_no_implicit_approval(self):
        ui=(CS/"SmtpPublicIpConnectorDialog.cs").read_text()
        auto=ui.split("autoButton.Click +=",1)[1].split("async Task CloudAsync",1)[0]
        self.assertIn("ApproveExternalIpObservation()",auto)
        self.assertIn('await Check("1. Discover MX",DiscoverMxCoreAsync)',auto)
        self.assertIn('if(externalIp) await Check("2. Observe HTTPS public IPv4",ObserveIpCoreAsync)',auto)
        self.assertIn('await Check("3. Test SMTP 25 / STARTTLS",DiagnoseTlsCoreAsync)',auto)
        self.assertIn("No settings applied",auto)
        self.assertNotIn("cloud(",auto)
        self.assertNotIn("SelectionConfirmed = true",auto)
        self.assertIn("autoButton.Enabled",ui)
    def test_new_wizard_requires_full_native_and_package_acceptance(self):
        ci=(ROOT/".github/workflows/ci.yml").read_text()
        for start,end in (("  rc14-native-transaction-fast:","  ubuntu-postfix-smoke:"),
                          ("  primary-mailbox-test-readiness-vm:","  verified-lab-artifact:"),
                          ("  verified-lab-artifact:","  primary-tpm-broker-interrupted-recovery-vm:")):
            section=ci.split(start,1)[1].split(end,1)[0]
            self.assertIn("refs/heads/feature/primary-mailbox-cloud-wizard",section)
        self.assertIn("test_smtp_accepted_domains_wizard.py",ci)
        self.assertIn("test_smtp_acme_identity_discovery.py",ci)

if __name__=="__main__":unittest.main()
