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
        for file in ("MainForm.cs","MainForm.CloudObjects.cs"):
            source=(CS/file).read_text()
            self.assertIn("ExchangePowerShell.EnsureAvailableAsync()",source)
            self.assertIn("ExchangePowerShell.Start(psi)",source)
        helper=(CS/"ExchangePowerShell.cs").read_text()
        self.assertIn("NativeErrorCode",helper)
        self.assertIn("ExchangeOnlineManagement",helper)
        self.assertNotIn("ExecutionPolicy Bypass",helper)

if __name__=="__main__":unittest.main()
