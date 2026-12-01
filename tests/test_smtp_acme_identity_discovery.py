import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("identity",ROOT/"linux/discover-smtp-acme-identities.py")
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)

class IdentityTests(unittest.TestCase):
    def test_dns_and_eku(self):
        for value in ("127.0.0.1","*.example.org","foo..example.org","x","x.example.org;id"):
            self.assertIsNone(M.dns(value))
        self.assertEqual(M.dns("MAIL.EXAMPLE.ORG."),"mail.example.org")
        names,eku=M.certificate_names("X509v3 Subject Alternative Name:\n    DNS:mail.example.org, DNS:*.example.org, IP Address:1.2.3.4\nX509v3 Extended Key Usage:\n    TLS Web Server Authentication")
        self.assertEqual(names,["mail.example.org"])
        self.assertEqual(eku,"not_explicit")
        self.assertEqual(M.certificate_names("X509v3 Extended Key Usage:\n    TLS Web Client Authentication")[1],"explicit")

    def test_read_only_observation(self):
        with patch.object(M,"run",side_effect=["mail.example.org","mail.example.org","example.org"]),patch.object(M,"trusted_public_cert",return_value=None):
            report=M.collect()
        self.assertFalse(report["changes_applied"])
        self.assertEqual(len(report["candidates"]),3)
        self.assertTrue(all(x["client_auth"]=="unknown" for x in report["candidates"]))
        self.assertIsNone(M.trusted_public_cert(Path("/etc/passwd"),Path("/etc/letsencrypt/archive")))

    def test_wiring_and_policy(self):
        src=ROOT/"src/LinuxMailRelay365"
        plan=(src/"SmtpAcmePlanDialog.cs").read_text()
        self.assertIn("Shown+=async",plan)
        shown=plan.split("Shown+=async",1)[1].split("FormClosed",1)[0]
        self.assertIn("await DiscoverNamesAsync()",shown)
        self.assertIn("NamesReady())await DiscoverProviderAsync()",shown)
        self.assertIn("SetReadBusy(true)",plan)
        self.assertIn("SetReadBusy(false)",plan)
        self.assertIn("Discover names from Linux",plan)
        self.assertIn("Candidate only, never a verified Exchange domain",plan)
        self.assertIn("SmtpAcmeIdentityCandidates.Within",plan)
        mini=(src/"MainForm.DeliveryMiniWizard.cs").read_text()
        self.assertIn("SmtpAcmeIdentityDiscovery",mini)
        self.assertIn('"production" => throw new InvalidOperationException',mini)
        self.assertIn('production.Enabled = false;', (src/"SmtpAcmeIssuanceReviewDialog.cs").read_text())

if __name__=="__main__":unittest.main()
