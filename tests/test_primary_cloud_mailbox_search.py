from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/"src/LinuxMailRelay365"

class MailboxSearchTests(unittest.TestCase):
    def test_bounded_read_only_exchange_search(self):
        ps=(ROOT/"windows/Manage-LinuxMailRelay365PrimaryMailbox.ps1").read_text()
        search=ps.split("function SearchMailboxes {",1)[1].split("function Approve(",1)[0]
        self.assertIn("-RecipientTypeDetails SharedMailbox,UserMailbox -ResultSize 51",search)
        self.assertIn("ValidPrefix $SearchPrefix",search)
        self.assertIn("Select-Object -First 50",search)
        self.assertEqual(search.count("AssertTenant"),2)
        self.assertIn("changesApplied=$false",search)
        for cmd in ("New-Mailbox","Set-CASMailbox","Add-MailboxPermission","Remove-Mailbox"):
            self.assertNotIn(cmd,search)
        phase=ps.split("    if ($Phase -ceq 'Search') {",1)[1].split("    $plan=ReadPlan",1)[0]
        self.assertIn("$search=SearchMailboxes",phase)
        self.assertIn("return",phase)
    def test_search_selection_and_rbac_receipt_are_separate_from_write(self):
        ui=(SRC/"MainForm.PrimaryCloudMailbox.cs").read_text()
        self.assertIn('"Search existing mailboxes..."',ui)
        self.assertIn("searched=chosen;",ui)
        self.assertIn('await Run("Inspect");',ui.split("searched=chosen;",1)[1])
        self.assertIn('observed.MailboxGuid!=searched.MailboxGuid.ToString("D")',ui)
        self.assertIn("receipt?.CanUseMailbox==true",ui)
        self.assertIn("approved is null||!approved.CanReviewWrite",ui)
        self.assertNotIn("var observed=receipt!;receipt=null",ui)
        parser=(SRC/"PrimaryCloudMailboxSearch.cs").read_text()
        self.assertIn("rows.Count+unsupported<=50",parser)
        self.assertIn("changesApplied",parser)
        self.assertIn("alias.StartsWith(prefix,StringComparison.Ordinal)",parser)
        self.assertIn("ids.Add(id)",parser)
        self.assertIn("PrimaryCloudMailboxSearch.SelfTest()", (SRC/"PrimaryCloudMailboxReceipt.cs").read_text())
if __name__=="__main__":unittest.main()
