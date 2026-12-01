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
    def test_automatic_mailbox_preparation_is_exact_and_separately_approved(self):
        ps=(ROOT/"windows/Manage-LinuxMailRelay365PrimaryMailbox.ps1").read_text()
        self.assertIn("CREATE_AND_PREPARE_REVIEWED_SHARED_MAILBOX",ps)
        self.assertIn("ordinary_create_approval_used_for_combined_action",ps)
        self.assertIn("$createdId=GuidText $created[0].Guid",ps)
        self.assertIn("$after.mailboxGuid -ceq $createdId",ps)
        self.assertIn("(HashPlan $fresh) -ceq (HashPlan $after)",ps)
        self.assertIn("Set-CASMailbox -Identity $createdId -SmtpClientAuthenticationDisabled $false",ps)
        polling=ps.split("function ReadCreatedMailbox",1)[1].split("if ($SelfTest)",1)[0]
        self.assertIn("$i -lt 4",polling)
        self.assertNotIn("New-Mailbox -",polling)
        self.assertNotIn("Set-CASMailbox -",polling)
        ui=(SRC/"MainForm.PrimaryCloudMailbox.cs").read_text()
        self.assertIn('dialog.Shown+=async',ui)
        self.assertIn('await Run("Inspect");',ui.split("dialog.Shown+=async",1)[1])
        self.assertIn('prepareSmtp.Checked?"CreateAndEnableSmtp":"Create"',ui)
        self.assertIn("acceptedDomainApproved.Checked && ValidAcceptedDomain",ui)
        self.assertIn("new Shared Mailbox and enable SMTP AUTH on that new mailbox only if needed",ui)
        parser=(SRC/"PrimaryCloudMailboxReceipt.cs").read_text()
        self.assertIn('if(phase=="CreateAndEnableSmtp")Need(effective=="enabled")',parser)
if __name__=="__main__":unittest.main()
