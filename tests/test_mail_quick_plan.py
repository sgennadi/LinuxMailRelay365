from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
CS=ROOT/"src/LinuxMailRelay365"

class QuickPlanTests(unittest.TestCase):
    def test_conservative_candidate_only(self):
        policy=(CS/"MailQuickPlan.cs").read_text()
        for guard in ('isolatedDetected!=false','discovery.Code!="postfix_active"',
                      'discovery.ManualReviewRequired','advice.RequiresReview',
                      'MailDeliveryAdvisor.ConflictsWithRecipients',
                      'ranked.Length!=1','mode!=0 || multiMailbox',
                      'source is not (MailFlowIntent.Local or MailFlowIntent.Jobs or MailFlowIntent.Smtp)'):
            self.assertIn(guard,policy)
        self.assertIn('source==MailFlowIntent.Smtp?MailScenarioPlanner.Isolated:MailScenarioPlanner.ReplaceRelay',policy)
        self.assertIn('Check(safe,false,MailFlowIntent.Local,ext,m365,false,rebuild) is null',policy)
        self.assertIn("MailQuickPlan.SelfTest", (CS/"Program.cs").read_text())
    def test_explicit_selection_uses_current_context_and_never_applies(self):
        ui=(CS/"MainForm.MailFlow.cs").read_text()
        self.assertIn('!HasMailDiscovery() || !mailPlanProviderConfirmed',ui)
        self.assertIn('inspectedHost!.MtaState!="active"',ui)
        self.assertIn('AddQuickMailPlan(page);',ui)
        choose=ui.split('private void AddQuickMailPlan(',1)[1].split('private readonly Dictionary<string, ConfiguredOAuthIdentity>',1)[0]
        self.assertIn('CurrentQuickMailPlan()!=recommendation',choose)
        self.assertIn('TryCurrentIdentity()!=context',choose)
        self.assertIn('selectedMailScenario=recommendation.Scenario',choose)
        self.assertIn('mailTransport.SelectedIndex=recommendation.Mode',choose)
        self.assertIn('acceptedDomainApproved.Checked=false',choose)
        self.assertIn('connectorApproved.Checked=false',choose)
        self.assertIn('mailPlanPhase=MailPlanReviewPhase',choose)
        for forbidden in ("SshRemote.","PrepareAsync(","SetupM365Async(","Apply","isolatedSmtpPort.Text=",
                          "oauthSenderMode.SelectedIndex=","mailbox.Text=","connectorApproved.Checked=true"):
            # SelectedIndex comparison must not be mistaken for an assignment.
            self.assertNotIn(forbidden,choose.replace("oauthSenderMode.SelectedIndex==","oauthSenderMode.SelectedIndex =="))
if __name__=="__main__":unittest.main()
