using System.Security.Cryptography;
using System.Text.Json;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private void ShowPrimaryMailboxRoutePreviewAction(TableLayoutPanel page,int width)
    {
        AddLine(page, UiTheme.Emphasis(T("Один ящик для исходящей почты основного Postfix",
            "One mailbox for the primary Postfix outbound route",
            "תיבה אחת לדואר יוצא של Postfix הראשי"),width));
        AddLine(page,MailFlowText(T(
            "Все письма, направленные в общий внешний транспорт, отправляются от одного ящика M365. From и envelope sender заменяются. Локальная доставка и существующий SMTP-порт должны сохраняться.",
            "Mail routed to the common outbound transport uses one M365 sender. From and envelope sender are rewritten. Existing SMTP listeners and local delivery must be preserved.",
            "דואר יוצא דרך תיבה אחת; כתובת השולח תוחלף. מסירה מקומית ויציאות קיימות יישמרו."),width,warning:true));
        AddField(page,T("Общий почтовый ящик M365","Shared M365 sender mailbox","תיבת שולח משותפת"),mailbox);
        AddAction(page,T("Preview общего маршрута (только чтение)",
            "Preview primary single-mailbox route (read-only)","בדיקת נתיב תיבה יחידה"),
            PreviewPrimaryMailboxRouteAsync,false,"check","primary-mailbox-route-preview");
        AddAction(page,T("Тест SMTP AUTH / Offline Apply / Restore",
            "Test SMTP AUTH / Offline Apply / Restore","בדיקת SMTP AUTH / החלה ושחזור לא מקוונים"),
            OpenPrimaryMailboxOfflineAsync,false,"check","primary-mailbox-offline");
        AddAction(page,T("Тест доставки XOAUTH2 / Queue ID","XOAUTH2 delivery test / Queue ID","בדיקת מסירה XOAUTH2"),
            OpenPrimaryMailboxDeliveryAsync,false,"check","primary-mailbox-delivery");
        AddAction(page,T("Диагностика SELinux (без изменений)","SELinux readiness (read-only)","בדיקת מוכנות SELinux (קריאה בלבד)"),
            InspectPrimaryMailboxSelinuxAsync,false,"check","primary-mailbox-selinux");
        AddAction(page,T("Мастер TPM Broker (установка / восстановление)","TPM Broker wizard (install / recovery)","אשף TPM Broker (התקנה / שחזור)"),
            InspectPrimaryTpmBrokerAsync,false,"check","primary-tpm-broker-status");
        AddLine(page,MailFlowText(T(
            "Требуется остановленный Postfix, пустая очередь, активная PEM- или управляемая TPM2-идентичность и отдельное подтверждение. Служба не запускается автоматически.",
            "Requires stopped Postfix, empty queues, an active PEM or managed TPM2 identity and separate approval. No automatic service start.",
            "נדרש Postfix כבוי, תורים ריקים וזהות PEM או TPM2 פעילה. אין הפעלה אוטומטית."),width,warning:true));
    }

    private Task InspectPrimaryTpmBrokerAsync()
    {
        string context=TryCurrentIdentity() ?? throw new InvalidOperationException("Discover Linux first.");
        var endpoint=Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint,allowFirstPin:true);
            if(TryCurrentIdentity()!=context || !HasMailDiscovery() || inspectedMail?.Mta!="postfix" ||
                selectedMailTarget!=MailFlowIntent.TargetM365 || selectedMailScenario!=MailScenarioPlanner.ReplaceRelay ||
                mailTransport.SelectedIndex!=0 || oauthSenderMode.SelectedIndex!=0)
                throw new InvalidOperationException("Primary Postfix XOAUTH2 selection or Linux host changed.");
        }
        Guard();
        async Task<PrimaryTpmBrokerInventory> Discover()
        {
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            string script=EmbeddedAssets.BuildPrimaryTpmBrokerStatus(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(3))
                : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(3));
            Guard();
            if(result.ExitCode!=0) throw new InvalidOperationException("TPM Broker inventory unavailable or changed.");
            var inventory=PrimaryTpmBrokerStatusClient.Parse(result.StdOut,nonce);
            WriteLine("Primary TPM Broker inventory observed; no changes or delivery requested.");
            return inventory;
        }
        async Task<string> CheckPackage()
        {
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.Build(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(2))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(2));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Candidate package not verified.");
            string report=PrimaryTpmBrokerPackageClient.Describe(result.StdOut,nonce,expected);
            WriteLine("TPM Broker candidate package integrity checked; no changes.");
            return report;
        }
        async Task<string> StagePackage()
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanStageCandidate(current))
                throw new InvalidOperationException("Fresh inventory does not permit first candidate placement.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildStage(nonce,PrimaryTpmBrokerPackageClient.StageConfirmation);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(4))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(4));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Candidate placement refused or outcome unknown; inspect before retry.");
            string state=PrimaryTpmBrokerPackageClient.DescribeStage(result.StdOut,nonce,expected);
            WriteLine("Experimental candidate package placement: "+state+"; installer not invoked.");
            return state;
        }
        async Task<PrimaryTpmBrokerManagedReceipt> ReviewMaintenance()
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanReviewMaintenance(current))
                throw new InvalidOperationException("Fresh inventory does not permit maintenance review.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var request=new PrimaryTpmBrokerManagedRequest("review",nonce,null,null,null,null,null,null);
            var expected=PrimaryTpmBrokerPackageClient.BuildReview(request);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(3))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(3));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Maintenance review not verified.");
            var receipt=PrimaryTpmBrokerPackageClient.ParseReview(result.StdOut,request,expected);
            WriteLine("TPM Broker maintenance reviewed; no journal or service change requested.");
            return receipt;
        }
        async Task<PrimaryTpmBrokerAccountIds> ReviewAccountIds()
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanStageCandidate(current))
                throw new InvalidOperationException("Fresh inventory is not a first-install candidate.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildAccountIds(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(7))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(7));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Candidate account IDs not verified.");
            var receipt=PrimaryTpmBrokerPackageClient.ParseAccountIds(result.StdOut,nonce,expected);
            WriteLine("TPM Broker account ID candidates observed; no account reserved or created.");
            return receipt;
        }
        async Task<PrimaryTpmBrokerPreparedPlan> ReviewPreparedCore(string? approval=null,string? maintenance=null,int? selected=null)
        {
            Guard();
            var current=await Discover();
            if(PrimaryTpmBrokerWizardPlan.Recommend(current)!=PrimaryTpmBrokerWizardPath.ReviewPreparedInstall)
                throw new InvalidOperationException("Fresh inventory does not show a prepared current-boot installation.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildPreparedReview(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(7))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(7));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Prepared plan not verified.");
            var report=PrimaryTpmBrokerPackageClient.ParsePreparedReview(result.StdOut,nonce,expected,approval,maintenance,selected);
            WriteLine("Prepared TPM Broker plan independently verified; no changes requested.");
            return report;
        }
        Task<PrimaryTpmBrokerPreparedPlan> ReviewPrepared()=>ReviewPreparedCore();
        async Task<PrimaryTpmBrokerPreparedPlan> PrepareCandidate(string maintenance,int selected)
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanStageCandidate(current))
                throw new InvalidOperationException("First-install inventory changed before Prepare.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var request=new PrimaryTpmBrokerManagedRequest("prepare",nonce,maintenance,null,
                PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.PreparePhrase,
                selected,selected);
            var expected=PrimaryTpmBrokerPackageClient.BuildPrepare(request);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(12))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(12));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Prepare refused or outcome unknown; inspect journal.");
            var receipt=PrimaryTpmBrokerPackageClient.ParsePrepare(result.StdOut,request,expected);
            WriteLine("TPM Broker Prepare receipt verified; independently reading persisted plan.");
            var report=await ReviewPreparedCore(receipt.Approval,receipt.Maintenance,selected);
            Guard();
            WriteLine("TPM Broker saved plan verified; Apply not requested.");
            return report;
        }
        async Task<PrimaryTpmBrokerManagedReceipt> ApplyCandidate(PrimaryTpmBrokerPreparedPlan reviewed)
        {
            Guard();
            // Re-read typed evidence; never extract an approval from report text.
            var fresh=await ReviewPreparedCore(reviewed.Approval,reviewed.Maintenance);
            if(fresh!=reviewed)throw new InvalidOperationException("Prepared plan changed before Apply.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var request=new PrimaryTpmBrokerManagedRequest("apply",nonce,fresh.Maintenance,fresh.Approval,
                PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.ApplyPhrase,null,null);
            var expected=PrimaryTpmBrokerPackageClient.BuildApply(request);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(17))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(17));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Apply refused or outcome unknown; inspect journal, do not retry.");
            var receipt=PrimaryTpmBrokerPackageClient.ParseApply(result.StdOut,request,expected);
            WriteLine("Experimental TPM Broker Apply verified by native transaction; no Postfix cutover or cloud delivery requested.");
            return receipt;
        }
        async Task<PrimaryTpmBrokerInstalledPlan> ReviewInstalled()
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanReviewSameBootRollback(current))
                throw new InvalidOperationException("Fresh inventory does not show a complete current-boot installation.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInstalledReview(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(7))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(7));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Installed plan not verified.");
            var report=PrimaryTpmBrokerPackageClient.ParseInstalledReview(result.StdOut,nonce,expected);
            WriteLine("Installed TPM Broker plan and journal independently verified; no changes requested.");
            return report;
        }
        async Task<PrimaryTpmBrokerManagedReceipt> RollbackCandidate(PrimaryTpmBrokerInstalledPlan reviewed)
        {
            Guard();
            var fresh=await ReviewInstalled();
            if(fresh!=reviewed)throw new InvalidOperationException("Installed plan or journal changed before rollback.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var request=new PrimaryTpmBrokerManagedRequest("rollback",nonce,fresh.Maintenance,fresh.Approval,
                PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.RollbackPhrase,null,null);
            var expected=PrimaryTpmBrokerPackageClient.BuildRollback(request,fresh.Journal);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(17))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(17));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Rollback refused or outcome unknown; inspect journal, do not retry.");
            var receipt=PrimaryTpmBrokerPackageClient.ParseRollback(result.StdOut,request,expected,fresh.Journal);
            WriteLine("Experimental TPM Broker same-boot rollback verified by native transaction.");
            return receipt;
        }
        async Task<(string Report,PrimaryTpmBrokerInterruptedTarget? Target,PrimaryTpmBrokerInterruptedPrepared? Saved)> ReviewInterruptedNewBoot()
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(current))
                throw new InvalidOperationException("Fresh inventory does not permit interrupted new-boot review.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInterruptedNewBootReview(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(7))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(7));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Interrupted installation observation not verified.");
            var observed=PrimaryTpmBrokerPackageClient.ParseInterruptedNewBootReview(result.StdOut,nonce,expected);
            if(!observed.Contiguous)
            {
                WriteLine("Interrupted TPM Broker: non-contiguous native state observed. No rollback proposed.");
                return (observed.Report,null,null);
            }
            string nextNonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var target=PrimaryTpmBrokerPackageClient.BuildInterruptedNewBootReview(nextNonce,observed.ObservationSha);
            if(target.ManifestSha!=observed.Manifest)
                throw new InvalidDataException("Candidate package changed.");
            var targetResult=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",target.Script,TimeSpan.FromMinutes(7))
                : await SshRemote.RunRootScriptAsync(endpoint,target.Script,TimeSpan.FromMinutes(7));
            Guard();
            if(targetResult.ExitCode!=0)throw new InvalidDataException("Independent interrupted target review not verified.");
            var reviewed=PrimaryTpmBrokerPackageClient.ParseInterruptedTargetReview(targetResult.StdOut,nextNonce,target,observed);
            string discoveryNonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var discovery=PrimaryTpmBrokerPackageClient.BuildInterruptedDiscovery(discoveryNonce,reviewed);
            var discoveryResult=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",discovery.Script,TimeSpan.FromMinutes(12))
                : await SshRemote.RunRootScriptAsync(endpoint,discovery.Script,TimeSpan.FromMinutes(12));
            Guard();
            if(discoveryResult.ExitCode!=0)
                throw new InvalidDataException("Existing recovery journal not verified. Do not create another journal.");
            var saved=PrimaryTpmBrokerPackageClient.ParseInterruptedDiscovery(discoveryResult.StdOut,discoveryNonce,discovery,reviewed);
            if(saved is not null)
            {
                WriteLine("Existing untouched TPM recovery journal independently reviewed; no rollback requested.");
                return (saved.Report,null,saved);
            }
            WriteLine("Interrupted TPM Broker target reviewed; no existing recovery journal found. No changes requested.");
            return (reviewed.Report,reviewed,null);
        }
        async Task<PrimaryTpmBrokerInterruptedPrepared> ReviewInterruptedPrepared(PrimaryTpmBrokerInterruptedPrepared saved)
        {
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInterruptedPreparedReview(nonce,saved);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(12))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(12));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Prepared interrupted recovery review not verified.");
            var fresh=PrimaryTpmBrokerPackageClient.ParseInterruptedPreparedReview(result.StdOut,nonce,expected,saved);
            if(!fresh.SameReview(saved) || fresh.ReviewSha is null ||
                (saved.ReviewSha is not null && fresh.ReviewSha!=saved.ReviewSha))
                throw new InvalidDataException("Prepared interrupted recovery changed.");
            WriteLine("Independent interrupted recovery journal reviewed; no rollback requested.");
            return fresh;
        }
        async Task<PrimaryTpmBrokerInterruptedPrepared> PrepareInterruptedRecovery(PrimaryTpmBrokerInterruptedTarget reviewed)
        {
            Guard();
            var fresh=await ReviewInterruptedNewBoot();
            if(fresh.Saved is not null || fresh.Target is not { } target || !target.SameReview(reviewed))
                throw new InvalidOperationException("Interrupted recovery target changed before Prepare.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInterruptedPrepare(nonce,target);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(27))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(27));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Interrupted recovery Prepare refused or outcome unknown. Do not retry.");
            var saved=PrimaryTpmBrokerPackageClient.ParseInterruptedPrepare(result.StdOut,nonce,expected,target);
            var prepared=await ReviewInterruptedPrepared(saved);
            Guard();
            return prepared;
        }
        async Task<string> ExecuteInterruptedRecovery(PrimaryTpmBrokerInterruptedPrepared reviewed)
        {
            Guard();
            if(reviewed.ReviewSha is null)
                throw new InvalidOperationException("Separate prepared-journal review required.");
            var fresh=await ReviewInterruptedPrepared(reviewed);
            if(!fresh.SameReview(reviewed) || fresh.ReviewSha!=reviewed.ReviewSha)
                throw new InvalidOperationException("Prepared interrupted recovery changed before Execute.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInterruptedExecute(nonce,fresh);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(37))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(37));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Interrupted recovery Execute refused or outcome unknown. Do not retry.");
            string journal=PrimaryTpmBrokerPackageClient.ParseInterruptedExecute(result.StdOut,nonce,expected,fresh);
            WriteLine("Experimental interrupted TPM rollback receipt verified; original history retained. No Postfix start or mail delivery requested.");
            return journal;
        }
        async Task<PrimaryTpmBrokerInterruptedProgress> ReviewInterruptedProgress()
        {
            Guard();
            var current=await Discover();
            if(!PrimaryTpmBrokerWizardPlan.CanReviewInterruptedNewBoot(current))
                throw new InvalidOperationException("Fresh inventory does not permit interrupted recovery review.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInterruptedProgressReview(nonce);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(17))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(17));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Interrupted recovery progress not verified.");
            var progress=PrimaryTpmBrokerPackageClient.ParseInterruptedProgressReview(result.StdOut,nonce,expected);
            WriteLine("Interrupted recovery progress independently reviewed; no changes requested.");
            return progress;
        }
        async Task<string> ResumeInterruptedRecovery(PrimaryTpmBrokerInterruptedProgress reviewed)
        {
            Guard();
            if(!reviewed.CanResume)throw new InvalidOperationException("Terminal recovery cannot be resumed.");
            var fresh=await ReviewInterruptedProgress();
            if(!fresh.CanResume || !fresh.SameReview(reviewed))
                throw new InvalidOperationException("Interrupted recovery progress changed before Resume.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildInterruptedResume(nonce,fresh);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(37))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(37));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Recovery Resume refused or outcome unknown. Do not retry blindly.");
            string journal=PrimaryTpmBrokerPackageClient.ParseInterruptedResume(result.StdOut,nonce,expected,fresh);
            WriteLine("Reviewed remaining TPM rollback stages verified. Original history retained; no mail delivery requested.");
            return journal;
        }
        async Task<PrimaryTpmBrokerRebootPlan> ReviewReboot(bool prepared)
        {
            Guard();
            var current=await Discover();
            if(!(prepared?PrimaryTpmBrokerWizardPlan.CanReviewPreparedRecovery(current):
                PrimaryTpmBrokerWizardPlan.CanPrepareRecovery(current)))
                throw new InvalidOperationException("Fresh inventory does not permit the requested recovery review.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildRebootReview(nonce,prepared);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(7))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(7));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Reboot recovery review not verified.");
            var report=PrimaryTpmBrokerPackageClient.ParseRebootReview(result.StdOut,nonce,expected,prepared);
            WriteLine("TPM Broker reboot recovery review verified; no journal or system changes requested.");
            return report;
        }
        async Task<PrimaryTpmBrokerRebootPlan> PrepareRecovery(PrimaryTpmBrokerRebootPlan reviewed)
        {
            Guard();
            var fresh=await ReviewReboot(false);
            if(!fresh.SameReview(reviewed) || reviewed.RecoveryJournal is not null)
                throw new InvalidOperationException("Recovery proposal changed before Prepare.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildRecovery(nonce,fresh,false);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(22))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(22));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Recovery Prepare refused or outcome unknown; inspect journal.");
            string journal=PrimaryTpmBrokerPackageClient.ParseRecovery(result.StdOut,nonce,expected,fresh,false);
            var saved=await ReviewReboot(true);
            Guard();
            if(!saved.SameReview(fresh) || saved.RecoveryJournal!=journal)
                throw new InvalidDataException("Prepared recovery journal not independently verified.");
            WriteLine("TPM Broker recovery journal independently verified; no rollback requested.");
            return saved;
        }
        async Task<string> ExecuteRecovery(PrimaryTpmBrokerRebootPlan reviewed)
        {
            Guard();
            var fresh=await ReviewReboot(true);
            if(!fresh.SameReview(reviewed) || fresh.RecoveryJournal is null ||
                fresh.RecoveryJournal!=reviewed.RecoveryJournal)
                throw new InvalidOperationException("Prepared recovery journal changed before Execute.");
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildRecovery(nonce,fresh,true);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(37))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(37));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Recovery Execute refused or outcome unknown; inspect journal, do not retry.");
            string journal=PrimaryTpmBrokerPackageClient.ParseRecovery(result.StdOut,nonce,expected,fresh,true);
            WriteLine("Experimental TPM Broker reboot rollback verified by native transaction; no Postfix start or mail delivery requested.");
            return journal;
        }
        async Task<string> StageUpdate(string previous)
        {
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildUpdateStage(nonce,previous);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(5))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(5));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Package update staging not verified.");
            string receipt=PrimaryTpmBrokerPackageClient.ParseUpdateStage(result.StdOut,nonce,expected,previous);
            WriteLine("TPM Broker update staged: "+receipt+"; active package and services unchanged.");
            return receipt;
        }
        async Task<PrimaryTpmBrokerUpdatePlan> ReviewUpdate(string previous,bool reverse)
        {
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildUpdateReview(nonce,previous,reverse);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(5))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(5));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Package compatibility review not verified.");
            return PrimaryTpmBrokerPackageClient.ParseUpdateReview(result.StdOut,nonce,expected,previous,reverse);
        }
        async Task<string> SwitchUpdate(string previous,PrimaryTpmBrokerUpdatePlan approved)
        {
            Guard();
            string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expected=PrimaryTpmBrokerPackageClient.BuildUpdateSwitch(nonce,previous,approved);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",expected.Script,TimeSpan.FromMinutes(5))
                : await SshRemote.RunRootScriptAsync(endpoint,expected.Script,TimeSpan.FromMinutes(5));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Package exchange outcome unknown.");
            string receipt=PrimaryTpmBrokerPackageClient.ParseUpdateSwitch(result.StdOut,nonce,expected,approved);
            WriteLine("TPM Broker package exchange: "+receipt+"; no runtime or service changes requested.");
            return receipt;
        }
        bool ShowPackageUpdate(IWin32Window owner)
        {
            Guard();
            var screen=Screen.FromControl(this).WorkingArea.Size;
            using var update=new PrimaryTpmBrokerUpdateDialog(
                endpoint.Username+"@"+endpoint.Host+":"+endpoint.Port,
                PreferredDialogSize(screen,DeviceDpi,720,530),PreferredDialogSize(screen,DeviceDpi,440,360),
                Guard,StageUpdate,ReviewUpdate,SwitchUpdate,(ru,en,he)=>T(ru,en,he));
            update.ShowDialog(owner);
            Guard();
            return update.OutcomeUnknown;
        }
        var area=Screen.FromControl(this).WorkingArea.Size;
        using var dialog=new PrimaryTpmBrokerWizardDialog(
            endpoint.Username+"@"+endpoint.Host+":"+endpoint.Port,
            PreferredDialogSize(area,DeviceDpi,760,600),
            PreferredDialogSize(area,DeviceDpi,440,360),
            Discover,CheckPackage,StagePackage,ReviewMaintenance,ReviewAccountIds,ReviewPrepared,PrepareCandidate,ApplyCandidate,ReviewInstalled,RollbackCandidate,ReviewReboot,PrepareRecovery,ExecuteRecovery,Guard,(ru,en,he)=>T(ru,en,he),ShowPackageUpdate,ReviewInterruptedNewBoot,PrepareInterruptedRecovery,ExecuteInterruptedRecovery,ReviewInterruptedProgress,ResumeInterruptedRecovery);
        dialog.ShowDialog(this);
        return Task.CompletedTask;
    }

    private async Task InspectPrimaryMailboxSelinuxAsync()
    {
        string context=TryCurrentIdentity() ?? throw new InvalidOperationException("Discover Linux first.");
        var endpoint=Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint,allowFirstPin:true);
            if(TryCurrentIdentity()!=context || !HasMailDiscovery() || inspectedMail?.Mta!="postfix" ||
                selectedMailTarget!=MailFlowIntent.TargetM365 || selectedMailScenario!=MailScenarioPlanner.ReplaceRelay ||
                mailTransport.SelectedIndex!=0 || oauthSenderMode.SelectedIndex!=0)
                throw new InvalidOperationException("Primary Postfix XOAUTH2 selection or Linux host changed.");
        }
        Guard();
        string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string script=EmbeddedAssets.BuildPrimaryMailboxSelinuxReadiness(nonce);
        var result=endpoint.Username=="root"
            ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(4))
            : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(4));
        Guard();
        if(result.ExitCode!=0) throw new InvalidOperationException("SELinux readiness unavailable or context changed.");
        string report=PrimaryMailboxSelinuxClient.Describe(result.StdOut,nonce);
        WriteLine("Primary XOAUTH2 SELinux readiness observed; no policy or configuration changes.");
        MessageBox.Show(this,report,"Primary Postfix | SELinux readiness",MessageBoxButtons.OK,MessageBoxIcon.Information);
    }

    private async Task PreviewPrimaryMailboxRouteAsync()
    {
        string chosen=mailbox.Text.Trim().ToLowerInvariant();
        if(!PrimaryMailboxRoutePreview.ValidMailbox(chosen)) throw new InvalidDataException("Enter a valid M365 sender mailbox.");
        string context=TryCurrentIdentity() ?? throw new InvalidOperationException("Discover Linux first.");
        if(!HasMailDiscovery() || inspectedMail?.Mta!="postfix" ||
            selectedMailTarget!=MailFlowIntent.TargetM365 || selectedMailScenario!=MailScenarioPlanner.ReplaceRelay ||
            mailTransport.SelectedIndex!=0 || oauthSenderMode.SelectedIndex!=0)
            throw new InvalidOperationException("Select the primary Postfix outbound migration and single-mailbox XOAUTH2.");
        var endpoint=Endpoint();
        RequireSameArchiveConnection(endpoint,allowFirstPin:true);
        string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var request=JsonSerializer.Serialize(new {mailbox=chosen,nonce});
        var result=await SshRemote.RunRootScriptAsync(endpoint,
            EmbeddedAssets.BuildPrimaryMailboxRoutePreviewBundle(request),TimeSpan.FromMinutes(3));
        RequireSameArchiveConnection(endpoint,allowFirstPin:true);
        if(result.ExitCode!=0 || TryCurrentIdentity()!=context || !HasMailDiscovery() ||
            selectedMailTarget!=MailFlowIntent.TargetM365 || selectedMailScenario!=MailScenarioPlanner.ReplaceRelay ||
            mailTransport.SelectedIndex!=0 || oauthSenderMode.SelectedIndex!=0 ||
            mailbox.Text.Trim().ToLowerInvariant()!=chosen)
            throw new InvalidOperationException("Primary mailbox route preview unavailable or stale. No changes requested.");
        var report=PrimaryMailboxRoutePreview.Parse(result.StdOut,chosen,nonce);
        WriteLine("Primary mailbox route preview: "+report.Route+"; queue="+report.Queue+"; scope="+report.Scope+". No mail or changes.");
        MessageBox.Show(this,report.Describe(),"LinuxMailRelay365 | Primary mailbox route Preview",
            MessageBoxButtons.OK,MessageBoxIcon.Information);
    }
}
