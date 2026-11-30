using System.Drawing;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private sealed class PrimaryMailboxReviewRefusedException(string guidance) : Exception
    {
        internal string Guidance { get; }=guidance;
    }

    private Task OpenPrimaryMailboxOfflineAsync()
    {
        string context=TryCurrentIdentity() ?? throw new InvalidOperationException("Discover Linux first.");
        var endpoint=Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint);
            if (TryCurrentIdentity()!=context || !HasMailDiscovery() || inspectedMail?.Mta!="postfix" ||
                selectedMailTarget!=MailFlowIntent.TargetM365 ||
                selectedMailScenario!=MailScenarioPlanner.ReplaceRelay ||
                mailTransport.SelectedIndex!=0 || oauthSenderMode.SelectedIndex!=0)
                throw new InvalidOperationException("Linux or selected primary route context changed. Reinspect.");
        }
        Guard();
        using var dialog=new Form {
            Text="Experimental | Primary Postfix single-mailbox XOAUTH2",
            StartPosition=FormStartPosition.CenterParent,AutoScaleMode=AutoScaleMode.Dpi,
            ClientSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,900,700),
            MinimumSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,450,360)
        };
        var layout=new TableLayoutPanel {
            Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=7
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        for(int i=0;i<5;i++) layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var intro=new TextBox {
            Dock=DockStyle.Top,Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,Height=82,
            Text="Host: "+endpoint.Username+"@"+endpoint.Host+":"+endpoint.Port+Environment.NewLine+
                "Changes the common outbound transport to one M365 sender. From and envelope sender are rewritten. "+
                "Local routes and existing SMTP listeners must be preserved. Ordinary route: active PEM or managed TPM2 identity. Experimental Enforcing transaction: PEM only; explicit controlled Start; no ACL support. "+
                "Start with Test SMTP AUTH (no mail): Postfix can remain running. Offline operations require stopped Postfix and empty queues."
        };
        var inputs=new TableLayoutPanel { Dock=DockStyle.Top,AutoSize=true,ColumnCount=2,RowCount=3 };
        inputs.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        inputs.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        var sender=new TextBox { Dock=DockStyle.Fill,MaxLength=254,Text=mailbox.Text.Trim().ToLowerInvariant() };
        var tenantInput=new TextBox { Dock=DockStyle.Fill,MaxLength=36,Text=tenant.Text.Trim() };
        var appInput=new TextBox { Dock=DockStyle.Fill,MaxLength=36,Text=existingAppId.Text.Trim() };
        void AddInput(string name,TextBox field,int row)
        {
            inputs.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            inputs.Controls.Add(new Label { Text=name,AutoSize=true,Anchor=AnchorStyles.Left },0,row);
            inputs.Controls.Add(field,1,row);
        }
        AddInput("M365 mailbox",sender,0);AddInput("Tenant ID",tenantInput,1);AddInput("Application (client) ID",appInput,2);
        var maintenance=new CheckBox { AutoSize=true,Dock=DockStyle.Top,Text=
            "Postfix is stopped; queues are empty; I prevent concurrent mail, starts, edits and runtime updates." };
        var enforcingMode=new CheckBox { AutoSize=true,Dock=DockStyle.Top,ForeColor=Color.DarkOrange,Text=
            "Experimental SELinux Enforcing transaction (PEM only; disposable lab)" };
        void WrapMaintenance()
        {
            maintenance.MaximumSize=new Size(Math.Max(180,dialog.ClientSize.Width-36),0);
            enforcingMode.MaximumSize=maintenance.MaximumSize;
        }
        dialog.ClientSizeChanged+=(_,_)=>WrapMaintenance();
        WrapMaintenance();
        var recoveryPanel=new TableLayoutPanel { Dock=DockStyle.Top,AutoSize=true,ColumnCount=1,RowCount=3 };
        recoveryPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        recoveryPanel.Controls.Add(new Label { Text="Review / recovery SHA-256 (copy and retain before Apply)",AutoSize=true },0,0);
        var recovery=new TextBox { Dock=DockStyle.Fill,MaxLength=64 };
        recoveryPanel.Controls.Add(recovery,0,1);
        recoveryPanel.Controls.Add(enforcingMode,0,2);
        var status=new TextBox { Dock=DockStyle.Top,ReadOnly=true,Multiline=true,Height=46,ScrollBars=ScrollBars.Vertical,
            Text="Review requires the exact installed mailbox and application. Recovery does not require working cloud credentials." };
        var report=new TextBox { Dock=DockStyle.Fill,Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Both,WordWrap=false };
        var authOnly=new Button { Text="Test SMTP AUTH (no mail)",AutoSize=true };
        var enforcingReview=new Button { Text="SELinux Enforcing review",AutoSize=true };
        var review=new Button { Text="Review + SMTP AUTH",AutoSize=true };
        var apply=new Button { Text="Backup / Apply",AutoSize=true };
        var inspect=new Button { Text="Inspect backup",AutoSize=true };
        var verifyApplied=new Button { Text="Reverify applied + AUTH",AutoSize=true };
        var start=new Button { Text="Check / Start Postfix",AutoSize=true };
        var restore=new Button { Text="Restore",AutoSize=true };
        var copy=new Button { Text="Copy SHA",AutoSize=true };
        var close=new Button { Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel };
        var actions=new FlowLayoutPanel { Dock=DockStyle.Fill,AutoSize=true,WrapContents=true };
        actions.Controls.AddRange([authOnly,enforcingReview,review,apply,inspect,verifyApplied,start,restore,copy,close]);
        bool busy=false, mutationAttempted=false, startAttempted=false;
        PrimaryMailboxOfflineReceipt? approved=null;
        string? inspectedSha=null, inspectedPhase=null;
        (string Mailbox,Guid Tenant,Guid Client)? approvedIdentity=null, verifiedIdentity=null;
        PrimaryMailboxOfflineReceipt? verifiedApplied=null;
        void ClearVerified() { verifiedApplied=null;verifiedIdentity=null; }
        void ClearReview() { approved=null;approvedIdentity=null;ClearVerified(); }
        void ClearInspection() { inspectedSha=inspectedPhase=null;ClearVerified(); }
        bool TryTarget(out (string Mailbox,Guid Tenant,Guid Client) value)
        {
            value=default;
            string mail=sender.Text.Trim().ToLowerInvariant();
            if(!PrimaryMailboxRoutePreview.ValidMailbox(mail) ||
                !Guid.TryParse(tenantInput.Text.Trim(),out Guid tenantId) || tenantId==Guid.Empty ||
                !Guid.TryParse(appInput.Text.Trim(),out Guid appId) || appId==Guid.Empty ||
                (discoveredTenants.Count>1 && tenantSelector.SelectedItem is not TenantOption) ||
                (tenantSelector.SelectedItem is TenantOption chosen && chosen.Id!=tenantId))
                return false;
            value=(mail,tenantId,appId);
            return true;
        }
        void Update()
        {
            bool ready=!busy && !startAttempted && maintenance.Checked, target=TryTarget(out var identity);
            authOnly.Enabled=!busy && !startAttempted && !mutationAttempted && target;
            enforcingReview.Enabled=ready && target && !mutationAttempted;
            review.Enabled=ready && target && !mutationAttempted;
            enforcingMode.Enabled=!busy && !mutationAttempted && !startAttempted;
            apply.Enabled=review.Enabled && approved is not null && approvedIdentity==identity &&
                recovery.Text.Trim()==approved.Sha;
            inspect.Enabled=ready && PrimaryMailboxOfflineClient.IsSha(recovery.Text.Trim());
            restore.Enabled=inspect.Enabled && inspectedSha==recovery.Text.Trim() &&
                inspectedPhase is "after" or "pipe_only";
            verifyApplied.Enabled=inspect.Enabled && inspectedSha==recovery.Text.Trim() &&
                inspectedPhase=="after" && target;
            start.Enabled=verifyApplied.Enabled && verifiedApplied is not null &&
                verifiedApplied.Sha==recovery.Text.Trim() && verifiedIdentity==identity &&
                PrimaryMailboxOfflineClient.IsSha(verifiedApplied.RuntimeSha);
            sender.Enabled=tenantInput.Enabled=appInput.Enabled=!busy && !mutationAttempted && !startAttempted;
            recovery.Enabled=maintenance.Enabled=!busy && !startAttempted;
            recovery.ReadOnly=startAttempted;
            close.Enabled=!busy;
            copy.Enabled=!busy && PrimaryMailboxOfflineClient.IsSha(recovery.Text.Trim());
        }
        async Task RunAsync(string message,Func<Task> work)
        {
            if(busy || startAttempted || !maintenance.Checked) return;
            busy=true;Update();
            status.ForeColor=SystemColors.ControlText;status.Text=message;
            try { Guard();await work();Guard(); }
            catch(Exception ex)
            {
                ClearReview();ClearInspection();
                status.ForeColor=Color.DarkOrange;
                if(startAttempted)
                {
                    status.Text="Start outcome unverified. Postfix MAY be running. Do not retry or restore automatically.";
                    report.Text="Recovery SHA-256: "+recovery.Text.Trim()+Environment.NewLine+
                        "SSH or startup result unverified ("+ex.GetType().Name+"). Keep submissions blocked. "+
                        "Check actual service and queue state on the host. No automatic stop or rollback. "+
                        "Close and rediscover before any further operation.";
                }
                else if(ex is PrimaryMailboxReviewRefusedException refusal && !mutationAttempted)
                {
                    status.Text="Review refused. No configuration change or mail submission reported.";
                    report.Text=refusal.Guidance+Environment.NewLine+
                        "Keep the maintenance conditions in force and request a new review after resolving the issue.";
                }
                else
                    status.Text="Refused or uncertain ("+ex.GetType().Name+"). Keep Postfix stopped. Retain SHA and inspect recovery before retrying.";
            }
            finally
            {
                if(startAttempted)
                {
                    maintenance.Checked=false;
                    maintenance.Text="Startup attempted. Offline operations locked; retain the SHA and rediscover.";
                    WrapMaintenance();
                }
                busy=false;Update();
            }
        }
        async Task<PrimaryMailboxOfflineReceipt> LinuxAsync(string action,
            (string Mailbox,Guid Tenant,Guid Client)? target,string? sha,string? approval,string? authApproval=null)
        {
            Guard();
            if(!maintenance.Checked) throw new InvalidOperationException("Maintenance approval missing.");
            if(action.StartsWith("enforcing-",StringComparison.Ordinal)!=enforcingMode.Checked)
                throw new InvalidOperationException("Offline policy selection changed.");
            string script=EmbeddedAssets.BuildPrimaryMailboxOffline(action,PrimaryMailboxOfflineClient.Maintenance,
                target?.Mailbox,target?.Tenant,target?.Client,sha,approval,authApproval);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(9))
                : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(9));
            Guard();
            if(result.ExitCode!=0)
            {
                if(result.ExitCode==2 && (action is "review" or "enforcing-plan") &&
                    PrimaryMailboxOfflineClient.ReviewFailureGuidance(result.StdOut) is { } guidance)
                    throw new PrimaryMailboxReviewRefusedException(guidance);
                throw new InvalidOperationException("Offline manager refused or result unavailable.");
            }
            return PrimaryMailboxOfflineClient.Parse(result.StdOut,action,sha);
        }
        string TargetDescription((string Mailbox,Guid Tenant,Guid Client) identity)=>
            "Host: "+endpoint.Host+":"+endpoint.Port+Environment.NewLine+"Mailbox: "+identity.Mailbox+
            Environment.NewLine+"Tenant: "+identity.Tenant.ToString("D")+
            Environment.NewLine+"Application: "+identity.Client.ToString("D");
        authOnly.Click+=async (_,_) =>
        {
            if(!authOnly.Enabled || !TryTarget(out var identity))return;
            Guard();
            if(!ConfirmDestructive("Test Microsoft 365 SMTP AUTH (no mail)",
                TargetDescription(identity)+Environment.NewLine+
                "Authenticate with the active primary identity from Linux as m365mailer. No mail, no route changes, no service control. "+
                "This is not Postfix pipe-domain or recipient delivery acceptance. Do not rotate credentials concurrently.",
                PrimaryMailboxOfflineClient.AuthOnly,dialog))return;
            ClearReview();ClearInspection();busy=true;Update();
            status.ForeColor=SystemColors.ControlText;
            status.Text="Testing installed certificate identity and Microsoft 365 STARTTLS / XOAUTH2...";
            report.Clear();
            try
            {
                Guard();
                string nonce=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                string script=EmbeddedAssets.BuildPrimaryMailboxAuthOnly(identity.Mailbox,identity.Tenant,identity.Client,
                    nonce,PrimaryMailboxOfflineClient.AuthOnly);
                var result=endpoint.Username=="root"
                    ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(9))
                    : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(9));
                Guard();
                if(!TryTarget(out var current) || current!=identity)
                    throw new InvalidOperationException("Mailbox identity changed.");
                if(result.ExitCode!=0)
                {
                    if(result.ExitCode==2 && PrimaryMailboxOfflineClient.ReviewFailureGuidance(result.StdOut) is { } guidance)
                        throw new PrimaryMailboxReviewRefusedException(guidance);
                    throw new InvalidOperationException("No-mail AUTH was not verified.");
                }
                string sha=PrimaryMailboxOfflineClient.ParseAuthOnly(result.StdOut,nonce);
                report.Text=TargetDescription(identity)+Environment.NewLine+
                    "Runtime SHA-256: "+sha+Environment.NewLine+
                    "PASS: installed identity and Microsoft 365 SMTP AUTH XOAUTH2 observed."+
                    Environment.NewLine+"No mail submitted; no configuration, service or queue operation requested."+
                    Environment.NewLine+"Not a route Apply approval, a Postfix pipe test or inbox delivery evidence.";
                status.ForeColor=Color.SeaGreen;status.Text="SMTP AUTH verified; no mail sent.";
                WriteLine("Primary mailbox no-mail SMTP AUTH verified. No route change requested.");
            }
            catch(Exception ex)
            {
                status.ForeColor=Color.DarkOrange;status.Text="SMTP AUTH refused or unverified. No mail submission requested.";
                report.Text=ex is PrimaryMailboxReviewRefusedException refusal?refusal.Guidance:
                    "Review active Linux identity and M365 configuration, then repeat the independent diagnostic. ("+ex.GetType().Name+")";
            }
            finally{busy=false;Update();}
        };
        enforcingReview.Click+=async (_,_) =>
        {
            if(!enforcingReview.Enabled || !TryTarget(out var identity))return;
            if(!ConfirmDestructive("SELinux Enforcing | diagnostic review only",
                TargetDescription(identity)+Environment.NewLine+
                "Check exact native configuration and prospective recovery labels, stopped single instance, empty queue, "+
                "active runtime and Microsoft 365 SMTP AUTH. No Apply, service start, mail, policy change or relabel. "+
                "Keep exclusive maintenance in force. The result cannot authorize Apply.",
                PrimaryMailboxOfflineClient.EnforcingReview,dialog))return;
            ClearReview();ClearInspection();Update();
            await RunAsync("Reviewing native SELinux policy and Postfix migration candidate...",async () =>
            {
                string nonce=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                Guard();
                string script=EmbeddedAssets.BuildPrimaryMailboxEnforcingReview(identity.Mailbox,identity.Tenant,identity.Client,
                    nonce,PrimaryMailboxOfflineClient.EnforcingReview);
                var result=endpoint.Username=="root"
                    ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(9))
                    : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(9));
                Guard();
                if(!TryTarget(out var current) || current!=identity)
                    throw new InvalidOperationException("Mailbox identity changed.");
                if(result.ExitCode!=0)
                {
                    if(result.ExitCode==2 && PrimaryMailboxOfflineClient.ReviewFailureGuidance(result.StdOut) is { } guidance)
                        throw new PrimaryMailboxReviewRefusedException(guidance);
                    throw new InvalidOperationException("Native Enforcing review was not verified.");
                }
                var evidence=PrimaryMailboxOfflineClient.ParseEnforcingReview(result.StdOut,nonce);
                report.Text=TargetDescription(identity)+Environment.NewLine+
                    "Diagnostic SHA-256: "+evidence.Diagnostic+Environment.NewLine+
                    "Runtime SHA-256: "+evidence.Runtime+Environment.NewLine+
                    "PASS: native Enforcing configuration and recovery policy review; no-mail SMTP AUTH observed."+
                    Environment.NewLine+"No configuration or policy change; Apply/Start are not enabled by this review.";
                status.ForeColor=Color.SeaGreen;status.Text="Enforcing review verified. Diagnostic only; no Apply approval.";
                WriteLine("Primary mailbox native Enforcing diagnostic verified; no Apply approval.");
            });
        };
        review.Click+=async (_,_) =>
        {
            if(!review.Enabled || !TryTarget(out var identity)) return;
            bool labeled=enforcingMode.Checked;
            ClearReview();ClearInspection();Update();
            if(!ConfirmDestructive(labeled?"Review Enforcing PEM transaction":"Review primary mailbox and SMTP AUTH",
                TargetDescription(identity)+Environment.NewLine+
                (labeled?"Experimental lab only. Verify native SELinux labels and active PEM identity; no TPM fallback. ":"Use the exact installed PEM or managed TPM2 identity. ")+
                "Authenticate to Microsoft 365 as m365mailer. No message will be submitted. Confirm exclusive offline maintenance.",
                labeled?PrimaryMailboxOfflineClient.EnforcingPlan:PrimaryMailboxOfflineClient.Auth,dialog)) return;
            await RunAsync("Reviewing installed runtime, SMTP AUTH and native Postfix candidate...",async () =>
            {
                var result=labeled?await LinuxAsync("enforcing-plan",identity,null,PrimaryMailboxOfflineClient.EnforcingPlan):
                    await LinuxAsync("review",identity,null,PrimaryMailboxOfflineClient.Auth);
                if(!TryTarget(out var current) || current!=identity) throw new InvalidOperationException("Mailbox identity changed.");
                recovery.Text=result.Sha;
                approved=result;approvedIdentity=identity;
                report.Text=TargetDescription(identity)+Environment.NewLine+
                    "Review SHA-256: "+result.Sha+Environment.NewLine+"Runtime SHA-256: "+result.RuntimeSha+
                    Environment.NewLine+"Proposed: default_transport and relay_transport = m365xoauth2:"+
                    Environment.NewLine+"Clear prior relayhost; add dedicated pipe and reviewed limits."+
                    Environment.NewLine+"Native comparison and no-mail SMTP AUTH observed. No delivery test."+
                    Environment.NewLine+"Retain the review SHA before the separate Apply.";
                status.Text="Reviewed; no configuration change or mail submission.";
                status.ForeColor=Color.SeaGreen;
            });
        };
        apply.Click+=async (_,_) =>
        {
            if(!apply.Enabled || approved is not { } plan || !TryTarget(out var identity) ||
                approvedIdentity!=identity || recovery.Text.Trim()!=plan.Sha) return;
            bool labeled=enforcingMode.Checked;
            if(!ConfirmDestructive(labeled?"Apply stopped Enforcing PEM route (lab only)":"Apply primary Postfix single-mailbox route",
                TargetDescription(identity)+Environment.NewLine+
                "Recovery SHA-256: "+plan.Sha+Environment.NewLine+
                "This changes main.cf and master.cf and affects ALL mail using the default/relay outbound transport. "+
                "From and envelope sender will be rewritten. Approve fresh SMTP AUTH without message submission, "+
                "exact backup and the two-file transition. Keep Postfix stopped. Do not use a production host before acceptance testing.",
                labeled?PrimaryMailboxOfflineClient.EnforcingApply:PrimaryMailboxOfflineClient.Apply,dialog)) return;
            await RunAsync("Repeating the review and applying the offline route...",async () =>
            {
                if(!TryTarget(out var current) || current!=identity || approved?.Sha!=plan.Sha ||
                    recovery.Text.Trim()!=plan.Sha) throw new InvalidOperationException("Approval context changed.");
                Guard();
                ClearReview();ClearInspection();
                mutationAttempted=true;
                WriteLine("Primary mailbox offline Apply requested. Recovery SHA-256: "+plan.Sha+
                    ". Keep Postfix stopped until inspected.");
                if(labeled)
                    await LinuxAsync("enforcing-apply",identity,plan.Sha,PrimaryMailboxOfflineClient.EnforcingApply,PrimaryMailboxOfflineClient.Auth);
                else
                    await LinuxAsync("apply",identity,plan.Sha,PrimaryMailboxOfflineClient.Apply,PrimaryMailboxOfflineClient.Auth);
                report.Text="Applied offline; Postfix remains stopped."+Environment.NewLine+
                    "Recovery: /var/lib/linuxmailrelay365-primary-mailbox-recovery/"+plan.Sha+
                    Environment.NewLine+"Inspect backup to verify the exact current pair. "+
                    (labeled?"Inspect and separately reverify the Enforcing candidate before controlled Start. The running-route delivery probe is not yet enabled for this mode.":
                        "Native postfix check and service start are separate administrator tasks; delivery remains unverified.");
                status.Text="Applied offline. Inspect backup before any further action.";
                status.ForeColor=Color.SeaGreen;
            });
        };
        inspect.Click+=async (_,_) =>
        {
            if(!inspect.Enabled) return;
            string sha=recovery.Text.Trim();
            ClearReview();ClearInspection();Update();
            await RunAsync("Inspecting exact recovery pair and maintenance state...",async () =>
            {
                var result=enforcingMode.Checked?await LinuxAsync("enforcing-inspect",null,sha,null):
                    await LinuxAsync("inspect-backup",null,sha,null);
                inspectedSha=sha;inspectedPhase=result.Phase;
                report.Text="Recovery SHA-256: "+sha+Environment.NewLine+
                    "Observed phase: "+result.Phase+Environment.NewLine+
                    (result.Phase switch {
                        "before"=>"Original pair and native snapshot observed. Restore is not necessary.",
                        "after"=>"Applied pair and native snapshot observed. No delivery or service-start authorization.",
                        _=>"Interrupted pair: original main.cf, new master.cf. Do not start Postfix. Restore is available."
                    });
                status.Text="Recovery phase observed; no configuration change.";
                status.ForeColor=result.Phase=="pipe_only"?Color.DarkOrange:Color.SeaGreen;
            });
        };
        verifyApplied.Click+=async (_,_) =>
        {
            if(!verifyApplied.Enabled || inspectedSha is not { } sha || inspectedPhase!="after" ||
                recovery.Text.Trim()!=sha || !TryTarget(out var identity)) return;
            bool labeled=enforcingMode.Checked;
            ClearVerified();Update();
            if(!ConfirmDestructive(labeled?"Reverify applied Enforcing PEM route":"Reverify applied primary mailbox",
                TargetDescription(identity)+Environment.NewLine+"Recovery SHA-256: "+sha+Environment.NewLine+
                "Recheck the exact applied configuration and original installed runtime, with fresh SMTP AUTH. "+
                "No service start, configuration change or message submission.",
                labeled?PrimaryMailboxOfflineClient.EnforcingVerify:PrimaryMailboxOfflineClient.Auth,dialog)) return;
            await RunAsync("Rechecking applied configuration and SMTP AUTH...",async () =>
            {
                if(inspectedSha!=sha || inspectedPhase!="after" || recovery.Text.Trim()!=sha ||
                    !TryTarget(out var current) || current!=identity)
                    throw new InvalidOperationException("Verification context changed.");
                var result=labeled?await LinuxAsync("enforcing-verify",identity,sha,PrimaryMailboxOfflineClient.EnforcingVerify):
                    await LinuxAsync("verify-applied",identity,sha,PrimaryMailboxOfflineClient.Auth);
                verifiedApplied=result;verifiedIdentity=identity;
                report.Text=TargetDescription(identity)+Environment.NewLine+"Recovery SHA-256: "+sha+
                    Environment.NewLine+"Runtime SHA-256: "+result.RuntimeSha+
                    Environment.NewLine+"Applied pair, native snapshot and original runtime reverified. Fresh no-mail SMTP AUTH observed."+
                    Environment.NewLine+"Postfix remains stopped. Check / Start requires separate approval; delivery remains unverified.";
                status.Text="Applied route reverified offline; service start and delivery not tested.";
                status.ForeColor=Color.SeaGreen;
            });
        };
        start.Click+=async (_,_) =>
        {
            if(!start.Enabled || verifiedApplied is not { } evidence || !TryTarget(out var identity) ||
                verifiedIdentity!=identity || inspectedPhase!="after" || inspectedSha!=evidence.Sha ||
                recovery.Text.Trim()!=evidence.Sha) return;
            bool labeled=enforcingMode.Checked;
            if(!ConfirmDestructive(labeled?"Check and start Enforcing PEM route (lab only)":"Check and start primary Postfix",
                TargetDescription(identity)+Environment.NewLine+"Recovery SHA-256: "+evidence.Sha+Environment.NewLine+
                "Keep all external and local submissions blocked. This repeats fresh SMTP AUTH and "+
                "runs native postfix check (may repair metadata), then starts postfix.service. "+
                "Existing listeners may become active. Queue activity and delivery are not verified. "+
                "A timeout may leave the service running; no automatic stop or rollback will be attempted. "+
                "Use only on a controlled test host until acceptance is complete.",
                labeled?PrimaryMailboxOfflineClient.EnforcingStart:PrimaryMailboxOfflineClient.Start,dialog)) return;
            await RunAsync("Rechecking the reviewed route, native Postfix check and controlled startup...",async () =>
            {
                if(verifiedApplied!=evidence || verifiedIdentity!=identity || !TryTarget(out var current) ||
                    current!=identity || recovery.Text.Trim()!=evidence.Sha || inspectedPhase!="after" ||
                    inspectedSha!=evidence.Sha) throw new InvalidOperationException("Startup approval changed.");
                Guard();
                // Mark before SSH: a lost response cannot prove the service did not start.
                startAttempted=true;
                mutationAttempted=true;
                ClearReview();ClearInspection();Update();
                WriteLine("Primary mailbox controlled Start requested. Recovery SHA-256: "+evidence.Sha+
                    ". Service and queue state must be checked after any uncertainty.");
                var result=labeled?await LinuxAsync("enforcing-start",identity,evidence.Sha,PrimaryMailboxOfflineClient.EnforcingStart,PrimaryMailboxOfflineClient.Auth):
                    await LinuxAsync("start",identity,evidence.Sha,PrimaryMailboxOfflineClient.Start,PrimaryMailboxOfflineClient.Auth);
                if(result.RuntimeSha!=evidence.RuntimeSha)
                    throw new InvalidDataException("Startup runtime receipt differs from the verified runtime.");
                report.Text=TargetDescription(identity)+Environment.NewLine+"Recovery SHA-256: "+result.Sha+
                    Environment.NewLine+"Runtime SHA-256: "+result.RuntimeSha+
                    Environment.NewLine+"Native check, active service and applied configuration observed."+
                    Environment.NewLine+"No delivery test; external submissions and queue activity not verified."+
                    Environment.NewLine+"Close and rediscover. Offline operations remain locked.";
                status.Text="Postfix running observed; actual mail delivery not verified.";
                status.ForeColor=Color.SeaGreen;
            });
        };
        restore.Click+=async (_,_) =>
        {
            if(!restore.Enabled || inspectedSha is not { } sha || recovery.Text.Trim()!=sha ||
                inspectedPhase is not ("after" or "pipe_only")) return;
            string phase=inspectedPhase;
            bool labeled=enforcingMode.Checked;
            if(!ConfirmDestructive(labeled?"Restore exact Enforcing backup":"Restore original primary Postfix configuration",
                "Host: "+endpoint.Host+":"+endpoint.Port+Environment.NewLine+
                "Recovery SHA-256: "+sha+Environment.NewLine+"Observed phase: "+phase+Environment.NewLine+
                "Restore the exact backed-up main.cf and master.cf. No Microsoft 365 authentication required. "+
                "Unrelated changes will be refused. Keep Postfix stopped.",
                labeled?PrimaryMailboxOfflineClient.EnforcingRestore:PrimaryMailboxOfflineClient.Restore,dialog)) return;
            await RunAsync("Restoring the verified original configuration...",async () =>
            {
                if(inspectedSha!=sha || inspectedPhase!=phase || recovery.Text.Trim()!=sha)
                    throw new InvalidOperationException("Recovery selection changed.");
                Guard();
                ClearReview();ClearInspection();
                mutationAttempted=true;
                WriteLine("Primary mailbox offline Restore requested. Recovery SHA-256: "+sha);
                if(labeled)await LinuxAsync("enforcing-restore",null,sha,PrimaryMailboxOfflineClient.EnforcingRestore);
                else await LinuxAsync("restore",null,sha,PrimaryMailboxOfflineClient.Restore);
                report.Text="Original configuration pair restored and native readback verified."+Environment.NewLine+
                    "Recovery SHA-256: "+sha+Environment.NewLine+"Postfix remains stopped. Reinspect before administrator start.";
                status.Text="Restore verified. Service not started.";
                status.ForeColor=Color.SeaGreen;
            });
        };
        foreach(var field in new[]{sender,tenantInput,appInput})
            field.TextChanged+=(_,_)=>{ClearReview();Update();};
        recovery.TextChanged+=(_,_)=>{ClearReview();ClearInspection();Update();};
        maintenance.CheckedChanged+=(_,_)=>{ClearReview();ClearInspection();Update();};
        enforcingMode.CheckedChanged+=(_,_)=>{ClearReview();ClearInspection();recovery.Clear();Update();};
        copy.Click+=(_,_)=>{
            if(!copy.Enabled) return;
            try { Clipboard.SetText(recovery.Text.Trim()); }
            catch(System.Runtime.InteropServices.ExternalException) { status.Text="Clipboard unavailable; copy the SHA manually."; }
        };
        dialog.FormClosing+=(_,e)=>{if(busy)e.Cancel=true;};
        layout.Controls.Add(intro,0,0);layout.Controls.Add(inputs,0,1);
        layout.Controls.Add(maintenance,0,2);layout.Controls.Add(recoveryPanel,0,3);
        layout.Controls.Add(status,0,4);layout.Controls.Add(report,0,5);layout.Controls.Add(actions,0,6);
        dialog.Controls.Add(layout);dialog.CancelButton=close;Update();
        try { dialog.ShowDialog(this); }
        finally
        {
            if(mutationAttempted)
            {
                // Allow inspection/restore in the bound modal session, then
                // invalidate prior discovery for other application workflows.
                discoveredMailIdentity=null;
                inspectedServerIdentity=null;
                existingSmtpAuditIdentity=null;
                inspectedHostIdentity=null;
            }
        }
        return Task.CompletedTask;
    }
}
