using System.Drawing;
using System.Security.Cryptography;
using Microsoft365Auth;
using System.Text;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    // Doctor remains read-only. This separate dialog can request one exact
    // mailbox-policy write using the existing reviewed Exchange manager.
    private bool OpenConfigurationRepairPlan(Form owner,ConfiguredOAuthIdentity chosen,
        CloudObjectsInventory inventory,ActiveOAuthCertificateAudit? comparison,DateTimeOffset observedAt,Action guard)
    {
        var plan=ConfigurationRepairPlan.Build(chosen,inventory,comparison,observedAt);
        void Guard()
        {
            guard();
            var now=DateTimeOffset.UtcNow;
            if(!ConfigurationDoctor.IsCurrent(observedAt,now))
                throw new InvalidOperationException("Repair plan expired; refresh Doctor.");
        }
        Guard();
        using var dialog=new Form {Text="Microsoft 365 | Configuration Repair Plan",StartPosition=FormStartPosition.CenterParent,
            AutoScaleMode=AutoScaleMode.Dpi,ClientSize=PreferredDialogSize(Screen.FromControl(owner).WorkingArea.Size,DeviceDpi,1080,680),
            MinimumSize=PreferredDialogSize(Screen.FromControl(owner).WorkingArea.Size,DeviceDpi,500,400)};
        var layout=new TableLayoutPanel {Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=4};
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var header=new Label {AutoSize=true,Dock=DockStyle.Fill,
            Text="Tenant: "+plan.Tenant+" | App: "+plan.Client+Environment.NewLine+"Mailbox: "+plan.Mailbox+
                Environment.NewLine+"Prioritized recommendations. Each supported mailbox policy or scoped RBAC change requires fresh review. No broad grants, certificate replacement or mail."};
        var grid=new DataGridView {Dock=DockStyle.Fill,ReadOnly=true,AllowUserToAddRows=false,AllowUserToDeleteRows=false,
            RowHeadersVisible=false,AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill,
            AutoSizeRowsMode=DataGridViewAutoSizeRowsMode.AllCells};
        grid.DefaultCellStyle.WrapMode=DataGridViewTriState.True;
        foreach(var col in new[]{("Priority",15),("Check",22),("Recommended action",43),("Mode",20)})
        {
            int i=grid.Columns.Add(col.Item1,col.Item1);grid.Columns[i].FillWeight=col.Item2;
            grid.Columns[i].SortMode=DataGridViewColumnSortMode.NotSortable;
        }
        foreach(var item in plan.Items)
        {
            int i=grid.Rows.Add(item.Priority,item.Check,item.Action,item.Mode);
            if(!SystemInformation.HighContrast && item.Mode is ("Reviewed mailbox change" or "Reviewed scoped RBAC change" or "Guided certificate recovery"))
                grid.Rows[i].Cells[3].Style.ForeColor=Color.DarkOrange;
        }
        var status=new Label {AutoSize=true,Dock=DockStyle.Fill,
            Text=plan.CanReviewMailboxSmtp || plan.CanReviewScopedRbac || plan.CanRecoverCertificate?"A targeted repair can be reviewed. No change has been approved.":
                "No supported automatic repair is established by this observation."};
        var repair=new Button {Text="Review mailbox SMTP change...",AutoSize=true,Enabled=plan.CanReviewMailboxSmtp};
        var scope=new Button {Text="Review scoped Exchange RBAC...",AutoSize=true,Enabled=plan.CanReviewScopedRbac};
        var recover=new Button {Text="Recover certificate registration...",AutoSize=true,Enabled=plan.CanRecoverCertificate};
        var copy=new Button {Text="Copy plan",AutoSize=true};
        var close=new Button {Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        var buttons=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        buttons.Controls.AddRange([repair,scope,recover,copy,close]);
        bool running=false,attempted=false,invalid=false;
        void Update()
        {
            repair.Enabled=!running && !attempted && !invalid && plan.CanReviewMailboxSmtp;
            scope.Enabled=!running && !attempted && !invalid && plan.CanReviewScopedRbac;
            recover.Enabled=!running && !attempted && !invalid && plan.CanRecoverCertificate;
            copy.Enabled=!running && !attempted && !invalid;close.Enabled=!running;
        }
        using var expiryTimer=new System.Windows.Forms.Timer {Interval=1000};
        expiryTimer.Tick+=(_,_)=>{
            if(running || attempted || invalid)return;
            try{Guard();}
            catch(Exception)
            {
                invalid=true;
                status.ForeColor=Color.DarkOrange;
                status.Text="Repair plan expired or selection changed. Close to refresh Doctor. No write requested.";
                Update();
            }
        };
        dialog.FormClosing+=(_,e)=>{if(running)e.Cancel=true;};
        dialog.Shown+=(_,_)=>expiryTimer.Start();
        copy.Click+=(_,_)=>{
            try
            {
                Guard();
                var report=new StringBuilder("Configuration Repair Plan | not applied | ").AppendLine(observedAt.ToString("u")).AppendLine(header.Text);
                foreach(var row in plan.Items)report.AppendLine().AppendLine(row.Priority+" | "+row.Check+" | "+row.Mode).AppendLine(row.Action);
                Clipboard.SetText(report.ToString());
            }
            catch(Exception){status.Text="Plan expired or clipboard unavailable. Refresh Doctor if needed.";}
        };
        repair.Click+=async (_,_)=>{
            if(!repair.Enabled)return;
            running=true;Update();
            status.Text="Reading exact Exchange mailbox and current SMTP policy...";
            const string displayName="Configuration Doctor";
            try
            {
                Guard();
                var preview=await RunPrimaryCloudMailboxAsync(chosen.Tenant,chosen.Certificate.Mailbox,displayName,"Inspect");
                Guard();
                if(!plan.AcceptsPreview(preview))
                {
                    invalid=true;
                    throw new InvalidDataException("Exact mailbox or policy differs from Doctor; refresh.");
                }
                string previous=preview.MailboxPolicy=="inherit"?"null (inherit organization policy)":"true (disabled)";
                if(!ConfirmDestructive("Review mailbox-only SMTP AUTH change",
                    "Tenant: "+chosen.Tenant+Environment.NewLine+"Mailbox: "+preview.Address+
                    Environment.NewLine+"Mailbox GUID: "+preview.MailboxGuid+Environment.NewLine+"Type: "+preview.Kind+
                    Environment.NewLine+"Current organization policy: "+preview.OrganizationPolicy+
                    Environment.NewLine+"Current SmtpClientAuthenticationDisabled: "+previous+
                    Environment.NewLine+"Proposed SmtpClientAuthenticationDisabled: false (enabled)"+
                    Environment.NewLine+"Reviewed plan SHA-256: "+preview.PlanSha+Environment.NewLine+
                    "This is a mailbox-local override, not an OAuth-only restriction. It may permit other authentication methods depending on tenant controls. "+
                    "Do not proceed unless this mailbox and its security policy authorize SMTP AUTH. "+
                    "No tenant policy, grant, role, certificate or Linux setting will be changed. No automatic retry or rollback. "+
                    "If rollback is required, independently review the exact mailbox and restore the previous value.",
                    "ENABLE_REVIEWED_MAILBOX_SMTP",dialog))
                {
                    status.Text="Cancelled; no write requested.";return;
                }
                Guard();
                if(!plan.AcceptsPreview(preview))throw new InvalidDataException("Mailbox review changed.");
                attempted=true;Update();
                status.Text="Applying the reviewed mailbox-only policy and checking readback...";
                var result=await RunPrimaryCloudMailboxAsync(chosen.Tenant,chosen.Certificate.Mailbox,displayName,"EnableSmtp",preview);
                Guard();
                if(result.MailboxGuid!=preview.MailboxGuid || result.Address!=preview.Address ||
                    result.Kind!=preview.Kind || result.MailboxPolicy!="enabled" || result.EffectivePolicy!="enabled")
                    throw new InvalidDataException("Mailbox policy write unverified.");
                status.Text="Mailbox-only SMTP AUTH enabled and read back. Previous local setting: "+previous+
                    ". Close to refresh Doctor. Live AUTH and delivery remain untested.";
                status.ForeColor=Color.SeaGreen;
            }
            catch(Exception)
            {
                invalid=true;
                status.Text=attempted?"Write outcome unverified. No automatic retry. Close to refresh and inspect the actual mailbox policy before another change.":
                    "Fresh preview not verified or expired. No write requested. Close to refresh Doctor.";
                status.ForeColor=Color.DarkOrange;
            }
            finally{running=false;Update();}
        };
        recover.Click+=async (_,_)=>{
            if(!recover.Enabled || plan.CertificateAppObject is not Guid appObject)return;
            running=true;Update();
            try
            {
                Guard();
                attempted=await OpenCertificateRegistrationRecoveryAsync(dialog,chosen,appObject,Guard);
                if(attempted)status.Text="Certificate handoff or changed cloud observation. Close to refresh Doctor before another repair.";
            }
            catch(Exception)
            {
                invalid=true;status.Text="Certificate recovery unavailable or expired. No application write requested by this tool. Refresh Doctor.";
                status.ForeColor=Color.DarkOrange;
            }
            finally{running=false;Update();}
        };
        scope.Click+=async (_,_)=>{
            if(!scope.Enabled || plan.ScopeEnterprise is not Guid enterprise)return;
            running=true;Update();
            var endpoint=Endpoint();
            string bootstrapField=entraSignInClientId.Text.Trim();
            void ValidateContext()
            {
                Guard();RequireSameArchiveConnection(endpoint);
                if(bootstrapField!=entraSignInClientId.Text.Trim())
                    throw new InvalidOperationException("Graph sign-in context changed.");
            }
            async Task CheckLinux()
            {
                ValidateContext();
                string script=EmbeddedAssets.BuildActiveOAuthCertificateBundle(chosen.Certificate.Target);
                var reply=endpoint.Username=="root"
                    ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromSeconds(150))
                    : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromSeconds(150));
                ValidateContext();
                if(reply.ExitCode!=0)throw new InvalidDataException("Linux identity unverified.");
                var current=ActiveOAuthCertificateAudit.Discover(reply.StdOut,chosen.Certificate.Target,DateTimeOffset.UtcNow);
                if(current.Tenant!=chosen.Tenant || current.Client!=chosen.Client ||
                    current.Certificate.Mailbox!=chosen.Certificate.Mailbox || current.Certificate.Sha256!=plan.CertificateSha)
                    throw new InvalidDataException("Installed OAuth identity changed.");
            }
            async Task CheckGraph()
            {
                ValidateContext();
                Guid bootstrap=ApprovedGraphPublicClientId();
                var graph=await WithNativeMicrosoftSignInAsync((show,ct)=>
                    EntraGraphInventoryClient.InspectAsync(chosen.Tenant,chosen.Client,bootstrap,show,ct,inspectSmtpGrant:true),
                    signInOwner:dialog);
                ValidateContext();
                if(!plan.AcceptsScopeGraph(graph,DateTimeOffset.UtcNow))
                    throw new InvalidDataException("Exact Graph application, public certificate, account state or direct grant changed.");
            }
            try
            {
                status.Text="Rechecking Linux and Entra application identity...";
                await CheckLinux();await CheckGraph();await CheckLinux();
                var req=new MultiMailboxSmtpScopeRequest(chosen.Tenant,chosen.Client,enterprise,plan.Mailbox,
                    Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant(),false);
                status.Text="Previewing exact single-mailbox Exchange scope...";
                await ExchangePowerShell.EnsureAvailableAsync();ValidateContext();
                var preview=await RunMailboxSmtpScopeAsync(req,null,ValidateContext);
                if(!plan.AcceptsScopePreview(req,preview))
                    throw new InvalidDataException("Scope preview differs from the Doctor observation.");
                if(!ConfirmDestructive("Review single-mailbox Exchange SMTP authorization",
                    preview.Describe(req)+Environment.NewLine+Environment.NewLine+
                    "This adds only the reviewed single-mailbox role. If the Exchange principal is proven absent it will be registered. "+
                    "SMTP AUTH policy remains unchanged. This does not prove exclusive access; other permissions may exist. "+
                    "Do not create access unless the application is authorized to send as this mailbox. No automatic retry or rollback.",
                    MultiMailboxSmtpScopeRequest.Confirmation,dialog))
                {
                    status.Text="Cancelled; no write requested.";return;
                }
                await CheckLinux();await CheckGraph();await CheckLinux();ValidateContext();
                if(!plan.AcceptsScopePreview(req,preview))throw new InvalidDataException("Scope review changed.");
                attempted=true;Update();
                status.Text="Applying reviewed Exchange scope and checking exact assignment...";
                var result=await RunMailboxSmtpScopeAsync(req,preview,ValidateContext);
                await CheckLinux();ValidateContext();
                if(result!=preview)throw new InvalidDataException("Scope readback unverified.");
                status.Text="Reviewed Exchange principal and single-mailbox SMTP RBAC assignment verified. "+
                    "SMTP AUTH policy unchanged. Close to refresh Doctor; live AUTH and delivery remain untested.";
                status.ForeColor=Color.SeaGreen;
            }
            catch(Exception)
            {
                invalid=true;
                status.Text=attempted?"Scoped Exchange write outcome unverified. No automatic retry. Inspect principal, scope and assignment before any further write.":
                    "Scoped repair preview refused or expired. No write requested. Close to refresh Doctor.";
                status.ForeColor=Color.DarkOrange;
            }
            finally{running=false;Update();}
        };
        void Wrap()
        {
            var size=new Size(Math.Max(200,dialog.ClientSize.Width-36),0);
            header.MaximumSize=size;status.MaximumSize=size;
        }
        dialog.ClientSizeChanged+=(_,_)=>Wrap();Wrap();
        layout.Controls.Add(header,0,0);layout.Controls.Add(grid,0,1);layout.Controls.Add(status,0,2);layout.Controls.Add(buttons,0,3);
        dialog.Controls.Add(layout);dialog.CancelButton=close;Update();dialog.ShowDialog(owner);
        expiryTimer.Stop();
        return attempted || invalid;
    }
}
