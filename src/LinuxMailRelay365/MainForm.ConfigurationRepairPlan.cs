using System.Drawing;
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
            if(now<observedAt || now-observedAt>TimeSpan.FromMinutes(5))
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
                Environment.NewLine+"Prioritized recommendations. A fresh review is required for the one supported mailbox change. No automatic grants, certificate replacement or mail."};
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
            if(!SystemInformation.HighContrast && item.Mode=="Reviewed mailbox change")
                grid.Rows[i].Cells[3].Style.ForeColor=Color.DarkOrange;
        }
        var status=new Label {AutoSize=true,Dock=DockStyle.Fill,
            Text=plan.CanReviewMailboxSmtp?"Mailbox SMTP AUTH is disabled. Review the exact mailbox before changing it.":
                "No supported automatic repair is established by this observation."};
        var repair=new Button {Text="Review mailbox SMTP change...",AutoSize=true,Enabled=plan.CanReviewMailboxSmtp};
        var copy=new Button {Text="Copy plan",AutoSize=true};
        var close=new Button {Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        var buttons=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        buttons.Controls.AddRange([repair,copy,close]);
        bool running=false,attempted=false,invalid=false;
        void Update()
        {
            repair.Enabled=!running && !attempted && !invalid && plan.CanReviewMailboxSmtp;
            copy.Enabled=!running && !attempted && !invalid;close.Enabled=!running;
        }
        dialog.FormClosing+=(_,e)=>{if(running)e.Cancel=true;};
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
                    ". Close and refresh Doctor. Live AUTH and delivery remain untested.";
                status.ForeColor=Color.SeaGreen;
            }
            catch(Exception)
            {
                invalid=true;
                status.Text=attempted?"Write outcome unverified. No automatic retry. Close and inspect the actual mailbox policy before another change.":
                    "Fresh preview not verified or expired. No write requested. Close and refresh Doctor.";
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
        return attempted;
    }
}
