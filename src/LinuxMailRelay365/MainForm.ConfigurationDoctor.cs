using System.Drawing;
using System.Text;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private async Task OpenConfigurationDoctorAsync()
    {
        var chosen=CurrentChosenConfiguredOAuth() ??
            throw new InvalidOperationException("Select the exact installed OAuth identity first.");
        var endpoint=Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint);
            if(!ReferenceEquals(CurrentChosenConfiguredOAuth(),chosen) || mailTransport.SelectedIndex!=0)
                throw new InvalidOperationException("OAuth selection changed or expired. Refresh Linux discovery.");
        }
        Guard();
        WriteLine("Configuration Doctor: fresh Microsoft 365 read-only inventory; admin sign-in may be required.");
        var inventory=await QueryCloudObjectsAsync(chosen.Tenant,chosen.Client,inspectSmtpGrant:true);
        Guard();
        if(inventory.Tenant!=chosen.Tenant || inventory.Client!=chosen.Client)
            throw new InvalidDataException("Configuration Doctor tenant or application mismatch.");
        ActiveOAuthCertificateAudit? comparison=null;
        try
        {
            string script=EmbeddedAssets.BuildActiveOAuthCertificateBundle(chosen.Certificate.Target);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromSeconds(150))
                : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromSeconds(150));
            Guard();
            if(result.ExitCode==0)
            {
                var observed=ActiveOAuthCertificateAudit.Parse(result.StdOut,chosen.Certificate.Target,
                    chosen.Tenant,chosen.Client,chosen.Certificate.Mailbox,inventory.Certificates,DateTimeOffset.UtcNow);
                if(observed.Sha256!=chosen.Certificate.Sha256)
                    throw new InvalidDataException("Installed certificate changed.");
                comparison=observed;
            }
        }
        catch(Exception)
        {
            // Partial observation: do not label missing Linux evidence as a
            // certificate mismatch or print raw remote exceptions.
            WriteLine("Configuration Doctor: fresh Linux certificate comparison unavailable.");
        }
        Guard();
        var now=DateTimeOffset.UtcNow;
        var rows=ConfigurationDoctor.Build(chosen,inventory,comparison,now);
        using var modal=new Form {
            Text="Microsoft 365 Configuration Doctor | Read-only",StartPosition=FormStartPosition.CenterParent,
            AutoScaleMode=AutoScaleMode.Dpi,
            ClientSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,1080,700),
            MinimumSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,500,400)};
        var layout=new TableLayoutPanel {Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=3};
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var header=new Label {Dock=DockStyle.Fill,AutoSize=true,
            Text="Host: "+endpoint.Host+" | "+chosen.Certificate.Target+" | "+chosen.Certificate.Mailbox+
                Environment.NewLine+"Tenant: "+chosen.Tenant+" | App: "+chosen.Client+
                Environment.NewLine+"Read-only observation. No configuration change or mail sent. Live AUTH not tested."};
        var grid=new DataGridView {Dock=DockStyle.Fill,ReadOnly=true,AllowUserToAddRows=false,
            AllowUserToDeleteRows=false,AllowUserToOrderColumns=false,RowHeadersVisible=false,
            AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill,AutoSizeRowsMode=DataGridViewAutoSizeRowsMode.AllCells};
        grid.DefaultCellStyle.WrapMode=DataGridViewTriState.True;
        foreach(var column in new[]{("Check",23),("State",15),("Observation",30),("Recommended next step",32)})
        {
            int i=grid.Columns.Add(column.Item1,column.Item1);
            grid.Columns[i].FillWeight=column.Item2;
        }
        foreach(var row in rows)
        {
            int index=grid.Rows.Add(row.Check,row.State,row.Detail,row.NextStep);
            if(!SystemInformation.HighContrast)
                grid.Rows[index].Cells[1].Style.ForeColor=row.State switch {
                    "Observed"=>Color.DarkGreen,"Review"=>Color.DarkOrange,
                    _=>SystemColors.ControlText};
        }
        var repair=new Button {Text="Configuration Repair Plan...",AutoSize=true};
        var copy=new Button {Text="Copy diagnostic report",AutoSize=true};
        var close=new Button {Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        var buttons=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        buttons.Controls.AddRange([repair,copy,close]);
        repair.Click+=(_,_)=>{
            try
            {
                Guard();
                if(OpenConfigurationRepairPlan(modal,chosen,inventory,comparison,now,Guard))
                {
                    // A write was attempted, or the certificate handoff may lead
                    // to an external change. Do not display the old snapshot.
                    ClearExistingOAuthReviewEvidence();cloudSnapshotSelection=null;
                    modal.Close();
                }
            }
            catch(Exception)
            {
                MessageBox.Show(modal,"Repair plan unavailable or selection expired. Refresh Configuration Doctor.",
                    "Configuration Doctor",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }
        };
        copy.Click+=(_,_)=>{
            try
            {
                Guard();
                var report=new StringBuilder("Microsoft 365 Configuration Doctor | read-only | ")
                    .AppendLine(now.ToString("u")).AppendLine(header.Text);
                foreach(var row in rows)report.AppendLine().AppendLine(row.Check+" | "+row.State)
                    .AppendLine(row.Detail).AppendLine(row.NextStep);
                Clipboard.SetText(report.ToString());
            }
            catch(Exception)
            {
                MessageBox.Show(modal,"Clipboard unavailable or selection expired. Refresh the diagnostic.",
                    "Configuration Doctor",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }
        };
        void Wrap()=>header.MaximumSize=new Size(Math.Max(200,modal.ClientSize.Width-36),0);
        modal.ClientSizeChanged+=(_,_)=>Wrap();Wrap();
        layout.Controls.Add(header,0,0);layout.Controls.Add(grid,0,1);layout.Controls.Add(buttons,0,2);
        modal.Controls.Add(layout);modal.CancelButton=close;
        modal.ShowDialog(this);
    }
}
