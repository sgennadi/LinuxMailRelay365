using System.Drawing;
using System.Text;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private sealed record DoctorSnapshot(CloudObjectsInventory Inventory,ActiveOAuthCertificateAudit Comparison,
        DateTimeOffset ObservedAt,IReadOnlyList<ConfigurationDoctorFinding> Rows);

    private async Task OpenConfigurationDoctorAsync()
    {
        var chosen=CurrentChosenConfiguredOAuth() ??
            throw new InvalidOperationException("Select the exact installed OAuth identity first.");
        var endpoint=Endpoint();
        void GuardSelection()
        {
            RequireSameArchiveConnection(endpoint);
            if(!ReferenceEquals(SelectedConfiguredOAuthIdentity(),chosen) || mailTransport.SelectedIndex!=0)
                throw new InvalidOperationException("OAuth selection changed. Refresh Linux discovery.");
        }
        void Guard()
        {
            GuardSelection();
            if(!ReferenceEquals(CurrentChosenConfiguredOAuth(),chosen))
                throw new InvalidOperationException("OAuth observation expired. Refresh diagnosis.");
        }
        Guard();
        using var modal=new Form {
            Text="Microsoft 365 Configuration Doctor | Read-only",StartPosition=FormStartPosition.CenterParent,
            AutoScaleMode=AutoScaleMode.Dpi,
            ClientSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,1080,700),
            MinimumSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,500,400)};
        var layout=new TableLayoutPanel {Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=5};
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var header=new Label {Dock=DockStyle.Fill,AutoSize=true,
            Text="Host: "+endpoint.Host+" | "+chosen.Certificate.Target+" | "+chosen.Certificate.Mailbox+
                Environment.NewLine+"Tenant: "+chosen.Tenant+" | App: "+chosen.Client+
                Environment.NewLine+"Read-only observation. Live AUTH and delivery are separate tests."};
        var grid=new DataGridView {Dock=DockStyle.Fill,ReadOnly=true,AllowUserToAddRows=false,
            AllowUserToDeleteRows=false,AllowUserToOrderColumns=false,RowHeadersVisible=false,
            AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill,AutoSizeRowsMode=DataGridViewAutoSizeRowsMode.AllCells};
        grid.DefaultCellStyle.WrapMode=DataGridViewTriState.True;
        foreach(var column in new[]{("Check",20),("State",13),("Since prior read",13),("Observation",27),("Recommended next step",27)})
        {
            int i=grid.Columns.Add(column.Item1,column.Item1);
            grid.Columns[i].FillWeight=column.Item2;
            grid.Columns[i].SortMode=DataGridViewColumnSortMode.NotSortable;
        }
        var status=new Label {Dock=DockStyle.Fill,AutoSize=true,Text="Reading exact installed identity and cloud configuration..."};
        var authStatus=new Label {Dock=DockStyle.Fill,AutoSize=true,Text="Session live SMTP AUTH: not tested. Inbox delivery not tested."};
        var refresh=new Button {Text="Refresh diagnosis",AutoSize=true};
        var authButton=new Button {Text="Test Microsoft 365 AUTH (no mail)...",AutoSize=true};
        var deliveryButton=new Button {Text="Open delivery test...",AutoSize=true};
        var repair=new Button {Text="Configuration Repair Plan...",AutoSize=true};
        var copy=new Button {Text="Copy diagnostic report",AutoSize=true};
        var close=new Button {Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        var buttons=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        buttons.Controls.AddRange([refresh,repair,authButton,deliveryButton,copy,close]);
        DoctorSnapshot? snapshot=null,lastSuccessful=null;
        ExistingOAuthAuthReview? authObservation=null;
        string? deliveryTarget=null;
        bool busy=false;
        void Update()
        {
            refresh.Enabled=close.Enabled=!busy;
            repair.Enabled=copy.Enabled=!busy && snapshot is not null;
            authButton.Enabled=deliveryButton.Enabled=repair.Enabled;
        }
        void Invalidate()
        {
            snapshot=null;authObservation=null;
            authStatus.Text="Session live SMTP AUTH: not tested. Inbox delivery not tested.";
            authStatus.ForeColor=SystemColors.ControlText;
            grid.Rows.Clear();
            ClearExistingOAuthReviewEvidence();cloudSnapshotSelection=null;
            Update();
        }
        async Task<(string Raw,ConfiguredOAuthIdentity Identity)> ReadLinux(bool refreshOnly=false)
        {
            void Check(){if(refreshOnly)GuardSelection();else Guard();}
            Check();
            string script=EmbeddedAssets.BuildActiveOAuthCertificateBundle(chosen.Certificate.Target);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromSeconds(150))
                : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromSeconds(150));
            Check();
            if(result.ExitCode!=0)throw new InvalidDataException("Installed OAuth identity unavailable.");
            var fresh=ActiveOAuthCertificateAudit.Discover(result.StdOut,chosen.Certificate.Target,DateTimeOffset.UtcNow);
            if(fresh.Tenant!=chosen.Tenant || fresh.Client!=chosen.Client ||
                fresh.Certificate.Target!=chosen.Certificate.Target ||
                fresh.Certificate.Mailbox!=chosen.Certificate.Mailbox ||
                fresh.Certificate.Sha256!=chosen.Certificate.Sha256)
                throw new InvalidDataException("Installed OAuth identity changed.");
            return (result.StdOut,fresh);
        }
        void AcceptFreshIdentity(ConfiguredOAuthIdentity fresh,bool refreshOnly=false)
        {
            if(refreshOnly)GuardSelection();else Guard();
            // Only an exact fresh Linux observation can renew the clock.
            // The selection-only guard never authorizes a write or AUTH.
            if(fresh.Tenant!=chosen.Tenant || fresh.Client!=chosen.Client ||
                fresh.Certificate.Target!=chosen.Certificate.Target ||
                fresh.Certificate.Mailbox!=chosen.Certificate.Mailbox ||
                fresh.Certificate.Sha256!=chosen.Certificate.Sha256 ||
                !ConfigurationDoctor.IsCurrent(fresh.Certificate.ObservedAt,DateTimeOffset.UtcNow))
                throw new InvalidDataException("Fresh installed identity not verified.");
            chosenConfiguredOAuth=fresh;chosen=fresh;
            Guard();
        }
        async Task RefreshSnapshotAsync(bool afterRepair)
        {
            if(busy)return;
            busy=true;
            // Never keep a prior result actionable while reading or after a
            // failed refresh. No write or retry of a repair is performed here.
            Invalidate();
            status.ForeColor=SystemColors.ControlText;
            status.Text=afterRepair?"Repair closed. Re-reading Linux, Entra and Exchange; no write will be retried.":
                "Reading exact Linux, Entra and Exchange configuration...";
            try
            {
                var first=await ReadLinux(refreshOnly:true);
                AcceptFreshIdentity(first.Identity,refreshOnly:true);
                WriteLine("Configuration Doctor: fresh Microsoft 365 read-only inventory; admin sign-in may be required.");
                var inventory=await QueryCloudObjectsAsync(chosen.Tenant,chosen.Client,inspectSmtpGrant:true,signInOwner:modal);
                GuardSelection();
                if(inventory.Tenant!=chosen.Tenant || inventory.Client!=chosen.Client)
                    throw new InvalidDataException("Configuration Doctor tenant or application mismatch.");
                var second=await ReadLinux(refreshOnly:true);
                var now=DateTimeOffset.UtcNow;
                var observed=ActiveOAuthCertificateAudit.Parse(second.Raw,chosen.Certificate.Target,
                    chosen.Tenant,chosen.Client,chosen.Certificate.Mailbox,inventory.Certificates,now);
                if(observed.Sha256!=chosen.Certificate.Sha256 || first.Identity.Certificate.Route!=observed.Route)
                    throw new InvalidDataException("Installed certificate or observed route changed.");
                var rows=ConfigurationDoctor.Build(chosen,inventory,observed,now);
                AcceptFreshIdentity(second.Identity,refreshOnly:true);
                var current=new DoctorSnapshot(inventory,observed,now,rows);
                var prior=lastSuccessful;
                int changed=0;
                foreach(var row in rows)
                {
                    var previous=prior?.Rows.SingleOrDefault(x=>x.Check==row.Check);
                    bool differs=previous is not null && previous!=row;
                    if(differs)changed++;
                    string change=previous is null?"—":!differs?"Unchanged":
                        previous!.State!=row.State?previous.State+" → "+row.State:"Details changed";
                    int index=grid.Rows.Add(row.Check,row.State,change,row.Detail,row.NextStep);
                    if(!SystemInformation.HighContrast)
                        grid.Rows[index].Cells[1].Style.ForeColor=row.State switch {
                            "Observed"=>Color.DarkGreen,"Review"=>Color.DarkOrange,_=>SystemColors.ControlText};
                }
                Guard();
                snapshot=lastSuccessful=current;
                int review=rows.Count(x=>x.State=="Review"),unknown=rows.Count(x=>x.State=="Unverified");
                status.Text="Read at "+now.ToString("u")+" | Review: "+review+" | Unverified: "+unknown+
                    (prior is null?"":" | Changed findings: "+changed+" (since "+prior.ObservedAt.ToString("u")+")")+
                    ". Configuration observations only; live AUTH and delivery require separate evidence.";
                status.ForeColor=review+unknown>0?Color.DarkOrange:SystemColors.ControlText;
            }
            catch(Exception)
            {
                Invalidate();
                status.ForeColor=Color.DarkOrange;
                status.Text="Fresh diagnosis unavailable or selection expired. Previous findings cleared. "+
                    "Refresh diagnosis, or close and re-read the installed Linux identity. "+
                    "No configuration change or automatic write retry was requested by refresh.";
                WriteLine("Configuration Doctor: fresh exact inventory unavailable; no prior findings retained as current.");
            }
            finally{busy=false;Update();}
        }
        DoctorSnapshot RequireSnapshot()
        {
            Guard();
            var current=snapshot??throw new InvalidOperationException("Fresh diagnosis required.");
            var now=DateTimeOffset.UtcNow;
            if(!ConfigurationDoctor.IsCurrent(current.ObservedAt,now))
                throw new InvalidOperationException("Diagnostic snapshot expired.");
            return current;
        }
        repair.Click+=async (_,_)=>{
            if(!repair.Enabled)return;
            try
            {
                var current=RequireSnapshot();
                bool needsRefresh;
                busy=true;Update();
                try
                {
                    needsRefresh=OpenConfigurationRepairPlan(modal,chosen,current.Inventory,current.Comparison,current.ObservedAt,Guard);
                }
                finally{busy=false;Update();}
                if(needsRefresh)
                    await RefreshSnapshotAsync(afterRepair:true);
            }
            catch(Exception)
            {
                Invalidate();
                status.ForeColor=Color.DarkOrange;
                status.Text="Repair review unavailable or expired. Refresh diagnosis before continuing.";
            }
        };
        async Task TestAuthAsync()
        {
            if(busy || !authButton.Enabled)return;
            busy=true;Update();
            authObservation=null;existingOAuthAuthReview=null;
            authStatus.ForeColor=SystemColors.ControlText;
            authStatus.Text="Session live SMTP AUTH: testing with explicit approval; no mail.";
            try
            {
                var current=RequireSnapshot();
                // Reuse the existing target-specific guarded diagnostic, not a
                // second independent implementation or implicit approval.
                if(chosen.Certificate.Target=="primary")
                    await TestChosenPrimaryOAuthAsync(showResult:false,owner:modal);
                else if(chosen.Certificate.Target=="sidecar")
                    await TestChosenSidecarOAuthAsync(showResult:false,owner:modal);
                else throw new InvalidOperationException("Unsupported OAuth target.");
                Guard();
                if(existingOAuthAuthReview is not { } evidence ||
                    !ReferenceEquals(evidence.Selection,chosen) ||
                    !PrimaryMailboxOfflineClient.IsSha(evidence.RuntimeSha))
                    throw new InvalidDataException("No exact SMTP AUTH evidence.");
                // An independent public identity sample after AUTH catches a
                // changed selection or route. This is not live pipe evidence.
                var after=await ReadLinux();
                if(after.Identity.Certificate.Route!=current.Comparison.Route ||
                    !ReferenceEquals(RequireSnapshot(),current))
                    throw new InvalidDataException("Diagnostic context changed during AUTH.");
                authObservation=evidence;
                authStatus.ForeColor=SystemInformation.HighContrast?SystemColors.ControlText:Color.SeaGreen;
                authStatus.Text="Session live SMTP AUTH: observed at "+evidence.ObservedAt.ToString("u")+
                    ". Postfix pipe and inbox delivery not tested.";
            }
            catch(OperationCanceledException)
            {
                existingOAuthAuthReview=null;
                authStatus.Text="Session live SMTP AUTH: cancelled or unverified. No automatic retry.";
            }
            catch(Exception)
            {
                Invalidate();
                authStatus.ForeColor=Color.DarkOrange;
                authStatus.Text="Session live SMTP AUTH: unverified. Refresh diagnosis before another test. No automatic retry.";
            }
            finally{busy=false;Update();}
        }
        async Task OpenDeliveryReviewAsync()
        {
            if(busy || !deliveryButton.Enabled)return;
            busy=true;Update();
            try
            {
                var current=RequireSnapshot();
                status.Text="Rechecking the installed identity before opening the independent delivery wizard...";
                var fresh=await ReadLinux();
                if(fresh.Identity.Certificate.Route!=current.Comparison.Route ||
                    !ReferenceEquals(RequireSnapshot(),current) ||
                    fresh.Identity.Certificate.Target is not ("primary" or "sidecar"))
                    throw new InvalidDataException("Delivery context changed.");
                // Refresh only the already selected identity. This is a
                // navigation handoff, not a submission or an Apply approval.
                AcceptFreshIdentity(fresh.Identity);
                deliveryTarget=chosen.Certificate.Target;
                Invalidate();
            }
            catch(Exception)
            {
                deliveryTarget=null;Invalidate();
                status.ForeColor=Color.DarkOrange;
                status.Text="Delivery context unverified or expired. Refresh diagnosis before opening the delivery wizard.";
            }
            finally{busy=false;Update();}
            if(deliveryTarget is not null)modal.Close();
        }
        deliveryButton.Click+=async (_,_)=>await OpenDeliveryReviewAsync();
        authButton.Click+=async (_,_)=>await TestAuthAsync();
        refresh.Click+=async (_,_)=>await RefreshSnapshotAsync(afterRepair:false);
        copy.Click+=(_,_)=>{
            try
            {
                var current=RequireSnapshot();
                var report=new StringBuilder("Microsoft 365 Configuration Doctor | read-only | ")
                    .AppendLine(current.ObservedAt.ToString("u")).AppendLine(header.Text);
                foreach(var row in current.Rows)report.AppendLine().AppendLine(row.Check+" | "+row.State)
                    .AppendLine(row.Detail).AppendLine(row.NextStep);
                if(authObservation is { } auth && ReferenceEquals(auth.Selection,chosen) &&
                    DateTimeOffset.UtcNow>=auth.ObservedAt &&
                    DateTimeOffset.UtcNow-auth.ObservedAt<=TimeSpan.FromMinutes(5))
                    report.AppendLine().AppendLine("Separate session AUTH observation: "+auth.ObservedAt.ToString("u"))
                        .AppendLine("Runtime SHA-256: "+auth.RuntimeSha)
                        .AppendLine("No mail submitted. Postfix pipe and inbox delivery not tested.");
                Clipboard.SetText(report.ToString());
            }
            catch(Exception)
            {
                status.ForeColor=Color.DarkOrange;
                status.Text="Clipboard unavailable or observation expired. Refresh diagnosis if required.";
            }
        };
        // Do not leave expired findings looking actionable. This timer
        // performs no network calls; Refresh remains a deliberate read.
        using var expiryTimer=new System.Windows.Forms.Timer {Interval=1000};
        expiryTimer.Tick+=(_,_)=>{
            if(busy || snapshot is null)return;
            bool current=ConfigurationDoctor.IsCurrent(snapshot.ObservedAt,DateTimeOffset.UtcNow);
            try{Guard();}catch(Exception){current=false;}
            if(!current)
            {
                Invalidate();status.ForeColor=Color.DarkOrange;
                status.Text="Diagnosis expired or selection changed. Refresh diagnosis for a new read; no automatic write or AUTH.";
            }
        };
        modal.FormClosing+=(_,e)=>{if(busy)e.Cancel=true;};
        modal.Shown+=async (_,_)=>{
            expiryTimer.Start();
            await RefreshSnapshotAsync(afterRepair:false);
        };
        void Wrap()
        {
            var size=new Size(Math.Max(200,modal.ClientSize.Width-36),0);
            header.MaximumSize=size;status.MaximumSize=size;authStatus.MaximumSize=size;
        }
        modal.ClientSizeChanged+=(_,_)=>Wrap();Wrap();
        layout.Controls.Add(header,0,0);layout.Controls.Add(grid,0,1);
        layout.Controls.Add(status,0,2);layout.Controls.Add(authStatus,0,3);layout.Controls.Add(buttons,0,4);
        modal.Controls.Add(layout);modal.CancelButton=close;Update();
        // Keep the main action's Task pending throughout the modal lifecycle.
        // All refreshes are serialized by the local busy guard.
        await Task.CompletedTask;
        modal.ShowDialog(this);
        expiryTimer.Stop();
        if(deliveryTarget is not null)
        {
            Guard();
            if(chosen.Certificate.Target!=deliveryTarget)
                throw new InvalidOperationException("Delivery target changed.");
            if(deliveryTarget=="primary")await OpenPrimaryMailboxDeliveryAsync();
            else if(deliveryTarget=="sidecar")await OpenSidecarMailboxDeliveryAsync();
            else throw new InvalidOperationException("Unsupported delivery target.");
        }
    }
}
