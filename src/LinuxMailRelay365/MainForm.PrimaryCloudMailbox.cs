using System.Diagnostics;
using System.Drawing;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using Microsoft365Auth;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private Guid PrimaryCloudTenant()
    {
        if(discoveredTenants.Count>1 && tenantSelector.SelectedItem is not TenantOption)
            throw new ArgumentException("Select a Microsoft 365 tenant first.");
        if(!Guid.TryParse(tenant.Text.Trim(),out Guid id) || id==Guid.Empty ||
           (tenantSelector.SelectedItem is TenantOption chosen && chosen.Id!=id))
            throw new ArgumentException("An exact selected Tenant ID is required.");
        return id;
    }

    private async Task<PrimaryCloudMailboxReceipt> RunPrimaryCloudMailboxAsync(Guid selected,string address,string name,
        string phase,PrimaryCloudMailboxReceipt? approved=null,Guid client=default,Guid enterprise=default)
    {
        if(PrimaryCloudTenant()!=selected || !PrimaryCloudMailboxReceipt.ValidAddress(address) ||
            !PrimaryCloudMailboxReceipt.ValidName(name) || (phase!="Inspect")!=(approved is not null))
            throw new InvalidOperationException("Mailbox selection or approval changed.");
        if(approved is not null && !approved.CanReviewWrite)
            throw new InvalidOperationException("Reinspect the mailbox without application context before a write.");
        string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var args=new List<string>{"-Phase",phase,"-Mailbox",address,"-DisplayName",name,
            "-ClientId",client.ToString("D"),"-EnterpriseObjectId",enterprise.ToString("D")};
        if(approved is not null)args.AddRange(["-ExpectedSha256",approved.PlanSha,"-TypedConfirmation",
            phase switch {"Create"=>"CREATE_REVIEWED_SHARED_MAILBOX", "CreateAndEnableSmtp"=>"CREATE_AND_PREPARE_REVIEWED_SHARED_MAILBOX",
                "EnableSmtp"=>"ENABLE_REVIEWED_MAILBOX_SMTP",_=>throw new ArgumentException("Unknown mailbox write phase.")}]);
        string raw=await ReadPrimaryCloudExchangeAsync(selected,nonce,args);
        return PrimaryCloudMailboxReceipt.Parse(raw,selected,address,name,nonce,phase,client,enterprise,approved);
    }

    private async Task<string> ReadPrimaryCloudExchangeAsync(Guid selected,string nonce,IReadOnlyList<string> args)
    {
        string work=Path.Combine(dataDirectory,"primary-cloud-mailbox-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        string script=Path.Combine(work,"Manage-LinuxMailRelay365PrimaryMailbox.ps1"),report=Path.Combine(work,"result.json");
        try
        {
            await ExchangePowerShell.EnsureAvailableAsync();
            if(PrimaryCloudTenant()!=selected)throw new InvalidOperationException("Tenant changed.");
            await File.WriteAllTextAsync(script,EmbeddedAssets.PrimaryCloudMailboxManager,new UTF8Encoding(false));
            if(PrimaryCloudTenant()!=selected)throw new InvalidOperationException("Tenant changed.");
            var psi=new ProcessStartInfo("pwsh.exe"){UseShellExecute=true,WorkingDirectory=work};
            foreach(string arg in new[]{"-NoLogo","-NoProfile","-File",script,"-TenantId",selected.ToString("D"),
                "-Nonce",nonce,"-ResultPath",report}) psi.ArgumentList.Add(arg);
            foreach(string arg in args)psi.ArgumentList.Add(arg);
            using var process=ExchangePowerShell.Start(psi);
            using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(12));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch(OperationCanceledException)
            {
                try { if(!process.HasExited) process.Kill(); } catch(InvalidOperationException) {} catch(System.ComponentModel.Win32Exception) {}
                throw new IOException("Exchange session timed out; inspect again before retrying.");
            }
            if(PrimaryCloudTenant()!=selected || process.ExitCode!=0 || !File.Exists(report) || new FileInfo(report).Length>65536)
                throw new IOException("Exchange result unverified. Inspect actual state before retrying; a requested write may already have occurred.");
            return await File.ReadAllTextAsync(report);
        }
        finally
        {
            try { File.Delete(report);File.Delete(script);Directory.Delete(work); }
            catch(IOException) { WriteLine("Mailbox temporary file cleanup incomplete."); }
            catch(UnauthorizedAccessException) { WriteLine("Mailbox temporary file cleanup incomplete."); }
        }
    }

    private Task OpenPrimaryMailboxCloudWizardAsync()
    {
        Guid selected=PrimaryCloudTenant();
        using var dialog=new Form {Text="Microsoft 365 | Sender mailbox setup",StartPosition=FormStartPosition.CenterParent,
            AutoScaleMode=AutoScaleMode.Dpi,ClientSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,780,510),
            MinimumSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,420,350)};
        var panel=new TableLayoutPanel {Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=6};
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        for(int i=0;i<4;i++) panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        panel.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var intro=new TextBox {Dock=DockStyle.Top,ReadOnly=true,Multiline=true,Height=66,ScrollBars=ScrollBars.Vertical,
            Text="Tenant: "+selected+"\r\nEnter an existing primary SMTP address or a new Shared Mailbox address. Inspect first. No password or license is assigned. An existing address is inspected automatically. Creation and optional mailbox-only SMTP preparation can share one confirmed Exchange operation."};
        var fields=new TableLayoutPanel {Dock=DockStyle.Top,AutoSize=true,ColumnCount=2,RowCount=2};
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        string initialAddress=mailbox.Text.Trim().ToLowerInvariant();
        string domainCandidate=acceptedDomain.Text.Trim().ToLowerInvariant();
        if(initialAddress.Length==0 && acceptedDomainApproved.Checked && ValidAcceptedDomain(domainCandidate) &&
            PrimaryCloudMailboxReceipt.ValidAddress("linux-relay@"+domainCandidate)) initialAddress="linux-relay@"+domainCandidate;
        var address=new TextBox {Dock=DockStyle.Fill,MaxLength=254,Text=initialAddress};
        var name=new TextBox {Dock=DockStyle.Fill,MaxLength=80,Text="Linux Mail Relay"};
        fields.Controls.Add(new Label{Text="Primary SMTP address",AutoSize=true,Anchor=AnchorStyles.Left},0,0);fields.Controls.Add(address,1,0);
        fields.Controls.Add(new Label{Text="New mailbox display name",AutoSize=true,Anchor=AnchorStyles.Left},0,1);fields.Controls.Add(name,1,1);
        var actions=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true,WrapContents=true};
        var browse=new Button{Text="Search existing mailboxes...",AutoSize=true};
        var inspect=new Button{Text="Inspect exact address",AutoSize=true};
        var create=new Button{Text="Create Shared Mailbox",AutoSize=true};
        var prepareSmtp=new CheckBox{Text="Prepare SMTP AUTH when creating",AutoSize=true,Checked=true};
        var enable=new Button{Text="Enable SMTP AUTH (this mailbox)",AutoSize=true};
        var verify=new Button{Text="Verify application permissions",AutoSize=true};
        actions.Controls.AddRange([browse,inspect,create,prepareSmtp,enable,verify]);
        var status=new Label{Text="Inspect the exact address first.",AutoSize=true,ForeColor=Color.DarkOrange};
        var report=new TextBox{Dock=DockStyle.Fill,ReadOnly=true,Multiline=true,ScrollBars=ScrollBars.Vertical};
        var bottom=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true,WrapContents=true};
        var use=new Button{Text="Use verified mailbox",AutoSize=true};var close=new Button{Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        bottom.Controls.AddRange([use,close]);
        panel.Controls.Add(intro,0,0);panel.Controls.Add(fields,0,1);panel.Controls.Add(actions,0,2);panel.Controls.Add(status,0,3);
        panel.Controls.Add(report,0,4);panel.Controls.Add(bottom,0,5);dialog.Controls.Add(panel);dialog.CancelButton=close;
        PrimaryCloudMailboxReceipt? receipt=null;bool running=false;
        PrimaryCloudMailboxCandidate? searched=null;
        string Mail()=>address.Text.Trim().ToLowerInvariant();
        string Name()=>name.Text.Trim();
        void Refresh()
        {
            bool valid=PrimaryCloudMailboxReceipt.ValidAddress(Mail()) && PrimaryCloudMailboxReceipt.ValidName(Name());
            bool existing=receipt?.CanUseMailbox==true;
            bool reviewWrite=receipt?.CanReviewWrite==true;
            browse.Enabled=!running;
            inspect.Enabled=!running&&valid;create.Enabled=!running&&reviewWrite&&receipt?.CreateAllowed==true;
            prepareSmtp.Enabled=create.Enabled;
            create.Text=prepareSmtp.Checked?"Create + prepare SMTP":"Create Shared Mailbox";
            enable.Enabled=!running&&existing&&reviewWrite&&receipt?.EffectivePolicy=="disabled";
            verify.Enabled=!running&&existing&&Guid.TryParse(existingAppId.Text.Trim(),out var app)&&app!=Guid.Empty;
            use.Enabled=!running&&existing;close.Enabled=!running;address.Enabled=name.Enabled=!running;
        }
        void Invalidate(){receipt=null;status.Text="Inspect the exact address first.";status.ForeColor=Color.DarkOrange;report.Clear();Refresh();}
        address.TextChanged+=(_,_)=>{searched=null;Invalidate();};name.TextChanged+=(_,_)=>Invalidate();
        prepareSmtp.CheckedChanged+=(_,_)=>Refresh();
        dialog.FormClosing+=(_,e)=>{if(running)e.Cancel=true;};
        void ShowReceipt(PrimaryCloudMailboxReceipt r)
        {
            receipt=r;
            status.Text=r.Status=="existing"?"Mailbox found":r.Status=="missing"?"No matching recipient observed":"Address conflict: not a supported primary mailbox";
            status.ForeColor=r.Status=="existing"?Color.SeaGreen:Color.DarkOrange;
            report.Text="Address: "+r.Address+"\r\nType: "+r.Kind+"\r\nMailbox GUID: "+r.MailboxGuid+
                "\r\nOrganization SMTP AUTH: "+r.OrganizationPolicy+"\r\nMailbox SMTP AUTH: "+r.MailboxPolicy+
                "\r\nEffective SMTP AUTH setting: "+r.EffectivePolicy+"\r\nApplication RBAC: "+r.Permission+
                "\r\nShared Mailbox creation eligible: "+(r.CreateAllowed?"yes":"no")+
                "\r\n\r\nSettings and RBAC are not proof of live OAuth authorization or delivery. Security Defaults, Conditional Access and other app grants are not changed or evaluated here.";
        }
        async Task Run(string phase,bool permissions=false)
        {
            if(running)return;
            string target=Mail(),display=Name();
            var approved=phase=="Inspect"?null:receipt;
            if(phase!="Inspect")
            {
                if(approved is null||!approved.CanReviewWrite)return;
                string operation=phase switch {
                    "Create"=>"Create a new Shared Mailbox",
                    "CreateAndEnableSmtp"=>"Create a new Shared Mailbox and enable SMTP AUTH on that new mailbox only if needed",
                    _=>"Enable SMTP AUTH for this mailbox only"};
                if(MessageBox.Show(dialog,operation+"?\r\nTenant: "+selected+"\r\nAddress: "+target+
                    "\r\nNo automatic retry or rollback. If interrupted, inspect again.","Approve Exchange change",
                    MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            }
            receipt=null;running=true;Refresh();status.Text="Exchange operation in progress...";
            try
            {
                Guid client=Guid.Empty,enterprise=Guid.Empty;
                if(permissions)
                {
                    if(!Guid.TryParse(existingAppId.Text.Trim(),out client)||client==Guid.Empty)throw new ArgumentException("Select an application Client ID.");
                    Guid bootstrap=EntraTenantDiscoveryClient.DefaultGraphClientId;
                    if(!string.IsNullOrWhiteSpace(entraSignInClientId.Text)&&
                        (!Guid.TryParse(entraSignInClientId.Text.Trim(),out bootstrap)||bootstrap==Guid.Empty))
                        throw new ArgumentException("Invalid public sign-in Client ID.");
                    var graph=await WithNativeMicrosoftSignInAsync((show,ct)=>EntraGraphInventoryClient.InspectAsync(selected,client,bootstrap,show,ct),signInOwner:dialog);
                    if(graph.ClientId!=client||graph.EnterpriseStatus!="found"||graph.EnterpriseObjectId is not Guid id||id==Guid.Empty)
                        throw new InvalidDataException("Exact Enterprise Application not found.");
                    enterprise=id;
                }
                var observed=await RunPrimaryCloudMailboxAsync(selected,target,display,phase,approved,client,enterprise);
                if(searched is not null && (observed.Status!="existing" ||
                    observed.MailboxGuid!=searched.MailboxGuid.ToString("D") || observed.Kind!=searched.Kind))
                    throw new InvalidDataException("Mailbox identity changed since search. Search again or explicitly enter the address.");
                ShowReceipt(observed);
                if(permissions) status.Text="Live RBAC observed: "+observed.Permission+". You can use this address; inspect without app context before changes.";
            }
            catch(Exception ex)
            {
                receipt=null;status.Text="Unverified — inspect again";status.ForeColor=Color.Firebrick;
                report.Text=ex.Message+"\r\nNo automatic retry. Review actual Exchange state if a write was attempted.";
            }
            finally {running=false;Refresh();}
        }
        browse.Click+=async(_,_)=>{
            if(running)return;
            using var picker=new Form{Text="Exchange Online | Search sender mailbox",StartPosition=FormStartPosition.CenterParent,
                AutoScaleMode=AutoScaleMode.Dpi,ClientSize=PreferredDialogSize(Screen.FromControl(dialog).WorkingArea.Size,dialog.DeviceDpi,700,420),
                MinimumSize=new Size(420,300)};
            var searchLayout=new TableLayoutPanel{Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=5};
            searchLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            for(int i=0;i<3;i++)searchLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            searchLayout.RowStyles.Add(new RowStyle(SizeType.Percent,100));searchLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            var prefix=new TextBox{Dock=DockStyle.Top,MaxLength=64,PlaceholderText="Alias starts with (e.g. linux)"};
            string initial=Mail().Split('@')[0];
            if(PrimaryCloudMailboxSearch.ValidPrefix(initial))prefix.Text=initial;
            var searchButton=new Button{Text="Search Exchange",AutoSize=true};
            var hint=new Label{AutoSize=true,MaximumSize=new Size(620,0),Text="Read-only search by alias prefix. At most 50 Shared/User Mailbox results. Selection must be inspected separately."};
            var list=new ListBox{Dock=DockStyle.Fill,HorizontalScrollbar=true};
            var pick=new Button{Text="Select and inspect",AutoSize=true,Enabled=false};
            var cancel=new Button{Text="Cancel",AutoSize=true,DialogResult=DialogResult.Cancel};
            var buttons=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true};buttons.Controls.AddRange([pick,cancel]);
            bool searching=false;PrimaryCloudMailboxCandidate? chosen=null;
            void UpdateSearch(){
                searchButton.Enabled=!searching&&PrimaryCloudMailboxSearch.ValidPrefix(prefix.Text.Trim().ToLowerInvariant());
                prefix.Enabled=list.Enabled=cancel.Enabled=!searching;
                pick.Enabled=!searching&&list.SelectedItem is PrimaryCloudMailboxCandidate;
            }
            prefix.TextChanged+=(_,_)=>{list.Items.Clear();UpdateSearch();};
            list.SelectedIndexChanged+=(_,_)=>UpdateSearch();
            picker.FormClosing+=(_,e)=>{if(searching)e.Cancel=true;};
            searchButton.Click+=async(_,_)=>{
                string query=prefix.Text.Trim().ToLowerInvariant();
                if(searching||!PrimaryCloudMailboxSearch.ValidPrefix(query))return;
                searching=true;list.Items.Clear();UpdateSearch();hint.Text="Reading Exchange mailbox aliases...";
                try{
                    string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                    var results=PrimaryCloudMailboxSearch.Parse(await ReadPrimaryCloudExchangeAsync(selected,nonce,["-Phase","Search","-SearchPrefix",query]),selected,query,nonce);
                    if(PrimaryCloudTenant()!=selected)throw new InvalidOperationException("Tenant changed.");
                    list.Items.AddRange(results.Mailboxes.Cast<object>().ToArray());
                    hint.Text=results.Mailboxes.Count+" supported mailboxes observed."+
                        (results.Limited?" Search limited; enter a longer prefix.":"")+
                        (results.Unsupported>0?" Unsupported address formats omitted: "+results.Unsupported+".":"");
                }catch(Exception ex){list.Items.Clear();hint.Text=ExchangePowerShell.Guidance(ex);}
                finally{searching=false;UpdateSearch();}
            };
            pick.Click+=(_,_)=>{if(pick.Enabled&&list.SelectedItem is PrimaryCloudMailboxCandidate selectedRow){chosen=selectedRow;picker.DialogResult=DialogResult.OK;}};
            searchLayout.Controls.Add(prefix,0,0);searchLayout.Controls.Add(searchButton,0,1);searchLayout.Controls.Add(hint,0,2);
            searchLayout.Controls.Add(list,0,3);searchLayout.Controls.Add(buttons,0,4);picker.Controls.Add(searchLayout);picker.CancelButton=cancel;
            UpdateSearch();
            if(picker.ShowDialog(dialog)==DialogResult.OK&&chosen is not null)
            {
                address.Text=chosen.Address;
                searched=chosen;
                Invalidate();
                await Run("Inspect");
            }
        };
        inspect.Click+=async(_,_)=>await Run("Inspect");create.Click+=async(_,_)=>await Run(prepareSmtp.Checked?"CreateAndEnableSmtp":"Create");
        enable.Click+=async(_,_)=>await Run("EnableSmtp");verify.Click+=async(_,_)=>await Run("Inspect",true);
        use.Click+=(_,_)=>{
            if(!running&&receipt?.CanUseMailbox==true&&receipt.Address==Mail()&&PrimaryCloudTenant()==selected){
                mailbox.Text=receipt.Address;dialog.DialogResult=DialogResult.OK;
            }
        };
        dialog.Shown+=async(_,_)=>{
            if(!running && PrimaryCloudMailboxReceipt.ValidAddress(Mail()) && PrimaryCloudMailboxReceipt.ValidName(Name()))
                await Run("Inspect");
        };
        Refresh();dialog.ShowDialog(this);
        return Task.CompletedTask;
    }
}
