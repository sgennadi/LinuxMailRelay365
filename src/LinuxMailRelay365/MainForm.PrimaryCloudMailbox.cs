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
        string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string work=Path.Combine(dataDirectory,"primary-cloud-mailbox-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        string script=Path.Combine(work,"Manage-LinuxMailRelay365PrimaryMailbox.ps1"),report=Path.Combine(work,"result.json");
        try
        {
            await ExchangePowerShell.EnsureAvailableAsync();
            if(PrimaryCloudTenant()!=selected)throw new InvalidOperationException("Tenant changed.");
            await File.WriteAllTextAsync(script,EmbeddedAssets.PrimaryCloudMailboxManager,new UTF8Encoding(false));
            if(PrimaryCloudTenant()!=selected) throw new InvalidOperationException("Tenant changed.");
            var psi=new ProcessStartInfo("pwsh.exe"){UseShellExecute=true,WorkingDirectory=work};
            foreach(string arg in new[]{"-NoLogo","-NoProfile","-File",script,"-Phase",phase,"-TenantId",selected.ToString("D"),
                "-Mailbox",address,"-DisplayName",name,"-Nonce",nonce,"-ResultPath",report,
                "-ClientId",client.ToString("D"),"-EnterpriseObjectId",enterprise.ToString("D")}) psi.ArgumentList.Add(arg);
            if(approved is not null)
                foreach(string arg in new[]{"-ExpectedSha256",approved.PlanSha,"-TypedConfirmation",
                    phase=="Create"?"CREATE_REVIEWED_SHARED_MAILBOX":"ENABLE_REVIEWED_MAILBOX_SMTP"}) psi.ArgumentList.Add(arg);
            using var process=ExchangePowerShell.Start(psi);
            using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(12));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch(OperationCanceledException)
            {
                try { if(!process.HasExited) process.Kill(); } catch(InvalidOperationException) {} catch(System.ComponentModel.Win32Exception) {}
                throw new IOException("Exchange session timed out; inspect again before retrying.");
            }
            if(PrimaryCloudTenant()!=selected || process.ExitCode!=0 || !File.Exists(report) || new FileInfo(report).Length>16384)
                throw new IOException("Exchange result unverified. Inspect actual state before retrying; a write may already have occurred.");
            return PrimaryCloudMailboxReceipt.Parse(await File.ReadAllTextAsync(report),selected,address,name,nonce,phase,client,enterprise,approved);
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
            Text="Tenant: "+selected+"\r\nEnter an existing primary SMTP address or a new Shared Mailbox address. Inspect first. No password or license is assigned. Each Exchange action signs in separately."};
        var fields=new TableLayoutPanel {Dock=DockStyle.Top,AutoSize=true,ColumnCount=2,RowCount=2};
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        var address=new TextBox {Dock=DockStyle.Fill,MaxLength=254,Text=mailbox.Text.Trim().ToLowerInvariant()};
        var name=new TextBox {Dock=DockStyle.Fill,MaxLength=80,Text="Linux Mail Relay"};
        fields.Controls.Add(new Label{Text="Primary SMTP address",AutoSize=true,Anchor=AnchorStyles.Left},0,0);fields.Controls.Add(address,1,0);
        fields.Controls.Add(new Label{Text="New mailbox display name",AutoSize=true,Anchor=AnchorStyles.Left},0,1);fields.Controls.Add(name,1,1);
        var actions=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true,WrapContents=true};
        var inspect=new Button{Text="Find / inspect mailbox",AutoSize=true};
        var create=new Button{Text="Create Shared Mailbox",AutoSize=true};
        var enable=new Button{Text="Enable SMTP AUTH (this mailbox)",AutoSize=true};
        var verify=new Button{Text="Verify application permissions",AutoSize=true};
        actions.Controls.AddRange([inspect,create,enable,verify]);
        var status=new Label{Text="Inspect the exact address first.",AutoSize=true,ForeColor=Color.DarkOrange};
        var report=new TextBox{Dock=DockStyle.Fill,ReadOnly=true,Multiline=true,ScrollBars=ScrollBars.Vertical};
        var bottom=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true,WrapContents=true};
        var use=new Button{Text="Use verified mailbox",AutoSize=true};var close=new Button{Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        bottom.Controls.AddRange([use,close]);
        panel.Controls.Add(intro,0,0);panel.Controls.Add(fields,0,1);panel.Controls.Add(actions,0,2);panel.Controls.Add(status,0,3);
        panel.Controls.Add(report,0,4);panel.Controls.Add(bottom,0,5);dialog.Controls.Add(panel);dialog.CancelButton=close;
        PrimaryCloudMailboxReceipt? receipt=null;bool running=false;
        string Mail()=>address.Text.Trim().ToLowerInvariant();
        string Name()=>name.Text.Trim();
        void Refresh()
        {
            bool valid=PrimaryCloudMailboxReceipt.ValidAddress(Mail()) && PrimaryCloudMailboxReceipt.ValidName(Name());
            bool existing=receipt?.Status=="existing";
            inspect.Enabled=!running&&valid;create.Enabled=!running&&receipt?.CreateAllowed==true;
            enable.Enabled=!running&&existing&&receipt?.EffectivePolicy=="disabled";
            verify.Enabled=!running&&existing&&Guid.TryParse(existingAppId.Text.Trim(),out var app)&&app!=Guid.Empty;
            use.Enabled=!running&&existing;close.Enabled=!running;address.Enabled=name.Enabled=!running;
        }
        void Invalidate(){receipt=null;status.Text="Inspect the exact address first.";status.ForeColor=Color.DarkOrange;report.Clear();Refresh();}
        address.TextChanged+=(_,_)=>Invalidate();name.TextChanged+=(_,_)=>Invalidate();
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
                if(approved is null)return;
                string operation=phase=="Create"?"Create a new Shared Mailbox":"Enable SMTP AUTH for this mailbox only";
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
                // Write approval must match the inspected app context. Reinspect without an app first.
                ShowReceipt(await RunPrimaryCloudMailboxAsync(selected,target,display,phase,approved,client,enterprise));
                if(permissions) { var observed=receipt!;receipt=null;status.Text="Live RBAC observed: "+observed.Permission+". Inspect again before any mailbox changes."; }
            }
            catch(Exception ex)
            {
                receipt=null;status.Text="Unverified — inspect again";status.ForeColor=Color.Firebrick;
                report.Text=ex.Message+"\r\nNo automatic retry. Review actual Exchange state if a write was attempted.";
            }
            finally {running=false;Refresh();}
        }
        inspect.Click+=async(_,_)=>await Run("Inspect");create.Click+=async(_,_)=>await Run("Create");
        enable.Click+=async(_,_)=>await Run("EnableSmtp");verify.Click+=async(_,_)=>await Run("Inspect",true);
        use.Click+=(_,_)=>{if(receipt?.Status=="existing"&&PrimaryCloudTenant()==selected){mailbox.Text=receipt.Address;dialog.DialogResult=DialogResult.OK;}};
        Refresh();dialog.ShowDialog(this);
        return Task.CompletedTask;
    }
}
