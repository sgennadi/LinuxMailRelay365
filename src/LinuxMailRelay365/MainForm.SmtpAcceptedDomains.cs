using System.Diagnostics;
using System.Drawing;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private static bool ValidAcceptedDomain(string value)=>value.Length<=253&&!IPAddress.TryParse(value,out _)&&
        Regex.IsMatch(value,@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z",RegexOptions.CultureInvariant);

    private async Task<string?> SelectSmtpAcceptedDomainAsync(Form owner,string context)
    {
        void Guard()
        {
            if(owner.IsDisposed||TryCurrentIdentity()!=context||mailTransport.SelectedIndex!=1)
                throw new InvalidOperationException("Linux or Connector route changed. Reopen the wizard.");
        }
        Guard();
        Guid id=PrimaryCloudTenant();
        string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string work=Path.Combine(dataDirectory,"accepted-domains-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        string script=Path.Combine(work,"Inspect-LinuxMailRelay365AcceptedDomains.ps1"),report=Path.Combine(work,"result.json");
        List<string> domains=[];
        string problem="";
        try
        {
            await ExchangePowerShell.EnsureAvailableAsync();
            Guard();CheckCloudTenant(id);
            await File.WriteAllTextAsync(script,EmbeddedAssets.AcceptedDomainsInspector,new UTF8Encoding(false));
            var psi=new ProcessStartInfo(ExchangePowerShell.Resolve()){UseShellExecute=true,WorkingDirectory=work};
            foreach(string arg in new[]{"-NoLogo","-NoProfile","-File",script,"-TenantId",id.ToString("D"),"-Nonce",nonce,"-ResultPath",report})
                psi.ArgumentList.Add(arg);
            using var p=ExchangePowerShell.Start(psi);
            using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(10));
            try{await p.WaitForExitAsync(timeout.Token);}
            catch(OperationCanceledException)
            {
                try{if(!p.HasExited)p.Kill();}catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){}
                throw new IOException("Exchange domain inventory timed out.");
            }
            Guard();CheckCloudTenant(id);
            if(p.ExitCode!=0||!File.Exists(report)||new FileInfo(report).Length>524288)
                throw new IOException("Accepted Domains could not be read. Check Exchange console and administrator permissions.");
            using var json=JsonDocument.Parse(await File.ReadAllTextAsync(report),new JsonDocumentOptions{MaxDepth=6});
            var r=json.RootElement;
            PrimaryMailboxDeliveryClient.Exact(r,"schema","tenant","nonce","changesApplied","domains");
            if(r.GetProperty("schema").GetString()!="lmr365-accepted-domains/v1"||
               r.GetProperty("tenant").GetString()!=id.ToString("D")||r.GetProperty("nonce").GetString()!=nonce||
               r.GetProperty("changesApplied").ValueKind!=JsonValueKind.False)
                throw new InvalidDataException("Unexpected accepted-domain receipt.");
            var seen=new HashSet<string>(StringComparer.Ordinal);
            foreach(var d in r.GetProperty("domains").EnumerateArray())
            {
                PrimaryMailboxDeliveryClient.Exact(d,"name","kind");
                string name=d.GetProperty("name").GetString()??"";
                if(!ValidAcceptedDomain(name)||d.GetProperty("kind").GetString() is not ("Authoritative" or "InternalRelay")||
                    !seen.Add(name)||seen.Count>2048)throw new InvalidDataException("Unexpected accepted-domain entry.");
                domains.Add(name);
            }
            if(domains.Count==0)problem="No supported exact accepted domains were returned.";
        }
        catch(Exception ex){domains.Clear();problem=ExchangePowerShell.Guidance(ex);}
        finally
        {
            try{File.Delete(report);File.Delete(script);Directory.Delete(work);}
            catch(IOException){}catch(UnauthorizedAccessException){}
        }
        Guard();CheckCloudTenant(id);
        using var picker=new Form{Text="Microsoft 365 | Select accepted domain",StartPosition=FormStartPosition.CenterParent,
            AutoScaleMode=AutoScaleMode.Dpi,ClientSize=PreferredDialogSize(Screen.FromControl(owner).WorkingArea.Size,owner.DeviceDpi,660,360),
            MinimumSize=new Size(400,260)};
        var layout=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=4,Padding=new Padding(12)};
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var info=new Label{AutoSize=true,MaximumSize=new Size(580,0),Text=domains.Count>0
            ?"Select the exact domain observed in this Exchange tenant. This does not approve a Connector or DNS changes."
            :problem+"\r\nYou may enter a candidate for Linux DNS/IP diagnostics only. It will NOT be approved for Exchange changes."};
        var choice=new ComboBox{Dock=DockStyle.Top,DropDownStyle=domains.Count>0?ComboBoxStyle.DropDownList:ComboBoxStyle.DropDown,MaxLength=253};
        choice.Items.AddRange(domains.OrderBy(x=>x,StringComparer.Ordinal).Cast<object>().ToArray());
        string old=acceptedDomain.Text.Trim().ToLowerInvariant();
        if(domains.Contains(old))choice.SelectedItem=old;
        else if(domains.Count==1)choice.SelectedIndex=0;
        else if(domains.Count==0)choice.Text=old;
        var use=new Button{Text=domains.Count>0?"Use verified domain":"Use unverified candidate",AutoSize=true};
        var cancel=new Button{Text="Cancel",AutoSize=true,DialogResult=DialogResult.Cancel};
        var actions=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true};actions.Controls.AddRange([use,cancel]);
        void Update()=>use.Enabled=ValidAcceptedDomain(choice.Text.Trim().ToLowerInvariant())&&
            (domains.Count==0||domains.Contains(choice.Text));
        choice.TextChanged+=(_,_)=>Update();choice.SelectedIndexChanged+=(_,_)=>Update();
        use.Click+=(_,_)=>{if(use.Enabled)picker.DialogResult=DialogResult.OK;};
        layout.Controls.Add(info,0,0);layout.Controls.Add(choice,0,1);layout.Controls.Add(actions,0,3);
        picker.Controls.Add(layout);picker.CancelButton=cancel;Update();
        if(picker.ShowDialog(owner)!=DialogResult.OK)return null;
        Guard();CheckCloudTenant(id);
        string chosen=choice.Text.Trim().ToLowerInvariant();
        if(!ValidAcceptedDomain(chosen)||(domains.Count>0&&!domains.Contains(chosen)))return null;
        if(chosen!=old){outboundMxHost.Clear();connectorApproved.Checked=false;previewedTenantConnectorSha=previewedTenantConnectorContext=null;}
        acceptedDomain.Text=chosen;
        acceptedDomainApproved.Checked=domains.Contains(chosen);
        SaveRoutingChoices();
        return chosen;
    }
}
