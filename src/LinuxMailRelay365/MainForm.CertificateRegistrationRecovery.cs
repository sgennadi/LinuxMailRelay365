using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Microsoft365Auth;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private async Task<bool> OpenCertificateRegistrationRecoveryAsync(Form owner,ConfiguredOAuthIdentity chosen,
        Guid appObject,Action guard)
    {
        var endpoint=Endpoint();
        string bootstrapField=entraSignInClientId.Text.Trim();
        Guid bootstrap=ApprovedGraphPublicClientId();
        void Guard()
        {
            guard();RequireSameArchiveConnection(endpoint);
            if(bootstrapField!=entraSignInClientId.Text.Trim())
                throw new InvalidOperationException("Graph sign-in context changed.");
        }
        async Task<byte[]> ReadLinux()
        {
            Guard();
            string script=EmbeddedAssets.BuildActiveOAuthCertificateBundle(chosen.Certificate.Target);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromSeconds(150))
                : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromSeconds(150));
            Guard();
            if(result.ExitCode!=0)throw new InvalidDataException("Installed public certificate unverified.");
            return EntraCertificateRecovery.ReadPublicDer(result.StdOut,chosen,DateTimeOffset.UtcNow);
        }
        async Task<EntraApplicationInventory> ReadGraph()
        {
            Guard();
            var graph=await WithNativeMicrosoftSignInAsync((show,ct)=>
                EntraGraphInventoryClient.InspectAsync(chosen.Tenant,chosen.Client,bootstrap,show,ct),signInOwner:owner);
            Guard();return graph;
        }
        var der=await ReadLinux();
        var before=await ReadGraph();
        var initialAgain=await ReadLinux();
        if(!der.AsSpan().SequenceEqual(initialAgain))
            throw new InvalidDataException("Public certificate changed.");
        // A positive or unverified fresh observation supersedes the old Doctor
        // result. Do not offer an upload that could duplicate an existing key.
        if(EntraCertificateRecovery.GraphState(before,chosen,appObject,DateTimeOffset.UtcNow)!="missing")
        {
            MessageBox.Show(owner,"Registration no longer confirmed missing. Refresh Configuration Doctor.",
                "Certificate recovery",MessageBoxButtons.OK,MessageBoxIcon.Information);
            return true;
        }
        using var dialog=new Form {Text="Microsoft 365 | Recover existing certificate registration",
            StartPosition=FormStartPosition.CenterParent,AutoScaleMode=AutoScaleMode.Dpi,
            ClientSize=PreferredDialogSize(Screen.FromControl(owner).WorkingArea.Size,DeviceDpi,880,570),
            MinimumSize=PreferredDialogSize(Screen.FromControl(owner).WorkingArea.Size,DeviceDpi,480,350)};
        var panel=new TableLayoutPanel {Dock=DockStyle.Fill,Padding=new Padding(12),ColumnCount=1,RowCount=3};
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        panel.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        string identity="Tenant ID: "+chosen.Tenant+Environment.NewLine+
            "Application (client) ID: "+chosen.Client+Environment.NewLine+"Application object ID: "+appObject+
            Environment.NewLine+"Mailbox: "+chosen.Certificate.Mailbox+Environment.NewLine+
            "Public certificate SHA-256: "+chosen.Certificate.Sha256;
        var instructions=new TextBox {Dock=DockStyle.Fill,Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,
            Text=identity+Environment.NewLine+Environment.NewLine+
                "1. Save the verified public .cer and open Microsoft Entra."+
                Environment.NewLine+"2. In the exact tenant, locate the App registration by Client ID. Confirm the Object ID. "+
                "Under Certificates & secrets > Certificates, upload the saved .cer. Keep other credentials. "+
                "Do not create a new application or remove existing keys."+
                Environment.NewLine+"3. Return here and verify registration using read-only Graph."+
                Environment.NewLine+Environment.NewLine+
                "Existing Linux PEM/TPM2 key remains untouched. Only public DER is exported. "+
                "Graph addKey needs an existing valid registered signing key; this wizard does not replace keyCredentials. "+
                "An authorized administrator must perform the upload. No live AUTH, signing or mail test. "+
                "If the selection expires, refresh Doctor."};
        var status=new Label {Dock=DockStyle.Fill,AutoSize=true,Text="Confirmed missing in fresh Graph inventory. Ready for public certificate export."};
        var save=new Button {Text="Save public .cer and open Entra",AutoSize=true};
        var verify=new Button {Text="Verify registration",AutoSize=true,Enabled=false};
        var copy=new Button {Text="Copy exact identity",AutoSize=true};
        var close=new Button {Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        var buttons=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        buttons.Controls.AddRange([save,verify,copy,close]);
        bool handoff=false,running=false,locked=false,refreshRequired=false;
        void Update()
        {
            save.Enabled=!running && !handoff && !locked;verify.Enabled=!running && handoff && !locked;
            copy.Enabled=close.Enabled=!running;
        }
        dialog.FormClosing+=(_,e)=>{if(running)e.Cancel=true;};
        copy.Click+=(_,_)=>{try{Guard();Clipboard.SetText(identity);}catch(Exception){status.Text="Clipboard unavailable or selection expired.";}};
        save.Click+=async (_,_)=>{
            if(!save.Enabled)return;
            running=true;Update();
            try
            {
                Guard();
                var fresh=await ReadLinux();
                if(!fresh.AsSpan().SequenceEqual(der))throw new InvalidDataException("Public certificate changed.");
                using var picker=new SaveFileDialog {Title="Save verified public certificate",
                    Filter="Public X.509 certificate (*.cer)|*.cer",DefaultExt="cer",AddExtension=true,
                    FileName="LinuxMailRelay365-"+chosen.Client.ToString("N")[..12]+"-"+chosen.Certificate.Sha256[..12]+".cer",
                    CheckPathExists=true,OverwritePrompt=false};
                if(picker.ShowDialog(dialog)!=DialogResult.OK)return;
                Guard();
                var latest=await ReadGraph();
                var latestLocal=await ReadLinux();
                if(!der.AsSpan().SequenceEqual(latestLocal) ||
                    EntraCertificateRecovery.GraphState(latest,chosen,appObject,DateTimeOffset.UtcNow)!="missing" ||
                    !EntraCertificateRecovery.PreservesPriorKeys(before,latest))
                {
                    refreshRequired=true;locked=true;
                    status.Text="Certificate or cloud inventory changed. Close and refresh Doctor; no file saved.";
                    status.ForeColor=Color.DarkOrange;return;
                }
                before=latest;
                Guard();
                if(!Path.GetExtension(picker.FileName).Equals(".cer",StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Use a .cer file.");
                using(var stream=new FileStream(picker.FileName,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                {stream.Write(der);stream.Flush(true);}
                handoff=true;
                try
                {
                    Process.Start(new ProcessStartInfo("https://entra.microsoft.com/"){UseShellExecute=true})?.Dispose();
                    status.Text="Public .cer saved. Upload it to the exact displayed application, then Verify registration.";
                }
                catch(Exception){status.Text="Public .cer saved. Open https://entra.microsoft.com/ manually and upload to the exact application.";}
            }
            catch(Exception){status.Text="Public certificate export not verified. Use a new file path or refresh Doctor; no cloud write requested.";}
            finally{running=false;Update();}
        };
        verify.Click+=async (_,_)=>{
            if(!verify.Enabled)return;
            running=true;Update();
            status.Text="Rechecking exact Linux public certificate and Entra registration...";
            try
            {
                var local=await ReadLinux();
                var after=await ReadGraph();
                var confirmedLocal=await ReadLinux();
                if(!local.AsSpan().SequenceEqual(der) || !der.AsSpan().SequenceEqual(confirmedLocal))
                    throw new InvalidDataException("Public certificate changed.");
                string state=EntraCertificateRecovery.GraphState(after,chosen,appObject,DateTimeOffset.UtcNow);
                if(!EntraCertificateRecovery.PreservesPriorKeys(before,after))
                {
                    locked=true;
                    status.Text="Existing credential inventory changed. Review all application certificates in Entra; no automatic correction.";
                    status.ForeColor=Color.DarkOrange;return;
                }
                if(state=="registered_current")
                {
                    locked=true;status.ForeColor=Color.SeaGreen;
                    status.Text="Exact current public certificate registration observed; prior credential metadata preserved. Refresh Doctor and run separate AUTH.";
                }
                else
                {
                    status.ForeColor=Color.DarkOrange;
                    status.Text="Registration not verified ("+state+"). Inspect upload and validity. No automatic retry.";
                }
            }
            catch(Exception){status.Text="Readback unverified or selection expired. Refresh Doctor. No automatic retry.";status.ForeColor=Color.DarkOrange;}
            finally{running=false;Update();}
        };
        void Wrap()=>status.MaximumSize=new Size(Math.Max(200,dialog.ClientSize.Width-36),0);
        dialog.ClientSizeChanged+=(_,_)=>Wrap();Wrap();
        panel.Controls.Add(instructions,0,0);panel.Controls.Add(status,0,1);panel.Controls.Add(buttons,0,2);
        dialog.Controls.Add(panel);dialog.CancelButton=close;Update();dialog.ShowDialog(owner);
        return handoff || refreshRequired;
    }
}
