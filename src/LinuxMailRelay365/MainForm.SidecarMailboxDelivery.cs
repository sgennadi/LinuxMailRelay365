using System.Drawing;
using System.Text.Json;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private Task OpenSidecarMailboxDeliveryAsync()
    {
        var chosen=CurrentChosenConfiguredOAuth();
        if(chosen is null || chosen.Certificate.Target!="sidecar")
            throw new InvalidOperationException("Refresh the exact installed Sidecar identity first.");
        var endpoint=Endpoint();
        string context=TryCurrentIdentity() ?? throw new InvalidOperationException("Discover Linux first.");
        string sender=chosen.Certificate.Mailbox,domain=sender[(sender.LastIndexOf('@')+1)..];
        void Guard()
        {
            RequireSameArchiveConnection(endpoint);
            if(TryCurrentIdentity()!=context || ConfiguredOAuthTarget()!="sidecar" ||
                !ReferenceEquals(chosenConfiguredOAuth,chosen) ||
                !Guid.TryParse(tenant.Text.Trim(),out var t) || t!=chosen.Tenant ||
                !Guid.TryParse(existingAppId.Text.Trim(),out var c) || c!=chosen.Client ||
                !string.Equals(mailbox.Text.Trim(),sender,StringComparison.OrdinalIgnoreCase) ||
                (tenantSelector.SelectedItem is TenantOption selected && selected.Id!=chosen.Tenant) ||
                (discoveredTenants.Count>0 && tenantSelector.SelectedItem is not TenantOption))
                throw new InvalidOperationException("Sidecar or tenant selection changed.");
        }
        void Fresh()
        {
            Guard();
            if(!ReferenceEquals(CurrentChosenConfiguredOAuth(),chosen))
                throw new InvalidOperationException("Identity observation expired. Reopen the wizard after inspecting Linux.");
        }
        Guard();
        using var dialog=new Form {
            Text="Experimental | Sidecar Postfix delivery test",StartPosition=FormStartPosition.CenterParent,
            AutoScaleMode=AutoScaleMode.Dpi,
            ClientSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,940,680),
            MinimumSize=PreferredDialogSize(Screen.FromControl(this).WorkingArea.Size,DeviceDpi,480,420)};
        var layout=new TableLayoutPanel {Dock=DockStyle.Fill,ColumnCount=1,RowCount=8,Padding=new Padding(12),AutoScroll=true};
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        for(int i=0;i<6;i++)layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var intro=new Label {AutoSize=true,Text="Host: "+endpoint.Username+"@"+endpoint.Host+":"+endpoint.Port+
            Environment.NewLine+"Sender: "+sender+" | Tenant: "+chosen.Tenant+
            Environment.NewLine+"Only the reviewed private Sidecar SMTP listener and its separate queue are used. "+
            "The installed port and mandatory TLS/AUTH policy are detected automatically. Enter the certificate DNS name and SMTP account only when required. "+
            "Linux CA and hostname verification are required; no certificate bypass or anonymous fallback. "+
            "Test client AUTH performs one login without mail. Host-controlled SSH/sudo input auditing may record it."};
        var fields=new TableLayoutPanel {Dock=DockStyle.Top,AutoSize=true,ColumnCount=2,RowCount=7};
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,38));fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,62));
        TextBox Box(string value,int max)=>new(){Text=value,MaxLength=max,Dock=DockStyle.Fill};
        var internalRecipient=Box("",254);var externalRecipient=Box("",254);var run=Box(Guid.NewGuid().ToString("N"),32);
        run.ReadOnly=true;
        TextBox[] inputs=[internalRecipient,externalRecipient,run];
        string[] labels=["Internal test recipient (same domain)","External test recipient (different domain)","Run ID"];
        for(int i=0;i<inputs.Length;i++)
        {
            fields.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            fields.Controls.Add(new Label {Text=labels[i],AutoSize=true,Anchor=AnchorStyles.Left},0,i);
            fields.Controls.Add(inputs[i],1,i);
        }
        var useTls=new CheckBox {AutoSize=true,Enabled=false,Text="Mandatory STARTTLS + client SMTP AUTH (detected)"};
        ComboBox HintBox(int max)=>new(){Dock=DockStyle.Fill,DropDownStyle=ComboBoxStyle.DropDown,MaxLength=max};
        var tlsName=HintBox(253);var smtpUser=HintBox(254);var smtpPassword=Box("",256);
        smtpPassword.UseSystemPasswordChar=true;
        fields.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        fields.Controls.Add(useTls,0,3);fields.SetColumnSpan(useTls,2);
        Control[] tlsInputs=[tlsName,smtpUser,smtpPassword];
        string[] tlsLabels=["TLS certificate DNS name","SMTP client username","SMTP client password (one run only)"];
        for(int i=0;i<tlsInputs.Length;i++)
        {
            fields.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            fields.Controls.Add(new Label {Text=tlsLabels[i],AutoSize=true,Anchor=AnchorStyles.Left},0,i+4);
            fields.Controls.Add(tlsInputs[i],1,i+4);
        }
        var controlled=new CheckBox {AutoSize=true,Dock=DockStyle.Top,
            Text="I control or have permission for both recipients; unrelated submissions are blocked."};
        var autoTrace=new CheckBox {AutoSize=true,Dock=DockStyle.Top,Checked=true,
            Text="After a confirmed submission, read Sidecar queue/journal and Exchange Message Trace (sign-in may be required)."};
        var status=new Label {AutoSize=true,Text="Detecting installed Sidecar ingress..."};
        var stages=new FlowLayoutPanel {Dock=DockStyle.Top,AutoSize=true,WrapContents=true};
        Label Stage(string text)
        {
            var label=new Label {AutoSize=true,Text=text,Padding=new Padding(4),Margin=new Padding(2)};
            stages.Controls.Add(label);return label;
        }
        var linuxStage=Stage("Linux / Postfix: not checked");
        var tlsStage=Stage("Ingress TLS: not checked");
        var authStage=Stage("Client AUTH: not checked");
        var upstreamStage=Stage("Microsoft 365 OAuth: not checked");
        var deliveryStage=Stage("Delivery: not checked");
        void StageState(Label label,string text,Color color)
        {label.Text=text;label.ForeColor=color;}
        void ResetClientStages()
        {
            StageState(tlsStage,"Ingress TLS: not checked",SystemColors.ControlText);
            StageState(authStage,"Client AUTH: not checked",SystemColors.ControlText);
        }
        void ResetUpstream()=>StageState(upstreamStage,"Microsoft 365 OAuth: not checked",SystemColors.ControlText);
        var results=new DataGridView {Dock=DockStyle.Top,Height=160,ReadOnly=true,AllowUserToAddRows=false,
            AllowUserToDeleteRows=false,RowHeadersVisible=false,AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill};
        foreach(string name in new[]{"Role","Submission","SMTP queue ID","Journal queue ID","Transport","Queue","DSN","Exchange trace"})
            results.Columns.Add(name,name);
        var details=new TextBox {Dock=DockStyle.Fill,ReadOnly=true,Multiline=true,ScrollBars=ScrollBars.Both,
            WordWrap=false,MinimumSize=new Size(0,100)};
        var resultPanel=new TableLayoutPanel {Dock=DockStyle.Fill,ColumnCount=1,RowCount=2};
        resultPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        resultPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));resultPanel.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        resultPanel.Controls.Add(results,0,0);resultPanel.Controls.Add(details,0,1);
        var detect=new Button {Text="Detect installed ingress",AutoSize=true};
        var clientAuth=new Button {Text="Test client AUTH (no mail)",AutoSize=true};
        var allChecks=new Button {Text="Run no-mail checks...",AutoSize=true};
        var review=new Button {Text="Review route (no mail)",AutoSize=true};
        var send=new Button {Text="Review + send two tests...",AutoSize=true};
        var trace=new Button {Text="Refresh trace (no send)",AutoSize=true};
        var cloud=new Button {Text="Queue + Exchange trace",AutoSize=true};
        var copy=new Button {Text="Copy trace request",AutoSize=true};
        var resume=new Button {Text="Resume trace from clipboard",AutoSize=true};
        var close=new Button {Text="Close",AutoSize=true,DialogResult=DialogResult.Cancel};
        var buttons=new FlowLayoutPanel {Dock=DockStyle.Fill,AutoSize=true,WrapContents=true};
        buttons.Controls.AddRange([allChecks,detect,clientAuth,review,send,trace,cloud,copy,resume,close]);
        bool busy=false,traceOnly=false,clientAuthPassed=false;
        SidecarMailboxDeliveryRequest? approvedRequest=null,lockedRequest=null;
        SidecarDeliveryReceipt? approval=null;
        SidecarTlsSelection? approvedTls=null;
        SidecarIngressObservation? ingress=null;
        SidecarTlsSelection? CurrentTls()=>useTls.Checked?new(tlsName.Text.Trim().ToLowerInvariant(),smtpUser.Text.Trim()):null;
        string? traceSha=null;
        bool MatchesIdentity(SidecarMailboxDeliveryRequest request)=>
            request.Sender==sender && request.Domain==domain && request.Tenant==chosen.Tenant &&
            request.Client==chosen.Client && request.CertificateSha==chosen.Certificate.Sha256;
        bool TryRequest(out SidecarMailboxDeliveryRequest request)
        {
            request=new(run.Text.Trim(),sender,internalRecipient.Text.Trim().ToLowerInvariant(),
                externalRecipient.Text.Trim().ToLowerInvariant(),domain,chosen.Certificate.Sha256,chosen.Tenant,chosen.Client);
            return request.Valid() && MatchesIdentity(request);
        }
        void SetStatus(string message,Color color){status.Text=message;status.ForeColor=color;}
        void ClearReview(){approvedRequest=null;approval=null;approvedTls=null;}
        void Update()
        {
            bool valid=TryRequest(out var request);
            var tls=CurrentTls();
            detect.Enabled=!busy && !traceOnly;
            clientAuth.Enabled=detect.Enabled && ingress is {Supported:true,RequiresTls:true} &&
                tls?.Valid()==true && SidecarTlsSelection.ValidSecret(smtpPassword.Text);
            allChecks.Enabled=detect.Enabled && ingress is {Supported:true} && (!ingress.RequiresTls || clientAuth.Enabled);
            review.Enabled=!busy && !traceOnly && ingress is {Supported:true} && valid && controlled.Checked && (tls?.Valid() ?? true);
            send.Enabled=review.Enabled && (tls is null || SidecarTlsSelection.ValidSecret(smtpPassword.Text));
            send.Text=approvedRequest==request && approval is not null && approvedTls==tls?"Send two reviewed tests...":"Review + send two tests...";
            trace.Enabled=cloud.Enabled=!busy && valid && traceOnly;
            copy.Enabled=!busy && valid;resume.Enabled=!busy && !traceOnly;
            internalRecipient.ReadOnly=externalRecipient.ReadOnly=busy || traceOnly;
            controlled.Enabled=autoTrace.Enabled=!busy && !traceOnly;
            useTls.Enabled=false;
            foreach(var field in tlsInputs)field.Enabled=!busy && !traceOnly && ingress is {RequiresTls:true};
            close.Enabled=!busy;
        }
        void LockTrace(SidecarMailboxDeliveryRequest request,string? plan)
        {
            traceOnly=true;lockedRequest=request;traceSha=plan;ClearReview();smtpPassword.Clear();
            clientAuthPassed=false;ResetClientStages();ResetUpstream();
            StageState(linuxStage,"Linux / Postfix: trace only",SystemColors.ControlText);
            StageState(deliveryStage,"Delivery: awaiting trace",Color.DarkOrange);Update();
        }
        void ShowReceipt(SidecarDeliveryReceipt receipt)
        {
            results.Rows.Clear();
            foreach(var row in receipt.Rows)
            {
                int i=results.Rows.Add(row.Role,row.Submission,row.SmtpQueueId,row.JournalQueueId,row.Transport,row.Queue,row.Dsn);
                results.Rows[i].DefaultCellStyle.ForeColor=row.Transport switch {
                    "exchange_smtp_accepted"=>Color.SeaGreen,"deferred" or "correlation_unavailable"=>Color.DarkOrange,
                    "bounced"=>Color.Firebrick,_=>SystemColors.ControlText};
            }
            details.Text="Run ID: "+run.Text+Environment.NewLine+"Plan SHA-256: "+receipt.PlanSha+
                Environment.NewLine+(receipt.Port is int port?"Installed port: "+port+Environment.NewLine:"")+
                (receipt.RuntimeSha is string runtime?"Runtime SHA-256: "+runtime+Environment.NewLine:"")+
                (receipt.TlsCertificateSha is string peer?"Verified STARTTLS peer SHA-256: "+peer+Environment.NewLine+
                    "Advertised client AUTH: "+receipt.TlsAuthMechanism+Environment.NewLine:"")+
                (receipt.Source.Length>0?"Journal: "+receipt.Source+Environment.NewLine:"")+
                "SMTP acceptance and Exchange trace do not prove inbox arrival. Never automatically resend.";
        }
        async Task<SidecarDeliveryReceipt> Remote(string action,SidecarMailboxDeliveryRequest request,string? plan=null,
            SidecarTlsSelection? tls=null,string? password=null)
        {
            Guard();
            if(!MatchesIdentity(request) || !TryRequest(out var current) || current!=request)
                throw new InvalidOperationException("Request changed.");
            if(action is "preview" or "submit")
            {
                Fresh();
                if(CurrentTls()!=tls)throw new InvalidOperationException("SMTP ingress selection changed.");
            }
            if(action=="submit" && (!traceOnly || lockedRequest!=request || traceSha!=plan))
                throw new InvalidOperationException("Exact run lock required before submission.");
            string script=EmbeddedAssets.BuildSidecarMailboxDeliveryProbe(action,request.Json(),
                action=="submit"?plan:null,action=="submit"?SidecarMailboxDeliveryClient.Confirm:null,tls,password);
            var result=endpoint.Username=="root"
                ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(9))
                : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(9));
            Guard();
            if(result.ExitCode!=0)throw new InvalidOperationException("Sidecar probe refused or observation unavailable.");
            return SidecarMailboxDeliveryClient.Parse(result.StdOut,action,request,plan,tls);
        }
        async Task Execute(string message,Func<Task> work,bool submission=false)
        {
            if(busy)return;
            busy=true;Update();SetStatus(message,SystemColors.ControlText);
            try{Guard();await work();Guard();}
            catch(Exception ex)
            {
                ClearReview();
                details.AppendText(Environment.NewLine+"Run ID: "+run.Text+" | "+ex.GetType().Name);
                SetStatus(submission?"Submission outcome uncertain. Copy the request and refresh trace; do not resend.":
                    "Review or trace unavailable. No automatic submission. Check the exact identity, route and ingress policy.",Color.DarkOrange);
            }
            finally{busy=false;Update();}
        }
        async Task Refresh(SidecarMailboxDeliveryRequest request,bool includeCloud)
        {
            if(!traceOnly || lockedRequest!=request)throw new InvalidOperationException("Trace-only request required.");
            SidecarDeliveryReceipt local;
            try
            {
                SetStatus("Reading the protected Sidecar ledger, queue and journal...",SystemColors.ControlText);
                local=await Remote("trace",request,traceSha);
                traceSha=local.PlanSha;ShowReceipt(local);
            }
            catch(Exception ex)
            {
                details.AppendText(Environment.NewLine+"Local trace unavailable ("+ex.GetType().Name+").");
                SetStatus("Local trace unavailable; prior observations retained. Do not resend.",Color.DarkOrange);
                return;
            }
            if(!includeCloud)
            {
                SetStatus("Local trace observed. Inbox delivery unverified.",SystemColors.ControlText);return;
            }
            try
            {
                void CloudGuard(){Guard();CheckCloudTenant(request.Tenant);}
                CloudGuard();
                var (payload,attempted)=SidecarMailboxDeliveryClient.ExchangeTracePayload(request,local,DateTimeOffset.UtcNow);
                SetStatus("Reading Exchange Online Message Trace...",SystemColors.ControlText);
                string raw=await RunRecordedExchangeTraceAsync(request.Tenant,request.RunId,attempted,payload,CloudGuard);
                CloudGuard();
                using var document=JsonDocument.Parse(raw);
                var outcomes=document.RootElement.GetProperty("outcomes");
                bool allDelivered=true;
                foreach(DataGridViewRow row in results.Rows)
                {
                    string role=(string)row.Cells[0].Value!;
                    string? state=outcomes.GetProperty(role).GetProperty("state").GetString();
                    row.Cells[7].Value=state;allDelivered &= state=="delivered";
                    row.Cells[7].Style.ForeColor=state switch {
                        "delivered"=>Color.SeaGreen,"failed" or "quarantined" or "filtered_as_spam"=>Color.Firebrick,
                        _=>Color.DarkOrange};
                }
                details.AppendText(Environment.NewLine+"Exchange Online (service-reported):"+Environment.NewLine+raw+
                    Environment.NewLine+"Confirm inbox receipt separately. Trace latency is possible.");
                StageState(deliveryStage,allDelivered?"Delivery: Exchange reported; inbox unverified":
                    "Delivery: Exchange trace requires review",Color.DarkOrange);
                SetStatus(allDelivered?"Both messages reported delivered by Exchange; verify inbox receipt.":
                    "Exchange trace observed; follow up on individual results. Do not resend.",
                    allDelivered?Color.SeaGreen:Color.DarkOrange);
            }
            catch(Exception ex)
            {
                details.AppendText(Environment.NewLine+"Exchange trace unavailable ("+ex.GetType().Name+").");
                SetStatus("Exchange trace unavailable; local observations retained. Do not resend.",Color.DarkOrange);
            }
        }
        async Task DetectIngress()
        {
            if(busy || traceOnly)return;
            ingress=null;ClearReview();smtpPassword.Clear();useTls.Checked=false;
            clientAuthPassed=false;ResetClientStages();ResetUpstream();
            StageState(linuxStage,"Linux / Postfix: checking...",SystemColors.ControlText);
            StageState(deliveryStage,"Delivery: not checked",SystemColors.ControlText);
            tlsName.Items.Clear();smtpUser.Items.Clear();tlsName.Text=smtpUser.Text="";
            results.Rows.Clear();details.Clear();
            await Execute("Detecting installed Sidecar ingress (no mail or client AUTH)...",async ()=>{
                Fresh();
                string nonce=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                string script=EmbeddedAssets.BuildSidecarDeliveryRouteReview(sender,chosen.Tenant,chosen.Client,
                    chosen.Certificate.Sha256,nonce,clientHints:true);
                var result=endpoint.Username=="root"
                    ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(3))
                    : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(3));
                Fresh();
                if(result.ExitCode!=0)throw new InvalidDataException("Installed ingress not verified.");
                var observed=SidecarIngressObservation.Parse(result.StdOut,nonce,chosen.Certificate.Sha256);
                ingress=observed;useTls.Checked=observed.RequiresTls;
                tlsName.Items.AddRange(observed.DnsNames.Cast<object>().ToArray());
                smtpUser.Items.AddRange(observed.AccountNames.Cast<object>().ToArray());
                if(observed.DnsNames.Length==1)tlsName.SelectedIndex=0;
                if(observed.AccountNames.Length==1)smtpUser.SelectedIndex=0;
                StageState(linuxStage,observed.Supported?"Linux / Postfix: observed TCP "+observed.Port:
                    "Linux / Postfix: unsupported ingress",observed.Supported?Color.SeaGreen:Color.DarkOrange);
                if(observed.Supported && !observed.RequiresTls)
                {
                    StageState(tlsStage,"Ingress TLS: not configured",SystemColors.ControlText);
                    StageState(authStage,"Client AUTH: not required",SystemColors.ControlText);
                }
                details.Text="Detected TCP port: "+observed.Port+Environment.NewLine+
                    "Ingress policy: "+observed.Mode+Environment.NewLine+"EHLO: "+observed.Greeting+
                    Environment.NewLine+"Route observation SHA-256: "+observed.RouteSha+Environment.NewLine+
                    "Configured DNS SAN hints: "+observed.DnsNames.Length+
                    " | Managed account file candidates: "+observed.AccountNames.Length+
                    Environment.NewLine+"Hints are not proof of live certificate trust or client AUTH. No hashes are exported."+
                    Environment.NewLine+"No mail sent, no client AUTH tested, no changes applied. A fresh exact review is still required.";
                SetStatus(!observed.Supported?"Observed TLS without mandatory client AUTH is not supported by this probe.":
                    observed.RequiresTls?"Mandatory STARTTLS/AUTH detected on TCP "+observed.Port+
                        ". Select detected DNS/account or enter manually; review verifies TLS.":"Private unauthenticated ingress detected on TCP "+
                        observed.Port+". Enter two authorized recipients.",
                    observed.Supported?Color.SeaGreen:Color.DarkOrange);
            });
            if(ingress is null)StageState(linuxStage,"Linux / Postfix: unverified",Color.DarkOrange);
        }
        async Task Preview(SidecarMailboxDeliveryRequest request)
        {
            ClearReview();
            var tls=CurrentTls();
            await Execute("Reviewing the exact installed Sidecar route (no mail)...",async ()=>{
                var receipt=await Remote("preview",request,tls:tls);
                Fresh();
                if(CurrentTls()!=tls || ingress is not {Supported:true} observed ||
                    observed.Port!=receipt.Port || observed.RequiresTls!=(tls is not null))
                {
                    ingress=null;useTls.Checked=false;smtpPassword.Clear();
                    StageState(linuxStage,"Linux / Postfix: changed",Color.DarkOrange);ResetUpstream();
                    throw new InvalidOperationException("Installed ingress changed. Detect again.");
                }
                if(tls is not null)StageState(tlsStage,"Ingress TLS: observed",Color.SeaGreen);
                approvedRequest=request;approval=receipt;approvedTls=tls;ShowReceipt(receipt);
                SetStatus(tls is null?"Exact private Sidecar route reviewed. Approve recipients before sending.":
                    "STARTTLS certificate and AUTH capability reviewed. Client credentials have not been tested.",Color.SeaGreen);
            });
        }
        async Task TestClientAuth()
        {
            clientAuthPassed=false;ResetClientStages();ResetUpstream();
            if(!clientAuth.Enabled || ingress is not {Supported:true,RequiresTls:true} observed ||
                CurrentTls() is not { } tls || !tls.Valid())return;
            string? password=smtpPassword.Text;
            if(!SidecarTlsSelection.ValidSecret(password))return;
            ClearReview();
            await Execute("Testing one Sidecar client SMTP AUTH without sending mail...",async ()=>{
                try
                {
                    Fresh();
                    string nonce=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                    var request=new SidecarClientAuthRequest(sender,chosen.Tenant,chosen.Client,chosen.Certificate.Sha256,
                        nonce,observed.RouteSha,observed.Port);
                    string script=EmbeddedAssets.BuildSidecarClientAuthCheck(request,tls,password!);
                    var result=endpoint.Username=="root"
                        ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(9))
                        : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(9));
                    Fresh();
                    if(result.ExitCode!=0 || CurrentTls()!=tls || ingress!=observed)
                        throw new InvalidDataException("Unverified client AUTH result.");
                    var receipt=SidecarClientAuthResult.Parse(result.StdOut,request);
                    if(!receipt.Accepted)smtpPassword.Clear();
                    clientAuthPassed=receipt.Accepted;
                    if(receipt.CertificateSha.Length>0 && receipt.Status!="route_changed")
                        StageState(tlsStage,"Ingress TLS: observed",Color.SeaGreen);
                    else StageState(tlsStage,"Ingress TLS: unverified",Color.DarkOrange);
                    StageState(authStage,receipt.Accepted?"Client AUTH: accepted (235)":
                        "Client AUTH: "+receipt.Status,receipt.Accepted?Color.SeaGreen:Color.DarkOrange);
                    if(receipt.Status is "route_changed" or "route_unverified")
                    {
                        ingress=null;useTls.Checked=false;
                        StageState(linuxStage,"Linux / Postfix: unverified",Color.DarkOrange);
                    }
                    SetStatus(receipt.Guidance(),receipt.Accepted?Color.SeaGreen:Color.DarkOrange);
                    details.AppendText(Environment.NewLine+"Client AUTH only: "+receipt.Guidance()+
                        Environment.NewLine+"No envelope, DATA, queue entry or automatic retry.");
                }
                catch
                {
                    smtpPassword.Clear();clientAuthPassed=false;
                    StageState(authStage,"Client AUTH: unverified",Color.DarkOrange);
                    throw;
                }
                finally{password=null;}
            });
        }
        async Task RunNoMailChecks()
        {
            if(!allChecks.Enabled || ingress is not {Supported:true} observed)return;
            var selectedTls=CurrentTls();
            if(!ConfirmDestructive("Run Sidecar no-mail checks",
                "Host: "+endpoint.Host+Environment.NewLine+"Installed Sidecar TCP: "+observed.Port+
                Environment.NewLine+"Tenant: "+chosen.Tenant+Environment.NewLine+"Sender: "+sender+
                Environment.NewLine+"Run the applicable local client AUTH check, then the existing Microsoft 365 OAuth SMTP AUTH diagnostic as the installed service account. "+
                "No messages will be submitted. No retry or configuration change is authorized. "+
                "Host-controlled SSH/sudo input auditing may record the client password.",
                PrimaryMailboxOfflineClient.SidecarAuthOnly,dialog))return;
            if(!allChecks.Enabled || ingress!=observed || CurrentTls()!=selectedTls)return;
            ResetUpstream();
            if(observed.RequiresTls)
            {
                await TestClientAuth();
                if(!clientAuthPassed || ingress!=observed || CurrentTls()!=selectedTls)return;
            }
            await Execute("Checking installed Sidecar OAuth against Microsoft 365 (no mail)...",async ()=>{
                try
                {
                    Fresh();
                    if(ingress!=observed || CurrentTls()!=selectedTls)
                        throw new InvalidOperationException("Ingress selection changed.");
                    string nonce=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                    string script=EmbeddedAssets.BuildSidecarOAuthAuthOnly(sender,chosen.Tenant,chosen.Client,
                        chosen.Certificate.Sha256,nonce,PrimaryMailboxOfflineClient.SidecarAuthOnly,diagnostic:true);
                    var result=endpoint.Username=="root"
                        ? await SshRemote.ExecuteAsync(endpoint,"bash -s",script,TimeSpan.FromMinutes(4))
                        : await SshRemote.RunRootScriptAsync(endpoint,script,TimeSpan.FromMinutes(4));
                    Fresh();
                    if(result.ExitCode!=0)throw new InvalidDataException("Upstream diagnostic unavailable.");
                    var upstream=SidecarUpstreamAuthResult.Parse(result.StdOut,nonce,chosen.Certificate.Sha256);
                    if(upstream.RuntimeSha!=observed.RuntimeSha)
                        throw new InvalidDataException("Exact upstream runtime not verified.");
                    // Re-observe the route after the independently checked OAuth session.
                    string routeNonce=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                    string routeScript=EmbeddedAssets.BuildSidecarDeliveryRouteReview(sender,chosen.Tenant,chosen.Client,
                        chosen.Certificate.Sha256,routeNonce,clientHints:true);
                    var after=endpoint.Username=="root"
                        ? await SshRemote.ExecuteAsync(endpoint,"bash -s",routeScript,TimeSpan.FromMinutes(3))
                        : await SshRemote.RunRootScriptAsync(endpoint,routeScript,TimeSpan.FromMinutes(3));
                    Fresh();
                    if(after.ExitCode!=0 || !observed.SameRoute(SidecarIngressObservation.Parse(
                        after.StdOut,routeNonce,chosen.Certificate.Sha256)) || ingress!=observed || CurrentTls()!=selectedTls)
                    {
                        ingress=null;useTls.Checked=false;smtpPassword.Clear();
                        StageState(linuxStage,"Linux / Postfix: changed or unverified",Color.DarkOrange);
                        throw new InvalidDataException("Route changed during no-mail checks.");
                    }
                    StageState(upstreamStage,upstream.AuthObserved?"Microsoft 365 OAuth: observed":"Microsoft 365 OAuth: unverified",
                        upstream.AuthObserved?Color.SeaGreen:Color.DarkOrange);
                    SetStatus(upstream.AuthObserved?"Applicable no-mail checks observed. Actual message delivery is not verified.":
                        "Sidecar route observed; Microsoft 365 AUTH not verified.",upstream.AuthObserved?Color.SeaGreen:Color.DarkOrange);
                    details.AppendText(Environment.NewLine+"Diagnostic: "+upstream.Diagnostic+Environment.NewLine+
                        OAuthAuthDiagnostic.Guidance(upstream.Diagnostic)+
                        Environment.NewLine+"No message submitted. Independent delivery review remains required.");
                }
                catch
                {
                    StageState(upstreamStage,"Microsoft 365 OAuth: unverified",Color.DarkOrange);
                    throw;
                }
            });
        }
        allChecks.Click+=async (_,_)=>await RunNoMailChecks();
        clientAuth.Click+=async (_,_)=>await TestClientAuth();
        detect.Click+=async (_,_)=>await DetectIngress();
        dialog.Shown+=async (_,_)=>await DetectIngress();
        review.Click+=async (_,_)=>{if(review.Enabled && TryRequest(out var request))await Preview(request);};
        send.Click+=async (_,_)=>{
            if(!send.Enabled || !TryRequest(out var request))return;
            var tls=CurrentTls();
            if(approvedRequest!=request || approval is null || approvedTls!=tls)await Preview(request);
            if(!send.Enabled || approvedRequest!=request || approvedTls!=tls || approval is not {Port:int port} reviewed ||
                !TryRequest(out var current) || current!=request || !controlled.Checked)return;
            bool includeCloud=autoTrace.Checked;
            if(!ConfirmDestructive("Send two real Sidecar delivery tests",
                "Host: "+endpoint.Host+Environment.NewLine+"Installed Sidecar TCP: "+port+
                Environment.NewLine+"Sender: "+request.Sender+Environment.NewLine+"Internal: "+request.Internal+
                Environment.NewLine+"External: "+request.External+Environment.NewLine+"Run ID: "+request.RunId+
                Environment.NewLine+"The reserved run cannot be submitted twice. Copy the trace request before sending. "+
                "No primary Postfix, TLS downgrade or client AUTH bypass is allowed. "+
                "Domain comparison is not tenant membership proof."+
                (tls is null?"":Environment.NewLine+"STARTTLS DNS name: "+tls.Hostname+
                    Environment.NewLine+"SMTP username: "+tls.Username+
                    Environment.NewLine+"Verified peer SHA-256: "+reviewed.TlsCertificateSha+
                    Environment.NewLine+"The password is passed through protected SSH stdin, not saved by the manager. "+
                    "Host-controlled SSH/sudo input auditing may record it; use a dedicated test credential."),
                SidecarMailboxDeliveryClient.Confirm,dialog))return;
            if(!send.Enabled || !TryRequest(out current) || current!=request || approvedRequest!=request ||
                approval!=reviewed || approvedTls!=tls || CurrentTls()!=tls || !controlled.Checked || autoTrace.Checked!=includeCloud)return;
            string? password=tls is null?null:smtpPassword.Text;
            if(tls is not null && !SidecarTlsSelection.ValidSecret(password))return;
            LockTrace(request,reviewed.PlanSha);
            WriteLine("Sidecar delivery probe approved. Retain Run ID: "+request.RunId);
            await Execute("Submitting through the exact reviewed Sidecar listener...",async ()=>{
                SidecarDeliveryReceipt receipt;
                try{receipt=await Remote("submit",request,reviewed.PlanSha,tls,password);}
                finally{password=null;}
                ShowReceipt(receipt);
                StageState(deliveryStage,"Delivery: submission recorded",Color.DarkOrange);
                SetStatus("Submission observations recorded. Inbox delivery unverified.",SystemColors.ControlText);
                if(includeCloud)await Refresh(request,true);
            },submission:true);
        };
        trace.Click+=async (_,_)=>{
            if(trace.Enabled && lockedRequest is { } request)
                await Execute("Refreshing Sidecar trace without sending...",()=>Refresh(request,false));
        };
        cloud.Click+=async (_,_)=>{
            if(cloud.Enabled && lockedRequest is { } request)
                await Execute("Refreshing Sidecar and Exchange trace without sending...",()=>Refresh(request,true));
        };
        copy.Click+=(_,_)=>{
            if(!copy.Enabled || !TryRequest(out var request))return;
            try{Clipboard.SetText(request.Json());SetStatus("Trace request copied. Contains private addresses and IDs, no credentials.",SystemColors.ControlText);}
            catch(System.Runtime.InteropServices.ExternalException){SetStatus("Clipboard unavailable.",Color.DarkOrange);}
        };
        resume.Click+=(_,_)=>{
            if(!resume.Enabled)return;
            try
            {
                Guard();
                var request=SidecarMailboxDeliveryRequest.Parse(Clipboard.GetText());
                if(!MatchesIdentity(request))throw new InvalidDataException("Different selected Sidecar identity.");
                internalRecipient.Text=request.Internal;externalRecipient.Text=request.External;run.Text=request.RunId;
                LockTrace(request,null);
                SetStatus("Trace-only request restored. Use the original host; this session cannot send.",SystemColors.ControlText);
            }
            catch(Exception){SetStatus("Invalid saved request or selected identity mismatch.",Color.DarkOrange);}
        };
        foreach(var field in inputs)field.TextChanged+=(_,_)=>{ClearReview();results.Rows.Clear();Update();};
        controlled.CheckedChanged+=(_,_)=>{ClearReview();Update();};
        useTls.CheckedChanged+=(_,_)=>{ClearReview();if(!useTls.Checked)smtpPassword.Clear();Update();};
        tlsName.TextChanged+=(_,_)=>{ClearReview();clientAuthPassed=false;ResetClientStages();ResetUpstream();Update();};
        smtpUser.TextChanged+=(_,_)=>{ClearReview();clientAuthPassed=false;ResetClientStages();ResetUpstream();Update();};
        smtpPassword.TextChanged+=(_,_)=>{clientAuthPassed=false;ResetClientStages();ResetUpstream();Update();};
        dialog.FormClosing+=(_,e)=>{if(busy)e.Cancel=true;else smtpPassword.Clear();};
        void Wrap()=>intro.MaximumSize=status.MaximumSize=controlled.MaximumSize=autoTrace.MaximumSize=
            new Size(Math.Max(200,dialog.ClientSize.Width-36),0);
        dialog.ClientSizeChanged+=(_,_)=>Wrap();Wrap();
        layout.Controls.Add(intro,0,0);layout.Controls.Add(fields,0,1);layout.Controls.Add(controlled,0,2);
        layout.Controls.Add(autoTrace,0,3);layout.Controls.Add(stages,0,4);layout.Controls.Add(status,0,5);
        layout.Controls.Add(resultPanel,0,6);layout.Controls.Add(buttons,0,7);
        dialog.Controls.Add(layout);dialog.CancelButton=close;Update();
        dialog.ShowDialog(this);
        return Task.CompletedTask;
    }
}
