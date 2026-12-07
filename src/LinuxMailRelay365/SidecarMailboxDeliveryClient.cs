using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LinuxMailRelay365;

internal sealed record SidecarMailboxDeliveryRequest(string RunId,string Sender,string Internal,string External,
    string Domain,string CertificateSha,Guid Tenant,Guid Client)
{
    // Same strict ASCII address and domain grammar as the primary probe, but
    // a separate wire contract. CertificateSha is never a recovery authority.
    internal bool Valid()=>new PrimaryMailboxDeliveryRequest(RunId,Sender,Internal,External,
        Domain,CertificateSha,Tenant,Client).Valid();
    private SortedDictionary<string,string> Fields()
    {
        if(!Valid()) throw new InvalidDataException("Invalid Sidecar delivery request.");
        return new(StringComparer.Ordinal) {
            ["run_id"]=RunId,["sender"]=Sender,["internal"]=Internal,["external"]=External,
            ["accepted_domain"]=Domain,["certificate_sha256"]=CertificateSha,
            ["tenant_id"]=Tenant.ToString("D"),["client_id"]=Client.ToString("D")};
    }
    internal string Json()=>JsonSerializer.Serialize(Fields());
    internal string RequestSha()=>Convert.ToHexString(SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(Fields(),new JsonSerializerOptions {
            Encoder=JavaScriptEncoder.UnsafeRelaxedJsonEscaping}))).ToLowerInvariant();
    internal static SidecarMailboxDeliveryRequest Parse(string raw)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"run_id","sender","internal","external","accepted_domain",
            "certificate_sha256","tenant_id","client_id");
        string Read(string name)=>PrimaryMailboxDeliveryClient.Read(root,name);
        var tenant=Guid.ParseExact(Read("tenant_id"),"D");
        var client=Guid.ParseExact(Read("client_id"),"D");
        var request=new SidecarMailboxDeliveryRequest(Read("run_id"),Read("sender"),Read("internal"),
            Read("external"),Read("accepted_domain"),Read("certificate_sha256"),tenant,client);
        if(!request.Valid() || tenant.ToString("D")!=Read("tenant_id") || client.ToString("D")!=Read("client_id"))
            throw new InvalidDataException("Invalid saved Sidecar request.");
        return request;
    }
}

// Observation only; never authorizes a submission or replaces the exact preview.
internal sealed record SidecarIngressObservation(int Port,string Mode,string Greeting,string RouteSha,
    string[] DnsNames,string[] AccountNames,string RuntimeSha)
{
    internal bool RequiresTls=>Mode=="client_tls_auth_required";
    internal bool Supported=>RequiresTls ? Greeting=="starttls_offered" :
        Mode=="private_no_client_auth" && Greeting=="plaintext_greeting";

    internal static SidecarIngressObservation Parse(string raw,string nonce,string certificateSha)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"status","nonce","certificate_sha256","port","queue",
            "ingress","greeting","route_sha256","mail_sent","client_auth_tested","changes_applied",
            "tls_dns_names","smtp_account_names","runtime_sha256");
        string Read(string name)=>PrimaryMailboxDeliveryClient.Read(root,name);
        string mode=Read("ingress"),greeting=Read("greeting"),route=Read("route_sha256"),runtime=Read("runtime_sha256");
        int port=root.GetProperty("port").GetInt32();
        if(!PrimaryMailboxOfflineClient.IsSha(nonce) || !PrimaryMailboxOfflineClient.IsSha(certificateSha) ||
            Read("status")!="sidecar_route_observed" || Read("nonce")!=nonce ||
            Read("certificate_sha256")!=certificateSha || Read("queue")!="/var/spool/linuxmailrelay365-sidecar" ||
            !SmtpIngressPort.Supported(port) || !PrimaryMailboxOfflineClient.IsSha(route) || !PrimaryMailboxOfflineClient.IsSha(runtime) ||
            mode is not ("private_no_client_auth" or "client_tls_auth_required") ||
            greeting is not ("plaintext_greeting" or "starttls_offered") ||
            (mode=="client_tls_auth_required" && greeting!="starttls_offered") ||
            root.GetProperty("mail_sent").ValueKind!=JsonValueKind.False ||
            root.GetProperty("client_auth_tested").ValueKind!=JsonValueKind.False ||
            root.GetProperty("changes_applied").ValueKind!=JsonValueKind.False)
            throw new InvalidDataException("Unverified Sidecar ingress observation.");
        string[] ReadHints(string name,int limit,Func<string,bool> valid)
        {
            var array=root.GetProperty(name);
            if(array.ValueKind!=JsonValueKind.Array || array.GetArrayLength()>limit)
                throw new InvalidDataException("Invalid Sidecar input hints.");
            var values=new List<string>();
            foreach(var item in array.EnumerateArray())
            {
                if(item.ValueKind!=JsonValueKind.String || item.GetString() is not string value ||
                    !valid(value) || values.Contains(value,StringComparer.OrdinalIgnoreCase))
                    throw new InvalidDataException("Invalid Sidecar input hint.");
                values.Add(value);
            }
            return values.ToArray();
        }
        string[] dns=ReadHints("tls_dns_names",32,x=>new SidecarTlsSelection(x,"fixture").Valid());
        string[] accounts=ReadHints("smtp_account_names",64,x=>
            Regex.IsMatch(x,@"\A[A-Za-z0-9][A-Za-z0-9._@-]{2,63}\z"));
        if(mode!="client_tls_auth_required" && (dns.Length!=0 || accounts.Length!=0))
            throw new InvalidDataException("Unexpected Sidecar input hints.");
        return new(port,mode,greeting,route,dns,accounts,runtime);
    }

    internal bool SameRoute(SidecarIngressObservation other)=>Port==other.Port && Mode==other.Mode &&
        Greeting==other.Greeting && RouteSha==other.RouteSha && RuntimeSha==other.RuntimeSha;

    internal static bool SelfTest()
    {
        string nonce=new('a',64),cert=new('b',64),route=new('c',64),runtime=new('f',64);
        string raw=JsonSerializer.Serialize(new {status="sidecar_route_observed",nonce,
            certificate_sha256=cert,port=2526,queue="/var/spool/linuxmailrelay365-sidecar",
            ingress="private_no_client_auth",greeting="plaintext_greeting",route_sha256=route,
            mail_sent=false,client_auth_tested=false,changes_applied=false,
            tls_dns_names=Array.Empty<string>(),smtp_account_names=Array.Empty<string>(),runtime_sha256=runtime});
        var plain=Parse(raw,nonce,cert);
        if(!plain.Supported || plain.RequiresTls || plain.Port!=2526 || plain.RuntimeSha!=runtime ||
            !plain.SameRoute(plain with {AccountNames=["new-user"]}) || plain.SameRoute(plain with {RuntimeSha=route}) ||
            plain.SameRoute(plain with {RouteSha=runtime}) || plain.SameRoute(plain with {Port=2527})) return false;
        string offered=raw.Replace("plaintext_greeting","starttls_offered",StringComparison.Ordinal);
        if(Parse(offered,nonce,cert).Supported) return false;
        string secured=offered.Replace("private_no_client_auth","client_tls_auth_required",StringComparison.Ordinal);
        var tls=Parse(secured,nonce,cert);
        if(!tls.Supported || !tls.RequiresTls) return false;
        string hinted=secured.Replace("\"tls_dns_names\":[]","\"tls_dns_names\":[\"smtp.example.org\"]")
            .Replace("\"smtp_account_names\":[]","\"smtp_account_names\":[\"relay-user\"]");
        var hints=Parse(hinted,nonce,cert);
        if(!hints.DnsNames.SequenceEqual(new[]{"smtp.example.org"}) ||
            !hints.AccountNames.SequenceEqual(new[]{"relay-user"})) return false;
        foreach(string bad in new[]{raw.Replace(runtime,"bad"),hinted.Replace("smtp.example.org","*.example.org"),
            hinted.Replace("relay-user","relay-user:secret"),
            hinted.Replace("\"relay-user\"","\"relay-user\",\"RELAY-USER\""),
            hinted.Replace("client_tls_auth_required","private_no_client_auth"),raw.Replace(nonce,new string('d',64)),raw.Replace(cert,new string('e',64)),
            raw.Replace("/var/spool/linuxmailrelay365-sidecar","/var/spool/postfix"),
            raw.Replace("2526","587"),raw.Replace("private_no_client_auth","client_tls_auth_required"),
            raw.Replace("private_no_client_auth","unknown"),
            raw.Replace("\"mail_sent\":false","\"mail_sent\":true"),
            raw.Replace("\"client_auth_tested\":false","\"client_auth_tested\":true"),
            raw.Replace("\"changes_applied\":false","\"changes_applied\":true")})
        {
            try{Parse(bad,nonce,cert);return false;}catch(InvalidDataException){}
        }
        return true;
    }
}

internal sealed record SidecarTlsSelection(string Hostname,string Username)
{
    internal bool Valid()=>Hostname.Length<=253 &&
        Regex.IsMatch(Hostname,@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z") &&
        !Regex.IsMatch(Hostname,@"\A[0-9.]+\z") &&
        Username.Length is >=1 and <=254 && Username.All(c=>c>=33 && c<=126);
    internal static bool ValidSecret(string? secret)=>secret is {Length:>=1 and <=256} &&
        secret.All(c=>c>=32 && c<=126);
}

internal sealed record SidecarClientAuthRequest(string Sender,Guid Tenant,Guid Client,string CertificateSha,
    string Nonce,string RouteSha,int Port)
{
    internal const string Confirm="CHECK_SIDECAR_CLIENT_AUTH_WITHOUT_MAIL";
    internal bool Valid()=>PrimaryCloudMailboxReceipt.ValidAddress(Sender) && Tenant!=Guid.Empty && Client!=Guid.Empty &&
        PrimaryMailboxOfflineClient.IsSha(CertificateSha) && PrimaryMailboxOfflineClient.IsSha(Nonce) &&
        PrimaryMailboxOfflineClient.IsSha(RouteSha) && SmtpIngressPort.Supported(Port);
}
internal sealed record SidecarClientAuthResult(string Status,int SmtpCode,bool Attempted,string CertificateSha,string Mechanism)
{
    internal bool Accepted=>Status=="client_auth_accepted";
    internal static SidecarClientAuthResult Parse(string raw,SidecarClientAuthRequest request)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"status","nonce","route_sha256","port","smtp_code",
            "client_auth_attempted","tls_certificate_sha256","tls_auth_mechanism","mail_sent","changes_applied","automatic_retry");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        string status=Read("status"),peer=Read("tls_certificate_sha256"),mechanism=Read("tls_auth_mechanism");
        int code=root.GetProperty("smtp_code").GetInt32();
        bool attempted=root.GetProperty("client_auth_attempted").GetBoolean();
        bool peerObserved=PrimaryMailboxOfflineClient.IsSha(peer) && mechanism is "PLAIN" or "LOGIN";
        bool noPeer=peer.Length==0 && mechanism.Length==0;
        bool validStatus=status switch {
            "client_auth_accepted"=>attempted && code==235 && peerObserved,
            "client_auth_rejected"=>attempted && code is >=500 and <=599 && peerObserved,
            "client_auth_temporary_failure"=>attempted && code is >=400 and <=499 && peerObserved,
            "client_auth_uncertain"=>attempted && code==0 && peerObserved,
            "route_changed"=>code==0 && (attempted?peerObserved:peerObserved||noPeer),
            "route_unverified" or "tls_certificate_untrusted" or "tls_or_protocol_unavailable" or
                "connection_unavailable"=>!attempted && code==0 && noPeer,
            _=>false};
        if(!request.Valid() || Read("nonce")!=request.Nonce || Read("route_sha256")!=request.RouteSha ||
            root.GetProperty("port").GetInt32()!=request.Port || !validStatus ||
            root.GetProperty("mail_sent").ValueKind!=JsonValueKind.False ||
            root.GetProperty("changes_applied").ValueKind!=JsonValueKind.False ||
            root.GetProperty("automatic_retry").ValueKind!=JsonValueKind.False)
            throw new InvalidDataException("Unverified Sidecar client AUTH observation.");
        return new(status,code,attempted,peer,mechanism);
    }
    internal string Guidance()=>Status switch {
        "client_auth_accepted"=>"Client SMTP AUTH accepted (235). No mail sent; Microsoft 365 delivery is not tested.",
        "client_auth_rejected"=>"Client AUTH rejected ("+SmtpCode+"). Check account, password and Dovecot policy.",
        "client_auth_temporary_failure"=>"Temporary SMTP AUTH failure ("+SmtpCode+"). Check Dovecot service and logs before retrying.",
        "client_auth_uncertain"=>"AUTH outcome uncertain. Check server logs before trying again.",
        "route_changed"=>"Installed ingress changed. Detect it again before testing.",
        "route_unverified"=>"Installed Sidecar route could not be verified. Refresh Linux discovery.",
        "tls_certificate_untrusted"=>"TLS certificate not trusted or DNS name mismatch. Check Linux CA trust and SAN.",
        "tls_or_protocol_unavailable"=>"STARTTLS or supported AUTH capability unavailable. Check the listener configuration.",
        _=>"Sidecar loopback SMTP connection unavailable. Check service and installed port."};
    internal static bool SelfTest()
    {
        string a=new('a',64),b=new('b',64),c=new('c',64);
        var req=new SidecarClientAuthRequest("relay@example.org",Guid.Parse("11111111-1111-1111-1111-111111111111"),
            Guid.Parse("22222222-2222-2222-2222-222222222222"),a,b,c,2526);
        string raw=JsonSerializer.Serialize(new {status="client_auth_accepted",nonce=b,route_sha256=c,port=2526,
            smtp_code=235,client_auth_attempted=true,tls_certificate_sha256=a,tls_auth_mechanism="PLAIN",
            mail_sent=false,changes_applied=false,automatic_retry=false});
        if(!Parse(raw,req).Accepted) return false;
        string denied=raw.Replace("client_auth_accepted","client_auth_rejected").Replace("235","535");
        if(Parse(denied,req).Accepted || Parse(denied,req).SmtpCode!=535) return false;
        foreach(string bad in new[]{raw.Replace(b,a),raw.Replace("2526","2525"),
            raw.Replace("235","535"),raw.Replace("\"mail_sent\":false","\"mail_sent\":true"),
            raw.Replace("\"client_auth_attempted\":true","\"client_auth_attempted\":false"),
            raw.Replace("PLAIN","CRAM-MD5")})
        {
            try{Parse(bad,req);return false;}catch(InvalidDataException){}
        }
        string script=EmbeddedAssets.BuildSidecarClientAuthCheck(req,new("smtp.example.org","relay-user"),"fixture-secret");
        return script.Contains("client-auth --confirm="+SidecarClientAuthRequest.Confirm,StringComparison.Ordinal) &&
            !script.Contains("fixture-secret",StringComparison.Ordinal);
    }
}

internal sealed record SidecarDeliveryRow(string Role,string Submission,string SmtpQueueId,string JournalQueueId,
    string Transport,string Queue,string Dsn);
internal sealed record SidecarDeliveryReceipt(string PlanSha,int? Port,string? RuntimeSha,string Source,
    SidecarDeliveryRow[] Rows,long? StartedUnix=null,string? RequestSha=null,
    string? TlsCertificateSha=null,string? TlsAuthMechanism=null);

internal sealed record SidecarUpstreamAuthResult(string RuntimeSha,bool AuthObserved,string Diagnostic)
{
    internal static SidecarUpstreamAuthResult Parse(string raw,string nonce,string certificateSha)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"status","nonce","certificate_sha256","runtime_sha256",
            "diagnostic","mail_sent","changes_applied","automatic_retry");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        string status=Read("status"),runtime=Read("runtime_sha256"),reason=Read("diagnostic");
        if(!PrimaryMailboxOfflineClient.IsSha(nonce) || !PrimaryMailboxOfflineClient.IsSha(certificateSha) ||
            Read("nonce")!=nonce || Read("certificate_sha256")!=certificateSha ||
            !PrimaryMailboxOfflineClient.IsSha(runtime) || status is not ("auth_only_observed" or "auth_only_unverified") ||
            !OAuthAuthDiagnostic.Valid(reason,status=="auth_only_observed") ||
            root.GetProperty("mail_sent").ValueKind!=JsonValueKind.False ||
            root.GetProperty("changes_applied").ValueKind!=JsonValueKind.False ||
            root.GetProperty("automatic_retry").ValueKind!=JsonValueKind.False)
            throw new InvalidDataException("Unverified Sidecar upstream AUTH receipt.");
        return new(runtime,status=="auth_only_observed",reason);
    }
    internal static bool SelfTest()
    {
        string a=new('a',64),b=new('b',64),c=new('c',64);
        string raw=JsonSerializer.Serialize(new {status="auth_only_observed",nonce=a,certificate_sha256=b,
            runtime_sha256=c,diagnostic="none",mail_sent=false,changes_applied=false,automatic_retry=false});
        if(Parse(raw,a,b)!=new SidecarUpstreamAuthResult(c,true,"none"))return false;
        string failed=raw.Replace("auth_only_observed","auth_only_unverified")
            .Replace("\"diagnostic\":\"none\"","\"diagnostic\":\"entra_token_rejected\"");
        if(Parse(failed,a,b)!=new SidecarUpstreamAuthResult(c,false,"entra_token_rejected"))return false;
        foreach(string bad in new[]{raw.Replace(a,c),raw.Replace(b,c),raw.Replace(c,"bad"),
            raw.Replace("\"diagnostic\":\"none\"","\"diagnostic\":\"entra_token_rejected\""),
            failed.Replace("entra_token_rejected","none"),failed.Replace("entra_token_rejected","secret_detail"),
            raw.Replace("\"mail_sent\":false","\"mail_sent\":true"),
            raw.Replace("\"changes_applied\":false","\"changes_applied\":true"),
            raw.Replace("\"automatic_retry\":false","\"automatic_retry\":true")})
        {
            try{Parse(bad,a,b);return false;}catch(InvalidDataException){}
        }
        return true;
    }
}

internal static class SidecarMailboxDeliveryClient
{
    internal const string Confirm="SEND_REVIEWED_SIDECAR_MAILBOX_TESTS";
    private static void Need(bool ok)
    {
        if(!ok) throw new InvalidDataException("Unverified Sidecar delivery receipt.");
    }
    private static bool Qid(string value)=>value.Length==0 ||
        Regex.IsMatch(value,@"\A[A-Za-z0-9]{5,80}\z");

    internal static SidecarDeliveryReceipt Parse(string raw,string action,SidecarMailboxDeliveryRequest request,string? expectedSha,
        SidecarTlsSelection? tls=null)
    {
        Need(request.Valid() && action is "preview" or "submit" or "trace");
        Need(tls is null || (action!="trace" && tls.Valid()));
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        if(action=="preview")
        {
            string[] fields=["status","run_id","plan_sha256","port","runtime_sha256",
                "mail_sent","inbox_verified","automatic_retry","recipient_role_proof"];
            PrimaryMailboxDeliveryClient.Exact(root,tls is null?fields:[..fields,"tls_certificate_sha256","tls_auth_mechanism"]);
        }
        else if(action=="submit")
            PrimaryMailboxDeliveryClient.Exact(root,"status","run_id","plan_sha256","outcomes","inbox_verified","automatic_retry");
        else
            PrimaryMailboxDeliveryClient.Exact(root,"status","run_id","plan_sha256","source","started_unix",
                "request_sha256","outcomes","inbox_verified","automatic_retry");
        string plan=Read("plan_sha256");
        Need(Read("status")== (action=="preview"?"review_ready":action=="submit"?"submission_recorded":"trace_observed") &&
            Read("run_id")==request.RunId && PrimaryMailboxOfflineClient.IsSha(plan) &&
            (expectedSha is null || expectedSha==plan) &&
            root.GetProperty("inbox_verified").ValueKind==JsonValueKind.False &&
            root.GetProperty("automatic_retry").ValueKind==JsonValueKind.False);
        if(action=="preview")
        {
            int port=root.GetProperty("port").GetInt32();
            string runtime=Read("runtime_sha256");
            Need(expectedSha is null && SmtpIngressPort.Supported(port) &&
                PrimaryMailboxOfflineClient.IsSha(runtime) &&
                root.GetProperty("mail_sent").ValueKind==JsonValueKind.False &&
                Read("recipient_role_proof")=="domain_comparison_only");
            string? peer=tls is null?null:Read("tls_certificate_sha256");
            string? mechanism=tls is null?null:Read("tls_auth_mechanism");
            Need(tls is null || (PrimaryMailboxOfflineClient.IsSha(peer) && mechanism is "PLAIN" or "LOGIN"));
            return new(plan,port,runtime,"",[],TlsCertificateSha:peer,TlsAuthMechanism:mechanism);
        }
        if(action=="submit") Need(PrimaryMailboxOfflineClient.IsSha(expectedSha));
        string source=action=="trace"?Read("source"):"";
        long? started=null;
        string? requestSha=null;
        if(action=="trace")
        {
            started=root.GetProperty("started_unix").GetInt64();
            requestSha=Read("request_sha256");
            Need(source is "journal_recent_only" or "journal_unavailable");
            Need(started.Value>0 && started.Value<=DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds() &&
                requestSha==request.RequestSha());
        }
        var outcomes=root.GetProperty("outcomes");
        Need(outcomes.ValueKind==JsonValueKind.Object);
        string[] keys=outcomes.EnumerateObject().Select(p=>p.Name).ToArray();
        Need(keys.Distinct(StringComparer.Ordinal).Count()==keys.Length &&
            keys.All(k=>k is "internal" or "external") &&
            (action=="trace"?keys.Length==2:keys.Contains("internal")));
        var rows=new List<SidecarDeliveryRow>();
        foreach(string role in new[]{"internal","external"})
        {
            if(!outcomes.TryGetProperty(role,out var row))
            {
                Need(action=="submit");
                rows.Add(new(role,"not_attempted","","","not_attempted","",""));
                continue;
            }
            string sub=PrimaryMailboxDeliveryClient.Read(row,"submission");
            string smtp=PrimaryMailboxDeliveryClient.Read(row,"smtp_queue_id");
            Need(Qid(smtp) && (smtp.Length==0 || sub=="local_submission_accepted"));
            if(action=="submit")
            {
                PrimaryMailboxDeliveryClient.Exact(row,"submission","smtp_queue_id");
                Need(sub is "local_submission_accepted" or "submission_uncertain");
                rows.Add(new(role,sub,smtp,"","not_observed","",""));
                continue;
            }
            Need(row.ValueKind==JsonValueKind.Object);
            string[] fields=row.EnumerateObject().Select(p=>p.Name).ToArray();
            Need(fields.Distinct(StringComparer.Ordinal).Count()==fields.Length &&
                fields.All(k=>k is "submission" or "smtp_queue_id" or "transport" or "queue_id" or "queue" or "dsn"));
            string Optional(string name)=>row.TryGetProperty(name,out _)?PrimaryMailboxDeliveryClient.Read(row,name):"";
            string transport=PrimaryMailboxDeliveryClient.Read(row,"transport"),
                journal=Optional("queue_id"),queue=Optional("queue"),dsn=Optional("dsn");
            Need(sub is "not_attempted" or "attempted" or "local_submission_accepted" or "submission_uncertain");
            Need(transport is "not_attempted" or "correlation_unavailable" or "unknown" or
                "exchange_smtp_accepted" or "pipe_sent_exchange_unverified" or "deferred" or "bounced");
            Need(Qid(journal) && (smtp.Length==0 || journal.Length==0 || smtp==journal));
            Need(queue is "" or "not_observed" or "active" or "deferred" or "incoming" or "hold" or "maildrop" or "other" or "unavailable");
            Need(dsn.Length==0 || Regex.IsMatch(dsn,@"\A[245]\.[0-9]{1,3}\.[0-9]{1,3}\z"));
            Need((sub=="not_attempted")== (transport=="not_attempted"));
            if(transport is "exchange_smtp_accepted" or "pipe_sent_exchange_unverified" or "deferred" or "bounced")
                Need(journal.Length>0 && dsn.StartsWith(transport=="deferred"?"4.":transport=="bounced"?"5.":"2.",StringComparison.Ordinal));
            if(journal.Length==0)
                Need(queue.Length==0 && dsn.Length==0 && transport is "not_attempted" or "correlation_unavailable");
            if(sub=="not_attempted") Need(smtp.Length==0 && journal.Length==0);
            rows.Add(new(role,sub,smtp,journal,transport,queue,dsn));
        }
        if(rows[1].Submission!="not_attempted") Need(rows[0].Submission=="local_submission_accepted");
        return new(plan,null,null,source,rows.ToArray(),started,requestSha);
    }

    internal static (string Payload,List<string> Attempted) ExchangeTracePayload(
        SidecarMailboxDeliveryRequest request,SidecarDeliveryReceipt local,DateTimeOffset now)
    {
        Need(request.Valid() && PrimaryMailboxOfflineClient.IsSha(local.PlanSha) &&
            local.RequestSha==request.RequestSha() && local.StartedUnix.HasValue &&
            local.Source is "journal_recent_only" or "journal_unavailable");
        long started=local.StartedUnix!.Value;
        Need(started>=now.AddDays(-7).ToUnixTimeSeconds() && started<=now.AddMinutes(5).ToUnixTimeSeconds());
        Need(local.Rows.Length==2 && local.Rows.Select(x=>x.Role).OrderBy(x=>x,StringComparer.Ordinal)
            .SequenceEqual(new[]{"external","internal"}));
        var attempted=new List<string>();
        foreach(string role in new[]{"internal","external"})
        {
            var row=local.Rows.Single(x=>x.Role==role);
            if(row.Submission is "attempted" or "local_submission_accepted" or "submission_uncertain") attempted.Add(role);
            else Need(row.Submission=="not_attempted");
        }
        Need(attempted.Count>0);
        return (JsonSerializer.Serialize(new Dictionary<string,object> {
            ["run_id"]=request.RunId,["accepted_domain"]=request.Domain,["sender"]=request.Sender,
            ["internal"]=request.Internal,["external"]=request.External,["started_unix"]=started,["attempted"]=attempted
        }),attempted);
    }

    internal static bool SelfTest()
    {
        if(!SidecarIngressObservation.SelfTest() || !SidecarClientAuthResult.SelfTest() || !SidecarUpstreamAuthResult.SelfTest()) return false;
        string a=new('a',64),b=new('b',64),run=new('1',32);
        var req=new SidecarMailboxDeliveryRequest(run,"alerts@example.org","test@example.org","test@example.net",
            "example.org",a,Guid.Parse("11111111-1111-1111-1111-111111111111"),
            Guid.Parse("22222222-2222-2222-2222-222222222222"));
        if(SidecarMailboxDeliveryRequest.Parse(req.Json())!=req ||
            (req with {External=req.Internal}).Valid()) return false;
        string preview=JsonSerializer.Serialize(new {status="review_ready",run_id=run,plan_sha256=a,port=2525,
            runtime_sha256=b,mail_sent=false,inbox_verified=false,automatic_retry=false,
            recipient_role_proof="domain_comparison_only"});
        string submit=JsonSerializer.Serialize(new {status="submission_recorded",run_id=run,plan_sha256=a,
            outcomes=new { @internal=new {submission="local_submission_accepted",smtp_queue_id="ABC123"} },
            inbox_verified=false,automatic_retry=false});
        string trace=JsonSerializer.Serialize(new {status="trace_observed",run_id=run,plan_sha256=a,
            source="journal_recent_only",started_unix=DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds(),
            request_sha256=req.RequestSha(),outcomes=new {
                @internal=new {submission="local_submission_accepted",smtp_queue_id="ABC123",queue_id="ABC123",
                    transport="exchange_smtp_accepted",queue="not_observed",dsn="2.0.0"},
                external=new {submission="not_attempted",smtp_queue_id="",transport="not_attempted"}},
            inbox_verified=false,automatic_retry=false});
        if(Parse(preview,"preview",req,null).Port!=2525 ||
            Parse(submit,"submit",req,a).Rows[0].SmtpQueueId!="ABC123") return false;
        var observed=Parse(trace,"trace",req,a);
        if(observed.Rows[0].JournalQueueId!="ABC123" ||
            !ExchangeTracePayload(req,observed,DateTimeOffset.UtcNow).Attempted.SequenceEqual(new[]{"internal"})) return false;
        foreach(string bad in new[]{trace.Replace("\"queue_id\":\"ABC123\"","\"queue_id\":\"XYZ999\""),
            trace.Replace("2.0.0","4.0.0"),trace.Replace("\"inbox_verified\":false","\"inbox_verified\":true"),
            trace.Replace("\"automatic_retry\":false","\"automatic_retry\":true"),
            trace.Replace("\"source\":","\"extra\":true,\"source\":")})
        {
            try {Parse(bad,"trace",req,a);return false;} catch(InvalidDataException){}
        }
        try {Parse(trace,"trace",req with {CertificateSha=b},a);return false;} catch(InvalidDataException){}
        try {Parse(submit,"submit",req,b);return false;} catch(InvalidDataException){}
        var tls=new SidecarTlsSelection("smtp.example.org","relay-user");
        if(!tls.Valid() || (tls with {Hostname="127.0.0.1"}).Valid() ||
            SidecarTlsSelection.ValidSecret("bad\nsecret")) return false;
        string tlsPreview=preview[..^1]+",\"tls_certificate_sha256\":\""+b+"\",\"tls_auth_mechanism\":\"PLAIN\"}";
        if(Parse(tlsPreview,"preview",req,null,tls).TlsCertificateSha!=b) return false;
        try {Parse(tlsPreview,"preview",req,null);return false;} catch(InvalidDataException){}
        try {Parse(preview,"preview",req,null,tls);return false;} catch(InvalidDataException){}
        try {EmbeddedAssets.BuildSidecarMailboxDeliveryProbe("trace",req.Json(),tls:tls,secret:"fake");return false;}
        catch(ArgumentException){}
        string bundle=EmbeddedAssets.BuildSidecarMailboxDeliveryProbe("submit",req.Json(),a,Confirm,tls,"fixture-secret");
        return bundle.Contains("probe-sidecar-mailbox-delivery.py",StringComparison.Ordinal) &&
            bundle.Contains("--confirm="+Confirm,StringComparison.Ordinal) &&
            !bundle.Contains("fixture-secret",StringComparison.Ordinal);
    }
}
