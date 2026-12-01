using System.Text.Json;
using System.Text.RegularExpressions;

namespace LinuxMailRelay365;

internal sealed record PrimaryCloudMailboxReceipt(string Address,string DisplayName,string Status,string MailboxGuid,
    string Kind,string OrganizationPolicy,string MailboxPolicy,string EffectivePolicy,bool CreateAllowed,string Permission,string PlanSha,
    Guid ClientId,Guid EnterpriseObjectId)
{
    internal bool CanUseMailbox => Status=="existing";
    internal bool CanReviewWrite => ClientId==Guid.Empty && EnterpriseObjectId==Guid.Empty;
    internal static bool ValidAddress(string value) => value.Length<=254 && !value.Contains("..",StringComparison.Ordinal) &&
        Regex.IsMatch(value,@"\A[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z",RegexOptions.CultureInvariant);
    internal static bool ValidName(string value) => value.Length is >=1 and <=80 && !value.StartsWith('-') && !value.Any(char.IsControl);
    internal static PrimaryCloudMailboxReceipt Parse(string raw,Guid tenant,string mailbox,string name,string nonce,string phase,
        Guid client,Guid enterprise,PrimaryCloudMailboxReceipt? approved=null)
    {
        if(raw.Length>16384) throw new InvalidDataException("Mailbox receipt too large.");
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"nonce","phase","applied","planSha","plan");
        static string Read(JsonElement e,string k)=>PrimaryMailboxDeliveryClient.Read(e,k);
        static void Need(bool ok) { if(!ok) throw new InvalidDataException("Mailbox receipt mismatch; inspect again."); }
        bool write=phase!="Inspect";
        Need(phase is "Inspect" or "Create" or "CreateAndEnableSmtp" or "EnableSmtp");
        Need(Read(root,"nonce")==nonce && PrimaryMailboxOfflineClient.IsSha(nonce) && Read(root,"phase")==phase &&
            root.GetProperty("applied").ValueKind==(write?JsonValueKind.True:JsonValueKind.False) && (write==(approved is not null)));
        string sha=Read(root,"planSha"); Need(PrimaryMailboxOfflineClient.IsSha(sha));
        var p=root.GetProperty("plan");
        PrimaryMailboxDeliveryClient.Exact(p,"schema","tenant","mailbox","displayName","status","mailboxGuid","kind",
            "organizationPolicy","mailboxPolicy","effectivePolicy","createAllowed","permission","clientId","enterpriseObjectId");
        Need(Read(p,"schema")=="linuxmailrelay365-primary-mailbox/v1" && tenant!=Guid.Empty &&
            Read(p,"tenant")==tenant.ToString("D") && ValidAddress(mailbox) && ValidName(name) &&
            Read(p,"mailbox")==mailbox && Read(p,"displayName")==name && Read(p,"clientId")==client.ToString("D") &&
            Read(p,"enterpriseObjectId")==enterprise.ToString("D") && ((client==Guid.Empty)==(enterprise==Guid.Empty)));
        string status=Read(p,"status"),id=Read(p,"mailboxGuid"),kind=Read(p,"kind"),org=Read(p,"organizationPolicy"),
            local=Read(p,"mailboxPolicy"),effective=Read(p,"effectivePolicy"),permission=Read(p,"permission");
        bool create=p.GetProperty("createAllowed").GetBoolean();
        Need(status is "missing" or "existing" or "conflict");
        if(status=="missing") Need(id=="" && kind=="");
        else Need(Guid.TryParseExact(id,"D",out var guid) && guid!=Guid.Empty && kind.Length is >0 and <=80 && !kind.Any(char.IsControl));
        if(status=="existing")
        {
            Need(!create && (kind is "SharedMailbox" or "UserMailbox") && (org is "enabled" or "disabled") &&
                (local is "enabled" or "disabled" or "inherit") && effective==(local=="inherit"?org:local));
            Need(client==Guid.Empty?permission=="not_checked":permission is "in_scope" or "not_in_scope" or "principal_missing");
        }
        else Need((!create || status=="missing") && org=="not_checked" && local=="not_checked" && effective=="not_checked" && permission=="not_checked");
        if(write)
        {
            Need(approved!.CanReviewWrite && client==Guid.Empty && enterprise==Guid.Empty &&
                approved.Address==mailbox && approved.DisplayName==name && status=="existing");
            if(phase is "Create" or "CreateAndEnableSmtp")
            {
                Need(approved.Status=="missing" && approved.CreateAllowed && kind=="SharedMailbox");
                if(phase=="CreateAndEnableSmtp")Need(effective=="enabled");
            }
            else Need(approved.Status=="existing" && approved.EffectivePolicy=="disabled" && id==approved.MailboxGuid && kind==approved.Kind && local=="enabled");
        }
        return new(mailbox,name,status,id,kind,org,local,effective,create,permission,sha,client,enterprise);
    }
    internal static bool SelfTest()
    {
        Guid t=Guid.Parse("11111111-1111-1111-1111-111111111111");
        string nonce=new('a',64), sha=new('b',64), address="relay@example.org",name="Linux Mail Relay";
        string raw=JsonSerializer.Serialize(new {nonce,phase="Inspect",applied=false,planSha=sha,plan=new {
            schema="linuxmailrelay365-primary-mailbox/v1",tenant=t.ToString("D"),mailbox=address,displayName=name,
            status="missing",mailboxGuid="",kind="",organizationPolicy="not_checked",mailboxPolicy="not_checked",
            effectivePolicy="not_checked",createAllowed=true,permission="not_checked",
            clientId=Guid.Empty.ToString("D"),enterpriseObjectId=Guid.Empty.ToString("D")}});
        var parsed=Parse(raw,t,address,name,nonce,"Inspect",Guid.Empty,Guid.Empty);
        if(!parsed.CreateAllowed || parsed.Status!="missing" || ValidAddress("x'@example.org") || ValidAddress("a..b@example.org")) return false;
        foreach(string bad in new[]{raw.Replace("\"applied\":false","\"applied\":true"),
            raw.Replace("\"status\":\"missing\"","\"status\":\"existing\""),raw.Replace(nonce,new string('c',64)),
            raw.Replace("\"createAllowed\":true","\"createAllowed\":true,\"createAllowed\":true")})
        {
            try { Parse(bad,t,address,name,nonce,"Inspect",Guid.Empty,Guid.Empty);return false; }
            catch(InvalidDataException) {}
        }
        var scoped=parsed with { Status="existing", ClientId=t, EnterpriseObjectId=Guid.NewGuid() };
        return scoped.CanUseMailbox && !scoped.CanReviewWrite && parsed.CanReviewWrite && !parsed.CanUseMailbox && PrimaryCloudMailboxSearch.SelfTest();
    }
}
