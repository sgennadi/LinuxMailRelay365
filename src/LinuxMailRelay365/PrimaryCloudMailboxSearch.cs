using System.Text.Json;
using System.Text.RegularExpressions;

namespace LinuxMailRelay365;

internal sealed record PrimaryCloudMailboxCandidate(string Address,string Alias,string Kind,Guid MailboxGuid)
{
    public override string ToString()=>Address+"  |  "+Kind+"  |  "+Alias;
}
internal sealed record PrimaryCloudMailboxSearch(bool Limited,int Unsupported,IReadOnlyList<PrimaryCloudMailboxCandidate> Mailboxes)
{
    internal static bool ValidPrefix(string value)=>!value.Contains("..",StringComparison.Ordinal)&&
        Regex.IsMatch(value,@"\A[a-z0-9][a-z0-9._-]{1,63}\z",RegexOptions.CultureInvariant);
    internal static PrimaryCloudMailboxSearch Parse(string raw,Guid tenant,string prefix,string nonce)
    {
        if(raw.Length>65536||raw.Contains('\0'))throw new InvalidDataException("Mailbox search receipt too large.");
        using var doc=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=6});
        var r=doc.RootElement;
        static void Need(bool ok){if(!ok)throw new InvalidDataException("Mailbox search receipt mismatch.");}
        static string Read(JsonElement e,string k)=>PrimaryMailboxDeliveryClient.Read(e,k);
        PrimaryMailboxDeliveryClient.Exact(r,"schema","tenant","nonce","prefix","changesApplied","limited","unsupported","mailboxes");
        Need(tenant!=Guid.Empty&&ValidPrefix(prefix)&&PrimaryMailboxOfflineClient.IsSha(nonce)&&
            Read(r,"schema")=="lmr365-mailbox-search/v1"&&Read(r,"tenant")==tenant.ToString("D")&&
            Read(r,"prefix")==prefix&&Read(r,"nonce")==nonce&&r.GetProperty("changesApplied").ValueKind==JsonValueKind.False);
        bool limited=r.GetProperty("limited").GetBoolean();
        int unsupported=r.GetProperty("unsupported").GetInt32();
        Need(unsupported is >=0 and <=50);
        var rows=new List<PrimaryCloudMailboxCandidate>();
        var addresses=new HashSet<string>(StringComparer.Ordinal);
        var ids=new HashSet<Guid>();
        foreach(var row in r.GetProperty("mailboxes").EnumerateArray())
        {
            PrimaryMailboxDeliveryClient.Exact(row,"address","alias","kind","mailboxGuid");
            string address=Read(row,"address"),alias=Read(row,"alias"),kind=Read(row,"kind");
            Need(PrimaryCloudMailboxReceipt.ValidAddress(address)&&ValidPrefix(alias)&&
                alias.StartsWith(prefix,StringComparison.Ordinal)&&(kind is "SharedMailbox" or "UserMailbox")&&addresses.Add(address));
            Need(Guid.TryParseExact(Read(row,"mailboxGuid"),"D",out var id)&&id!=Guid.Empty&&ids.Add(id));
            rows.Add(new(address,alias,kind,id));
            Need(rows.Count+unsupported<=50);
        }
        Need(!limited||rows.Count+unsupported==50);
        return new(limited,unsupported,rows.OrderBy(x=>x.Address,StringComparer.Ordinal).ToArray());
    }
    internal static bool SelfTest()
    {
        var tenant=Guid.Parse("11111111-1111-1111-1111-111111111111");
        string nonce=new('a',64);
        string raw=JsonSerializer.Serialize(new{schema="lmr365-mailbox-search/v1",tenant=tenant.ToString("D"),nonce,prefix="rel",
            changesApplied=false,limited=false,unsupported=0,mailboxes=new[]{
                new{address="relay@example.org",alias="relay",kind="SharedMailbox",mailboxGuid="22222222-2222-2222-2222-222222222222"}}});
        if(Parse(raw,tenant,"rel",nonce).Mailboxes.Count!=1||ValidPrefix("x*")||ValidPrefix("x'")||ValidPrefix("a..b"))return false;
        foreach(string bad in new[]{raw.Replace("\"changesApplied\":false","\"changesApplied\":true"),
            raw.Replace("\"alias\":\"relay\"","\"alias\":\"other\""),raw.Replace("SharedMailbox","RoomMailbox"),
            raw.Replace("\"limited\":false","\"limited\":true"),raw.Replace(nonce,new string('b',64))})
        {
            try{Parse(bad,tenant,"rel",nonce);return false;}catch(InvalidDataException){}
        }
        return true;
    }
}
