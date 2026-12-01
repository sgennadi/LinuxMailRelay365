using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LinuxMailRelay365;

internal sealed record SmtpAcmeName(string Source,string Name,string ClientAuth)
{
    public override string ToString()=>Name+"  |  "+Source+(ClientAuth=="unknown"?"":" | clientAuth: "+ClientAuth);
}
internal static class SmtpAcmeIdentityCandidates
{
    internal static bool ValidDns(string value)=>value.Length<=253&&!IPAddress.TryParse(value,out _)&&
        Regex.IsMatch(value,@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z",RegexOptions.CultureInvariant);
    internal static bool Within(string name,string domain)=>ValidDns(name)&&ValidDns(domain)&&
        (name==domain||name.EndsWith("."+domain,StringComparison.Ordinal));
    internal static SmtpAcmeName[] Parse(string raw)
    {
        if(raw.Length>65536)throw new InvalidDataException("Linux identity report too large.");
        using var doc=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=5});
        var r=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(r,"version","changes_applied","candidates");
        if(r.GetProperty("version").GetInt32()!=1||r.GetProperty("changes_applied").ValueKind!=JsonValueKind.False)
            throw new InvalidDataException("Unexpected Linux identity observation.");
        var rows=new List<SmtpAcmeName>();var seen=new HashSet<(string,string)>();
        foreach(var row in r.GetProperty("candidates").EnumerateArray())
        {
            PrimaryMailboxDeliveryClient.Exact(row,"source","name","client_auth");
            string source=row.GetProperty("source").GetString()??"",name=row.GetProperty("name").GetString()??"",
                eku=row.GetProperty("client_auth").GetString()??"";
            bool cert=source is "active certificate" or "ACME certificate";
            if(!ValidDns(name)||(!cert&&source is not ("hostname -f" or "Postfix myhostname" or "Postfix mydomain"))||
                (cert?eku is not ("explicit" or "not_explicit"):eku!="unknown")||!seen.Add((source,name))||rows.Count>=256)
                throw new InvalidDataException("Unexpected Linux DNS candidate.");
            rows.Add(new(source,name,eku));
        }
        return rows.ToArray();
    }
    internal static string SuggestedName(IEnumerable<SmtpAcmeName> rows,string domain)
    {
        // Prefer one unambiguous observed client-auth certificate identity,
        // then one unambiguous hostname. A DNS observation never approves a CA.
        var candidates=rows.Where(x=>Within(x.Name,domain)).ToArray();
        var cert=candidates.Where(x=>x.ClientAuth=="explicit").Select(x=>x.Name).Distinct().ToArray();
        if(cert.Length==1)return cert[0];
        if(cert.Length>1)return "";
        var hosts=candidates.Where(x=>x.Source is "hostname -f" or "Postfix myhostname").Select(x=>x.Name).Distinct().ToArray();
        return hosts.Length==1?hosts[0]:"";
    }
    internal static bool SelfTest()=>ValidDns("mail.example.org")&&!ValidDns("127.0.0.1")&&
        !ValidDns("*.example.org")&&Within("mail.example.org","example.org")&&!Within("evilexample.org","example.org")&&
        SuggestedName(Parse("{\"version\":1,\"changes_applied\":false,\"candidates\":[{\"source\":\"hostname -f\",\"name\":\"mail.example.org\",\"client_auth\":\"unknown\"}]}"),"example.org")=="mail.example.org"&&
        SuggestedName(new[]{new SmtpAcmeName("hostname -f","a.example.org","unknown"),new SmtpAcmeName("Postfix myhostname","b.example.org","unknown")},"example.org")=="";
}
