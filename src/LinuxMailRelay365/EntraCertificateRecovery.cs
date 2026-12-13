using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft365Auth;

namespace LinuxMailRelay365;

internal static class EntraCertificateRecovery
{
    internal static bool CanOffer(ConfiguredOAuthIdentity selected,CloudObjectsInventory cloud,
        ActiveOAuthCertificateAudit? cert,DateTimeOffset now)=>
        selected.Tenant!=Guid.Empty && selected.Client!=Guid.Empty && cloud.Tenant==selected.Tenant &&
        cloud.Client==selected.Client && cloud.ApplicationStatus=="found" &&
        cloud.ApplicationObjectId is Guid app && app!=Guid.Empty &&
        selected.Certificate.Target is ("primary" or "sidecar") &&
        cert is {Status:"not_found"} && cert.Target==selected.Certificate.Target &&
        cert.Mailbox==selected.Certificate.Mailbox && cert.Sha256==selected.Certificate.Sha256 &&
        cert.ValidFrom<=now && now<cert.ValidUntil;

    internal static byte[] ReadPublicDer(string receipt,ConfiguredOAuthIdentity selected,DateTimeOffset now)
    {
        // The existing bounded receipt parser verifies all fields, safety flags,
        // exact identity, DER digest and public RSA certificate structure first.
        var current=ActiveOAuthCertificateAudit.Discover(receipt,selected.Certificate.Target,now);
        if(current.Tenant!=selected.Tenant || current.Client!=selected.Client ||
            current.Certificate.Mailbox!=selected.Certificate.Mailbox ||
            current.Certificate.Sha256!=selected.Certificate.Sha256 ||
            current.Certificate.ValidFrom>now || now>=current.Certificate.ValidUntil)
            throw new InvalidDataException("Installed certificate or identity changed or expired.");
        const string prefix="ACTIVE_OAUTH_CERT_DER_BASE64=";
        string encoded=receipt.Split('\n').Select(x=>x.TrimEnd('\r')).Single(x=>x.StartsWith(prefix,StringComparison.Ordinal))[prefix.Length..];
        byte[] der=Convert.FromBase64String(encoded);
        using var cert=X509CertificateLoader.LoadCertificate(der);
        if(cert.HasPrivateKey || !der.AsSpan().SequenceEqual(cert.RawData) ||
            Convert.ToHexString(SHA256.HashData(der)).ToLowerInvariant()!=selected.Certificate.Sha256)
            throw new InvalidDataException("Only the exact public DER certificate is allowed.");
        return der;
    }

    internal static string GraphState(EntraApplicationInventory graph,ConfiguredOAuthIdentity selected,
        Guid appObject,DateTimeOffset now)
    {
        if(appObject==Guid.Empty || graph.ClientId!=selected.Client || graph.AppObjectId!=appObject)
            throw new InvalidDataException("Exact Entra application changed.");
        if(graph.Certificates.Count>64 || graph.Certificates.Any(x=>x.KeyId==Guid.Empty) ||
            graph.Certificates.Select(x=>x.KeyId).Distinct().Count()!=graph.Certificates.Count)
            return "unverified";
        var eligible=graph.Certificates.Where(x=>x.Type=="AsymmetricX509Cert" && x.Usage=="Verify").ToArray();
        var matches=eligible.Where(x=>x.CertificateSha256==selected.Certificate.Sha256).ToArray();
        if(matches.Any(x=>x.ValidFrom<=now && now<x.ValidUntil))return "registered_current";
        if(matches.Length>0)return "registered_not_current";
        return eligible.Any(x=>x.CertificateSha256 is null ||
            !PrimaryMailboxOfflineClient.IsSha(x.CertificateSha256))?"unverified":"missing";
    }

    internal static bool PreservesPriorKeys(EntraApplicationInventory before,EntraApplicationInventory after)=>
        before.ClientId==after.ClientId && before.AppObjectId==after.AppObjectId &&
        before.Certificates.All(old=>after.Certificates.Count(current=>current==old)==1);

    internal static bool SelfTest()
    {
        using var rsa=RSA.Create(2048);
        var now=DateTimeOffset.UtcNow;
        var req=new CertificateRequest("CN=Public recovery fixture",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        using var cert=req.CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        string sha=Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();
        Guid tenant=Guid.NewGuid(),client=Guid.NewGuid(),app=Guid.NewGuid();
        string raw="ACTIVE_OAUTH_TARGET=primary\nACTIVE_OAUTH_TENANT_ID="+tenant+
            "\nACTIVE_OAUTH_CLIENT_ID="+client+"\nACTIVE_OAUTH_MAILBOX=relay@example.org"+
            "\nACTIVE_OAUTH_IDENTITY_SHA256="+new string('a',64)+"\nACTIVE_OAUTH_CERT_SHA256="+sha+
            "\nACTIVE_OAUTH_CERT_DER_BASE64="+Convert.ToBase64String(cert.RawData)+
            "\nACTIVE_OAUTH_VERSION=2\nACTIVE_OAUTH_PRIVATE_KEY_EXPORTED=no\nACTIVE_OAUTH_SIGNING_TESTED=no\n"+
            "ACTIVE_OAUTH_DEFAULT_TRANSPORT=expected\nACTIVE_OAUTH_RELAY_TRANSPORT=expected\n"+
            "ACTIVE_OAUTH_ROUTING_OVERRIDES=absent\nACTIVE_OAUTH_MASTER_PIPE=expected\n"+
            "ACTIVE_OAUTH_SERVICE_OVERRIDES=absent\nACTIVE_OAUTH_RECIPIENT_LIMIT=expected\n"+
            "ACTIVE_OAUTH_MAIL_SENT=no\nACTIVE_OAUTH_CONFIG_CHANGED=no\n";
        var chosen=ActiveOAuthCertificateAudit.Discover(raw,"primary",now);
        if(!ReadPublicDer(raw,chosen,now).AsSpan().SequenceEqual(cert.RawData))return false;
        foreach(string bad in new[]{raw.Replace(sha,new string('b',64)),raw.Replace("PRIVATE_KEY_EXPORTED=no","PRIVATE_KEY_EXPORTED=yes"),
            raw.Replace(client.ToString(),Guid.NewGuid().ToString()),raw.Replace("relay@example.org","other@example.org")})
        {
            try{ReadPublicDer(bad,chosen,now);return false;}catch(InvalidDataException){}
        }
        try{ReadPublicDer(raw,chosen,now.AddDays(2));return false;}catch(InvalidDataException){}
        var other=new EntraCertificateMetadata(Guid.NewGuid(),"other","AsymmetricX509Cert","Verify",
            now.AddDays(-1),now.AddDays(1),new string('c',64));
        var before=new EntraApplicationInventory(client,app,"fixture","unverified",null,new[]{other});
        var added=other with {KeyId=Guid.NewGuid(),CertificateSha256=sha};
        var after=before with {Certificates=new[]{other,added}};
        if(GraphState(before,chosen,app,now)!="missing" ||
            GraphState(after,chosen,app,now)!="registered_current" || !PreservesPriorKeys(before,after) ||
            PreservesPriorKeys(before,after with {Certificates=new[]{added}}) ||
            GraphState(before with {Certificates=new[]{other with {CertificateSha256=null}}},chosen,app,now)!="unverified" ||
            GraphState(after with {Certificates=new[]{other,added with {ValidUntil=now.AddSeconds(-1)}}},chosen,app,now)!="registered_not_current" ||
            GraphState(after with {Certificates=new[]{added,added}},chosen,app,now)!="unverified")return false;
        try{GraphState(after,chosen,Guid.NewGuid(),now);return false;}catch(InvalidDataException){}
        return true;
    }
}
