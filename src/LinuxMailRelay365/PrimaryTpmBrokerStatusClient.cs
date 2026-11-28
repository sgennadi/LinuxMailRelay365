using System.Text.Json;

namespace LinuxMailRelay365;

internal static class PrimaryTpmBrokerStatusClient
{
    private static readonly string[] Files = ["broker_files","client_files","unit_file","udev_rule","tpm_device"];
    private static readonly string[] Flags = ["runtime_verified","write_allowed","changes_applied","mail_sent","network_attempted"];

    private static void Need(bool condition)
    {
        if (!condition) throw new InvalidDataException("Unverified TPM Broker inventory.");
    }

    internal static string Describe(string raw, string nonce)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,["version","nonce","mode","service","route","files",..Flags]);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && Read("nonce")==nonce &&
             root.GetProperty("version").GetInt32()==1);
        foreach(string flag in Flags) Need(root.GetProperty(flag).ValueKind==JsonValueKind.False);
        string mode=Read("mode"), service=Read("service"), route=Read("route");
        Need(mode is "enforcing" or "permissive" or "unverified");
        Need(service is "not_found" or "active_observed" or "inactive_or_failed" or "unverified");
        Need(route is "broker" or "legacy" or "other" or "unverified");
        var files=root.GetProperty("files");
        PrimaryMailboxDeliveryClient.Exact(files,Files);
        var lines=new List<string>{
            "TPM Broker inventory (experimental, read-only)",
            "", "SELinux: "+mode, "Systemd: "+service.Replace('_',' '),
            "Primary Postfix route: "+route, ""};
        foreach(string name in Files)
        {
            string value=PrimaryMailboxDeliveryClient.Read(files,name);
            Need(value is "present" or "absent" or "unverified");
            lines.Add(name.Replace('_',' ')+": "+value);
        }
        lines.Add("");
        lines.Add("Presence or active state does not prove key ownership, signing, IPC or mail delivery.");
        lines.Add("No changes requested. Install / Apply / Restore remain unavailable here.");
        return string.Join(Environment.NewLine,lines);
    }

    internal static bool SelfTest()
    {
        string nonce=new('a',64);
        string good=JsonSerializer.Serialize(new {version=1,nonce,mode="enforcing",
            service="active_observed",route="broker",files=Files.ToDictionary(k=>k,k=>"present"),
            runtime_verified=false,write_allowed=false,changes_applied=false,
            mail_sent=false,network_attempted=false});
        if(!Describe(good,nonce).Contains("does not prove",StringComparison.Ordinal)) return false;
        foreach(string bad in new[]{
            good.Replace("\"runtime_verified\":false","\"runtime_verified\":true"),
            good.Replace("\"changes_applied\":false","\"changes_applied\":true"),
            good.Replace("\"active_observed\"","\"ready\""),
            good.Replace("\"present\"","\"verified\""),
            good.Replace("\"mode\":\"enforcing\"","\"mode\":\"enforcing\",\"mode\":\"enforcing\"")})
        {
            try { Describe(bad,nonce); return false; }
            catch(InvalidDataException) {}
        }
        try { Describe(good,new string('b',64)); return false; }
        catch(InvalidDataException) {}
        return EmbeddedAssets.BuildPrimaryTpmBrokerStatus(nonce).Contains(
            "--nonce="+nonce,StringComparison.Ordinal);
    }
}
