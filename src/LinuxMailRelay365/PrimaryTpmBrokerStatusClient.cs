using System.Text.Json;

namespace LinuxMailRelay365;

internal sealed record PrimaryTpmBrokerInventory(
    string Mode, string Service, string Route, string BrokerFiles, string ClientFiles,
    string UnitFile, string UdevRule, string TpmDevice, string Install, string BootRelation,
    string Recovery, int? Remaining, string Report);

internal static class PrimaryTpmBrokerStatusClient
{
    private static readonly string[] Files = ["broker_files","client_files","unit_file","udev_rule","tpm_device"];
    private static readonly string[] Flags = ["runtime_verified","write_allowed","changes_applied","mail_sent","network_attempted"];

    private static void Need(bool condition)
    {
        if (!condition) throw new InvalidDataException("Unverified TPM Broker inventory.");
    }

    internal static string Describe(string raw, string nonce) => Parse(raw,nonce).Report;

    internal static PrimaryTpmBrokerInventory Parse(string raw, string nonce)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,["version","nonce","mode","service","route","files","recovery",..Flags]);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && Read("nonce")==nonce &&
             root.GetProperty("version").GetInt32()==2);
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
        var recovery=root.GetProperty("recovery");
        PrimaryMailboxDeliveryClient.Exact(recovery,["install","boot_relation","recovery","remaining"]);
        string install=PrimaryMailboxDeliveryClient.Read(recovery,"install");
        string relation=PrimaryMailboxDeliveryClient.Read(recovery,"boot_relation");
        string recorded=PrimaryMailboxDeliveryClient.Read(recovery,"recovery");
        Need(install is "not_at_reserved_path" or "unverified" or "prepared" or "install" or "installed" or "rollback" or "rolled_back");
        Need(relation is "unknown" or "same_boot" or "different_boot");
        Need(recorded is "not_at_reserved_path" or "unverified" or "not_recorded" or
            "proposal_only" or "recorded_complete" or "different_boot_review_required" or
            "recorded_pending" or "recorded_prepared" or "recorded_in_progress");
        if(install=="prepared")Need((relation is "same_boot" or "different_boot") && recorded=="not_recorded");
        var remaining=recovery.GetProperty("remaining");
        if(recorded is "recorded_complete" or "different_boot_review_required" or "recorded_pending" or
            "recorded_prepared" or "recorded_in_progress")
        {
            Need(remaining.ValueKind==JsonValueKind.Number && remaining.TryGetInt32(out int count) && count>=0 && count<=7);
            int number=remaining.GetInt32();
            Need(install=="installed" && relation=="different_boot" &&
                (recorded!="recorded_complete" || number==0) &&
                (recorded!="recorded_prepared" || number==7));
            lines.Add("Recovery stages remaining (recorded): "+number);
        }
        else Need(remaining.ValueKind==JsonValueKind.Null);
        lines.Add("Install journal: "+install.Replace('_',' '));
        lines.Add("Install boot: "+relation.Replace('_',' '));
        lines.Add("Recovery journal: "+recorded.Replace('_',' '));
        lines.Add("Reserved path: /var/lib/linuxmailrelay365-primary-tpm-broker-recovery");
        lines.Add("Recorded state only; absence at this path does not rule out other journals.");
        lines.Add("Three-boot rollback passed Rocky 10.3 / swtpm with a fixture udev rule (CI 46181126029).");
        lines.Add("This is not verification of the connected host, physical TPM or future udev behavior.");
        lines.Add("");
        lines.Add("Presence or active state does not prove key ownership, signing, IPC or mail delivery.");
        lines.Add("No changes requested. Install / Apply / Restore remain unavailable here.");
        return new PrimaryTpmBrokerInventory(mode,service,route,
            PrimaryMailboxDeliveryClient.Read(files,"broker_files"),
            PrimaryMailboxDeliveryClient.Read(files,"client_files"),
            PrimaryMailboxDeliveryClient.Read(files,"unit_file"),
            PrimaryMailboxDeliveryClient.Read(files,"udev_rule"),
            PrimaryMailboxDeliveryClient.Read(files,"tpm_device"),
            install,relation,recorded,remaining.ValueKind==JsonValueKind.Null ? null : remaining.GetInt32(),
            string.Join(Environment.NewLine,lines));
    }

    internal static bool SelfTest()
    {
        string nonce=new('a',64);
        string good=JsonSerializer.Serialize(new {version=2,nonce,mode="enforcing",
            service="active_observed",route="broker",files=Files.ToDictionary(k=>k,k=>"present"),
            recovery=new {install="installed",boot_relation="different_boot",recovery="recorded_complete",remaining=0},
            runtime_verified=false,write_allowed=false,changes_applied=false,
            mail_sent=false,network_attempted=false});
        var parsed=Parse(good,nonce);
        if(parsed.Remaining!=0 || parsed.Recovery!="recorded_complete" || parsed.Route!="broker") return false;
        string report=parsed.Report;
        if(!report.Contains("does not prove",StringComparison.Ordinal) ||
           !report.Contains("recorded complete",StringComparison.Ordinal)) return false;
        foreach(string bad in new[]{
            good.Replace("\"runtime_verified\":false","\"runtime_verified\":true"),
            good.Replace("\"changes_applied\":false","\"changes_applied\":true"),
            good.Replace("\"active_observed\"","\"ready\""),
            good.Replace("\"present\"","\"verified\""),
            good.Replace("\"remaining\":0","\"remaining\":8"),
            good.Replace("\"recorded_complete\"","\"ready\""),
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
