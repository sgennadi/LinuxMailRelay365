using System.Text.Json;

namespace LinuxMailRelay365;

// Internal wire protocol only. Do not dispatch these writes from the GUI
// until a separately reviewed candidate package deployment is available.
internal sealed record PrimaryTpmBrokerManagedRequest(
    string Action,string Nonce,string? Maintenance,string? Approval,
    string? MaintenanceConfirmation,string? Confirmation,int? Uid,int? Gid)
{
    internal const string MaintenancePhrase="EXCLUSIVE_PRIMARY_TPM_BROKER_MAINTENANCE";
    internal const string PreparePhrase="PREPARE_PRIMARY_TPM_BROKER_INSTALL";
    internal const string ApplyPhrase="APPLY_PRIMARY_TPM_BROKER";
    internal const string RollbackPhrase="ROLLBACK_PRIMARY_TPM_BROKER";
    private static bool Sha(string? s)=>s is not null && PrimaryMailboxOfflineClient.IsSha(s);
    internal bool Valid()
    {
        if(!Sha(Nonce))return false;
        if(Action=="review")
            return Maintenance is null && Approval is null && MaintenanceConfirmation is null &&
                Confirmation is null && Uid is null && Gid is null;
        if(!Sha(Maintenance) || MaintenanceConfirmation!=MaintenancePhrase)return false;
        return Action switch {
            "prepare"=>Approval is null && Confirmation==PreparePhrase &&
                Uid is >=201 and <=999 && Gid is >=201 and <=999,
            "apply"=>Sha(Approval) && Confirmation==ApplyPhrase && Uid is null && Gid is null,
            "rollback"=>Sha(Approval) && Confirmation==RollbackPhrase && Uid is null && Gid is null,
            _=>false
        };
    }
    internal string Json()
    {
        if(!Valid())throw new InvalidDataException("Unverified managed TPM request.");
        return JsonSerializer.Serialize(new {version=1,nonce=Nonce,action=Action,
            maintenance=Maintenance,approval=Approval,maintenance_confirmation=MaintenanceConfirmation,
            confirmation=Confirmation,uid=Uid,gid=Gid});
    }
}

internal sealed record PrimaryTpmBrokerManagedReceipt(
    string State,string Maintenance,string? Approval,string? Journal);

internal static class PrimaryTpmBrokerManagedClient
{
    private static void Need(bool valid)
    {
        if(!valid)throw new InvalidDataException("Unverified managed TPM receipt. Reinspect journal; do not retry automatically.");
    }
    internal static PrimaryTpmBrokerManagedReceipt Parse(string raw,PrimaryTpmBrokerManagedRequest request)
    {
        Need(request.Valid());
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"version","nonce","action","state","maintenance",
            "approval","journal","uid","gid","journal_written","system_state_verified",
            "kernel_exclusion_proven","production_ready","cloud_delivery_verified",
            "physical_tpm_verified","automatic_retry");
        string Read(string name)=>PrimaryMailboxDeliveryClient.Read(root,name);
        string? Optional(string name)=>root.GetProperty(name).ValueKind==JsonValueKind.Null?null:Read(name);
        int? Id(string name)=>root.GetProperty(name).ValueKind==JsonValueKind.Null?null:root.GetProperty(name).GetInt32();
        bool Flag(string name,bool expected)=>root.GetProperty(name).ValueKind==
            (expected?JsonValueKind.True:JsonValueKind.False);
        string state=Read("state"), maintenance=Read("maintenance");
        string? approval=Optional("approval"),journal=Optional("journal");
        bool native=request.Action is "apply" or "rollback";
        Need(root.GetProperty("version").GetInt32()==1 && Read("nonce")==request.Nonce &&
            Read("action")==request.Action && Id("uid")==request.Uid && Id("gid")==request.Gid &&
            PrimaryMailboxOfflineClient.IsSha(maintenance) &&
            (request.Action=="review" || maintenance==request.Maintenance) &&
            Flag("journal_written",request.Action!="review") && Flag("system_state_verified",native));
        foreach(string name in new[]{"kernel_exclusion_proven","production_ready",
            "cloud_delivery_verified","physical_tpm_verified","automatic_retry"})Need(Flag(name,false));
        Need(state==(request.Action switch {
            "review"=>"maintenance_reviewed","prepare"=>"install_review_prepared",
            "apply"=>"installed","rollback"=>"rolled_back",_=>""}));
        if(request.Action=="review")Need(approval is null && journal is null);
        else {
            Need(approval is not null && PrimaryMailboxOfflineClient.IsSha(approval));
            if(native)Need(approval==request.Approval && journal is not null &&
                PrimaryMailboxOfflineClient.IsSha(journal));
            else Need(journal is null);
        }
        return new(state,maintenance,approval,journal);
    }

    internal static bool SelfTest()
    {
        string nonce=new('a',64), maintenance=new('b',64), approval=new('c',64), journal=new('d',64);
        var requests=new[]{
            new PrimaryTpmBrokerManagedRequest("review",nonce,null,null,null,null,null,null),
            new PrimaryTpmBrokerManagedRequest("prepare",nonce,maintenance,null,
                PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.PreparePhrase,850,850),
            new PrimaryTpmBrokerManagedRequest("apply",nonce,maintenance,approval,
                PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.ApplyPhrase,null,null),
            new PrimaryTpmBrokerManagedRequest("rollback",nonce,maintenance,approval,
                PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.RollbackPhrase,null,null)};
        foreach(var request in requests)
        {
            if(!request.Valid() || !request.Json().Contains(request.Action,StringComparison.Ordinal))return false;
            bool native=request.Action is "apply" or "rollback";
            string state=request.Action switch {
                "review"=>"maintenance_reviewed","prepare"=>"install_review_prepared",
                "apply"=>"installed",_=>"rolled_back"};
            string good=JsonSerializer.Serialize(new {version=1,nonce,action=request.Action,state,maintenance,
                approval=request.Action=="review"?null:approval,journal=native?journal:null,
                uid=request.Uid,gid=request.Gid,journal_written=request.Action!="review",
                system_state_verified=native,kernel_exclusion_proven=false,production_ready=false,
                cloud_delivery_verified=false,physical_tpm_verified=false,automatic_retry=false});
            if(Parse(good,request).State!=state)return false;
            foreach(string bad in new[]{
                good.Replace("\"nonce\":\""+nonce+"\"","\"nonce\":\""+journal+"\""),
                good.Replace("\"production_ready\":false","\"production_ready\":true"),
                good.Replace("\"automatic_retry\":false","\"automatic_retry\":true"),
                good.Replace("\"version\":1","\"version\":1,\"version\":1")})
            {
                try { Parse(bad,request);return false; }
                catch(InvalidDataException){}
            }
        }
        return !(requests[1] with {Uid=0}).Valid() &&
               !(requests[2] with {Confirmation=PrimaryTpmBrokerManagedRequest.RollbackPhrase}).Valid() &&
               !(requests[3] with {Approval=null}).Valid();
    }
}
