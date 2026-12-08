namespace LinuxMailRelay365;

internal sealed record ConfigurationRepairItem(string Priority,string Check,string Action,string Mode);
internal sealed record ConfigurationRepairPlan(Guid Tenant,Guid Client,string Mailbox,
    string OrganizationPolicy,string MailboxPolicy,bool CanReviewMailboxSmtp,
    IReadOnlyList<ConfigurationRepairItem> Items)
{
    internal static ConfigurationRepairPlan Build(ConfiguredOAuthIdentity selected,
        CloudObjectsInventory inventory,ActiveOAuthCertificateAudit? certificate,DateTimeOffset now)
    {
        // The Doctor already verifies all cross-object identity bindings.
        var findings=ConfigurationDoctor.Build(selected,inventory,certificate,now);
        var audit=inventory.MailboxAudit;
        bool candidate=audit is not null && audit.MailboxIdentity=="verified" && audit.EffectivePolicy=="disabled" &&
            (audit.OrganizationPolicy is "enabled" or "disabled") &&
            (audit.MailboxPolicy is "disabled" or "inherit") &&
            CloudSmtpMailboxAudit.Effective(audit.OrganizationPolicy,audit.MailboxPolicy)=="disabled";
        var items=new List<ConfigurationRepairItem>();
        foreach(var row in findings.Where(x=>x.State=="Unverified"))
            items.Add(new("1 - Investigate",row.Check,row.NextStep,"Read-only / manual"));
        foreach(var row in findings.Where(x=>x.State=="Review"))
        {
            bool mailbox=row.Check=="Effective SMTP AUTH policy" && candidate;
            items.Add(new("2 - Review",row.Check,mailbox?
                "Fresh exact mailbox inspection, then review the mailbox-only SMTP AUTH override.":row.NextStep,
                mailbox?"Reviewed mailbox change":"Manual review"));
        }
        items.Add(new("3 - Validate","Live SMTP AUTH","Run a separate no-mail AUTH test after resolving relevant issues.",
            "Independent test"));
        items.Add(new("4 - Validate","Delivery","Review and approve a delivery test; verify actual inbox receipt.",
            "Independent test"));
        return new(selected.Tenant,selected.Client,selected.Certificate.Mailbox,
            audit?.OrganizationPolicy??"unverified",audit?.MailboxPolicy??"unverified",candidate,items);
    }

    internal bool AcceptsPreview(PrimaryCloudMailboxReceipt preview)=>CanReviewMailboxSmtp &&
        preview.CanReviewWrite && preview.Status=="existing" && !preview.CreateAllowed &&
        preview.Address==Mailbox && preview.Kind is ("SharedMailbox" or "UserMailbox") &&
        Guid.TryParseExact(preview.MailboxGuid,"D",out var mailboxId) && mailboxId!=Guid.Empty &&
        preview.MailboxPolicy==MailboxPolicy && preview.OrganizationPolicy==OrganizationPolicy &&
        preview.EffectivePolicy=="disabled" && preview.Permission=="not_checked" &&
        PrimaryMailboxOfflineClient.IsSha(preview.PlanSha);

    internal static bool SelfTest()
    {
        var now=DateTimeOffset.UtcNow;
        var tenant=Guid.NewGuid();var client=Guid.NewGuid();var enterprise=Guid.NewGuid();
        var cert=new ActiveOAuthCertificateAudit("sidecar","relay@example.org",new string('a',64),
            now.AddDays(-1),now.AddDays(1),"match_current",now,new("expected","expected","absent","expected","absent","expected"));
        var chosen=new ConfiguredOAuthIdentity(tenant,client,cert);
        var audit=new CloudSmtpMailboxAudit(cert.Mailbox,enterprise,"verified","disabled","inherit","disabled","verified","in_scope");
        var cloud=new CloudObjectsInventory(tenant,client,"found",Guid.NewGuid(),"fixture","found",enterprise,
            Array.Empty<CloudCredentialObject>(),Array.Empty<CloudConnectorObject>(),Array.Empty<CloudScopeObject>(),
            Array.Empty<CloudAssignmentObject>(),audit,"enabled","granted");
        var plan=Build(chosen,cloud,cert,now);
        if(!plan.CanReviewMailboxSmtp || plan.Items.Count(x=>x.Mode=="Reviewed mailbox change")!=1 ||
            plan.Items.Any(x=>x.Check=="App registration") || plan.Items.Last().Check!="Delivery")return false;
        var preview=new PrimaryCloudMailboxReceipt(cert.Mailbox,"Configuration Doctor","existing",Guid.NewGuid().ToString("D"),
            "SharedMailbox","disabled","inherit","disabled",false,"not_checked",new string('b',64),Guid.Empty,Guid.Empty);
        if(!plan.AcceptsPreview(preview))return false;
        foreach(var bad in new[]{preview with {Address="other@example.org"},preview with {MailboxGuid=""},
            preview with {OrganizationPolicy="enabled"},preview with {MailboxPolicy="disabled"},
            preview with {EffectivePolicy="enabled"},preview with {PlanSha="bad"},preview with {Status="missing"},
            preview with {ClientId=client,EnterpriseObjectId=enterprise},preview with {Kind="MailUser"}})
            if(plan.AcceptsPreview(bad))return false;
        foreach(var other in new[]{cloud with {MailboxAudit=null},
            cloud with {MailboxAudit=audit with {MailboxIdentity="unverified"}},
            cloud with {MailboxAudit=audit with {MailboxPolicy="enabled",EffectivePolicy="enabled"}},
            cloud with {MailboxAudit=audit with {OrganizationPolicy="unverified"}}})
            if(Build(chosen,other,cert,now).CanReviewMailboxSmtp)return false;
        var unknown=Build(chosen,cloud,null,now);
        if(unknown.Items.First().Priority!="1 - Investigate")return false;
        return true;
    }
}
