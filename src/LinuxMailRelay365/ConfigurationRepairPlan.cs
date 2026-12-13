using Microsoft365Auth;

namespace LinuxMailRelay365;

internal sealed record ConfigurationRepairItem(string Priority,string Check,string Action,string Mode);
internal sealed record ConfigurationRepairPlan(Guid Tenant,Guid Client,string Mailbox,
    string OrganizationPolicy,string MailboxPolicy,bool CanReviewMailboxSmtp,
    IReadOnlyList<ConfigurationRepairItem> Items,Guid? ScopeEnterprise,Guid? ScopeAppObject,
    string ExchangePrincipal,string SmtpRbac,string CertificateSha,Guid? CertificateAppObject)
{
    internal bool CanReviewScopedRbac=>ScopeEnterprise.HasValue && ScopeAppObject.HasValue;
    internal bool CanRecoverCertificate=>CertificateAppObject.HasValue;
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
        // Only propose a scoped repair when the selected app, enabled enterprise
        // identity and current public certificate are known and no direct SMTP
        // app-role assignment was found. An unverified Exchange principal is
        // not proof of absence: the independent Exchange preview must prove it.
        bool scopeCandidate=audit is not null && audit.MailboxIdentity=="verified" &&
            inventory.ApplicationStatus=="found" && inventory.ApplicationObjectId is Guid appObject && appObject!=Guid.Empty &&
            inventory.ServicePrincipalStatus=="found" && inventory.ServicePrincipalObjectId is Guid enterprise &&
            enterprise!=Guid.Empty && enterprise!=selected.Client && inventory.EnterpriseEnabled=="enabled" &&
            inventory.SmtpAppGrant=="not_granted" && certificate is {Status:"match_current"} &&
            certificate.ValidFrom<=now && now<certificate.ValidUntil &&
            (audit.OrganizationPolicy is "enabled" or "disabled") &&
            (audit.MailboxPolicy is "enabled" or "disabled" or "inherit") &&
            audit.EffectivePolicy==CloudSmtpMailboxAudit.Effective(audit.OrganizationPolicy,audit.MailboxPolicy) &&
            ((audit.ExchangePrincipal=="unverified" && audit.SmtpRbac=="unverified") ||
             (audit.ExchangePrincipal=="verified" && audit.SmtpRbac is ("no_smtp_role" or "out_of_scope")));
        bool certificateCandidate=EntraCertificateRecovery.CanOffer(selected,inventory,certificate,now);
        var items=new List<ConfigurationRepairItem>();
        foreach(var row in findings.Where(x=>x.State=="Unverified"))
            items.Add(new("1 - Investigate",row.Check,row.NextStep,"Read-only / manual"));
        foreach(var row in findings.Where(x=>x.State=="Review"))
        {
            bool mailbox=row.Check=="Effective SMTP AUTH policy" && candidate;
            bool recover=row.Check=="Linux / Entra certificate" && certificateCandidate;
            items.Add(new("2 - Review",row.Check,mailbox?
                "Fresh exact mailbox inspection, then review the mailbox-only SMTP AUTH override.":recover?
                "Recover the registration of the current Linux public certificate; preserve the existing key. Upload only the verified .cer in Entra, then check Graph.":row.NextStep,
                mailbox?"Reviewed mailbox change":recover?"Guided certificate recovery":"Manual review"));
        }
        if(scopeCandidate)
            items.Add(new("2 - Review","Exchange scoped SMTP authorization",
                "Fresh Graph and Exchange preview: register the exact Exchange principal if absent and create only a single-mailbox SMTP RBAC assignment. Existing permissions are not removed.",
                "Reviewed scoped RBAC change"));
        items.Add(new("3 - Validate","Live SMTP AUTH","Run a separate no-mail AUTH test after resolving relevant issues.",
            "Independent test"));
        items.Add(new("4 - Validate","Delivery","Review and approve a delivery test; verify actual inbox receipt.",
            "Independent test"));
        return new(selected.Tenant,selected.Client,selected.Certificate.Mailbox,
            audit?.OrganizationPolicy??"unverified",audit?.MailboxPolicy??"unverified",candidate,items,
            scopeCandidate?inventory.ServicePrincipalObjectId:null,scopeCandidate?inventory.ApplicationObjectId:null,
            audit?.ExchangePrincipal??"unverified",audit?.SmtpRbac??"unverified",selected.Certificate.Sha256,
            certificateCandidate?inventory.ApplicationObjectId:null);
    }

    internal bool AcceptsPreview(PrimaryCloudMailboxReceipt preview)=>CanReviewMailboxSmtp &&
        preview.CanReviewWrite && preview.Status=="existing" && !preview.CreateAllowed &&
        preview.Address==Mailbox && preview.Kind is ("SharedMailbox" or "UserMailbox") &&
        Guid.TryParseExact(preview.MailboxGuid,"D",out var mailboxId) && mailboxId!=Guid.Empty &&
        preview.MailboxPolicy==MailboxPolicy && preview.OrganizationPolicy==OrganizationPolicy &&
        preview.EffectivePolicy=="disabled" && preview.Permission=="not_checked" &&
        PrimaryMailboxOfflineClient.IsSha(preview.PlanSha);

    internal bool AcceptsScopeGraph(EntraApplicationInventory graph,DateTimeOffset now)=>CanReviewScopedRbac &&
        graph.ClientId==Client && graph.AppObjectId==ScopeAppObject &&
        graph.EnterpriseStatus=="found" && graph.EnterpriseObjectId==ScopeEnterprise &&
        graph.EnterpriseEnabled=="enabled" && graph.SmtpAppGrant=="not_granted" &&
        graph.Certificates.Any(k=>k.Type=="AsymmetricX509Cert" && k.Usage=="Verify" &&
            k.CertificateSha256==CertificateSha && k.ValidFrom<=now && now<k.ValidUntil);

    internal bool AcceptsScopePreview(MultiMailboxSmtpScopeRequest req,MultiMailboxSmtpScopePlan preview)=>
        CanReviewScopedRbac && req.Valid && req.Tenant==Tenant && req.Client==Client &&
        req.Enterprise==ScopeEnterprise && req.Mailbox==Mailbox && !req.EnableMailboxSmtp &&
        preview.MailboxGuid!=Guid.Empty && preview.ScopeName==req.ScopeName(preview.MailboxGuid) &&
        PrimaryMailboxOfflineClient.IsSha(preview.PlanSha) && preview.CreateRole && !preview.EnableMailboxSmtp &&
        preview.ExistingInScope==0 && preview.OrganizationPolicy==OrganizationPolicy &&
        preview.MailboxPolicy==MailboxPolicy && preview.EffectivePolicy==CloudSmtpMailboxAudit.Effective(OrganizationPolicy,MailboxPolicy) &&
        (ExchangePrincipal=="unverified" ? preview.Principal=="create" && preview.ExistingRoles==0 :
            ExchangePrincipal=="verified" && preview.Principal=="reuse" &&
            (SmtpRbac=="no_smtp_role" ? preview.ExistingRoles==0 :
                SmtpRbac=="out_of_scope" && preview.ExistingRoles>0));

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
        var missing=Build(chosen,cloud,cert with {Status="not_found"},now);
        if(!missing.CanRecoverCertificate || missing.CanReviewScopedRbac ||
            missing.Items.Count(x=>x.Mode=="Guided certificate recovery")!=1 || plan.CanRecoverCertificate)return false;
        var unknown=Build(chosen,cloud,null,now);
        if(unknown.Items.First().Priority!="1 - Investigate")return false;
        var scopedCloud=cloud with {SmtpAppGrant="not_granted",MailboxAudit=audit with {
            ExchangePrincipal="unverified",SmtpRbac="unverified"}};
        var scoped=Build(chosen,scopedCloud,cert,now);
        if(!scoped.CanReviewScopedRbac || scoped.ScopeEnterprise!=enterprise ||
            scoped.Items.Count(x=>x.Mode=="Reviewed scoped RBAC change")!=1 || plan.CanReviewScopedRbac)return false;
        var req=new MultiMailboxSmtpScopeRequest(tenant,client,enterprise,cert.Mailbox,new string('c',64),false);
        Guid mailboxId=Guid.NewGuid();
        var scope=new MultiMailboxSmtpScopePlan(new string('d',64),mailboxId,req.ScopeName(mailboxId),
            "create",0,0,"disabled","inherit","disabled",true,false,"fixture");
        if(!scoped.AcceptsScopePreview(req,scope))return false;
        foreach(var bad in new[]{scope with {Principal="reuse"},scope with {ExistingRoles=1},
            scope with {ExistingInScope=1},scope with {CreateRole=false},scope with {EnableMailboxSmtp=true},
            scope with {MailboxPolicy="disabled"},scope with {ScopeName="other"}})
            if(scoped.AcceptsScopePreview(req,bad))return false;
        if(scoped.AcceptsScopePreview(req with {Enterprise=Guid.NewGuid()},scope) ||
            scoped.AcceptsScopePreview(req with {EnableMailboxSmtp=true},scope))return false;
        var existing=Build(chosen,scopedCloud with {MailboxAudit=audit with {SmtpRbac="out_of_scope"}},cert,now);
        if(!existing.AcceptsScopePreview(req,scope with {Principal="reuse",ExistingRoles=1}) ||
            existing.AcceptsScopePreview(req,scope))return false;
        foreach(var bad in new[]{scopedCloud with {SmtpAppGrant="unverified"},scopedCloud with {SmtpAppGrant="granted"},
            scopedCloud with {EnterpriseEnabled="disabled"},scopedCloud with {MailboxAudit=audit},
            scopedCloud with {MailboxAudit=audit with {SmtpRbac="unverified"}}})
            if(Build(chosen,bad,cert,now).CanReviewScopedRbac)return false;
        if(Build(chosen,scopedCloud,null,now).CanReviewScopedRbac)return false;
        var graph=new EntraApplicationInventory(client,scopedCloud.ApplicationObjectId!.Value,"fixture","found",enterprise,
            new[]{new EntraCertificateMetadata(Guid.NewGuid(),"fixture","AsymmetricX509Cert","Verify",
                now.AddDays(-1),now.AddDays(1),cert.Sha256)},"enabled","not_granted");
        return scoped.AcceptsScopeGraph(graph,now) &&
            !scoped.AcceptsScopeGraph(graph with {SmtpAppGrant="granted"},now) &&
            !scoped.AcceptsScopeGraph(graph with {EnterpriseObjectId=Guid.NewGuid()},now) &&
            !scoped.AcceptsScopeGraph(graph with {Certificates=Array.Empty<EntraCertificateMetadata>()},now);
    }
}
