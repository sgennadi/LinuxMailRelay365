namespace LinuxMailRelay365;

internal sealed record ConfigurationDoctorFinding(string Check,string State,string Detail,string NextStep);

internal static class ConfigurationDoctor
{
    // A backward clock step is not grounds to extend a review.
    internal static bool IsCurrent(DateTimeOffset observedAt,DateTimeOffset now)=>
        now>=observedAt && now-observedAt<=TimeSpan.FromMinutes(5);

    internal static IReadOnlyList<ConfigurationDoctorFinding> Build(ConfiguredOAuthIdentity selected,
        CloudObjectsInventory cloud,ActiveOAuthCertificateAudit? certificate,DateTimeOffset now)
    {
        if(cloud.Tenant!=selected.Tenant || cloud.Client!=selected.Client ||
            selected.Certificate.Target is not ("primary" or "sidecar") ||
            (certificate is not null && (certificate.Target!=selected.Certificate.Target ||
             certificate.Mailbox!=selected.Certificate.Mailbox || certificate.Sha256!=selected.Certificate.Sha256)) ||
            (cloud.MailboxAudit is { } bound && (bound.Mailbox!=selected.Certificate.Mailbox ||
             bound.EnterpriseObjectId!=cloud.ServicePrincipalObjectId)))
            throw new InvalidDataException("Configuration Doctor identity mismatch.");
        var rows=new List<ConfigurationDoctorFinding>();
        void Add(string check,string state,string detail,string next)=>rows.Add(new(check,state,detail,next));
        bool app=cloud.ApplicationStatus=="found" && cloud.ApplicationObjectId.HasValue;
        Add("App registration",app?"Observed":"Unverified",
            app?"Exact application ID found.":"Exact application not established.",
            app?"No change suggested.":"Check the tenant and application ID; verify Graph read access.");
        bool sp=cloud.ServicePrincipalStatus=="found" && cloud.ServicePrincipalObjectId.HasValue;
        Add("Enterprise application",!sp?"Unverified":cloud.EnterpriseEnabled switch {
                "enabled"=>"Observed","disabled"=>"Review",_=>"Unverified"},
            !sp?"Exact enterprise service principal not established.":cloud.EnterpriseEnabled switch {
                "enabled"=>"Exact service principal found; account enabled.",
                "disabled"=>"Exact service principal found; account disabled.",
                _=>"Exact service principal found; account state unverified."},
            !sp?"Inspect the enterprise application and tenant.":cloud.EnterpriseEnabled=="disabled"?
                "Review why the enterprise application is disabled before any authorized change.":
                cloud.EnterpriseEnabled=="enabled"?"No change suggested.":"Check accountEnabled in Entra.");
        Add("Linux certificate validity",certificate is null?"Unverified":
                certificate.ValidFrom<=now && now<certificate.ValidUntil?"Observed":"Review",
            certificate is null?"Fresh public certificate unavailable.":
                certificate.ValidFrom.ToString("u")+" to "+certificate.ValidUntil.ToString("u"),
            certificate is null?"Refresh the installed Linux OAuth identity.":"Check clock and plan rotation if outside validity; do not replace a working certificate automatically.");
        Add("Linux / Entra certificate",!app || certificate is null?"Unverified":certificate.Status switch {
                "match_current"=>"Observed","match_outside_validity" or "not_found"=>"Review",_=>"Unverified"},
            !app || certificate is null?"Exact comparison unavailable.":certificate.Status switch {
                "match_current"=>"Current public SHA-256 matches an eligible Graph credential.",
                "match_outside_validity"=>"Matching credential exists but validity does not overlap the current time.",
                "not_found"=>"No matching eligible credential was observed in the returned inventory.",
                _=>"Graph public key material unavailable; certificate match not established."},
            "Compare the public certificate and its validity in App registrations; use the separate reviewed rotation workflow if required.");
        string grant=sp?cloud.SmtpAppGrant:"unverified";
        Add("Direct Entra grant: SMTP.SendAsApp",grant switch {
                "granted"=>"Review","not_granted"=>"Observed",_=>"Unverified"},
            grant switch {
                "granted"=>"Actual direct application role assignment observed. It can add access beyond Exchange RBAC scopes.",
                "not_granted"=>"No direct assignment found in a complete returned page. This does not rule out Exchange RBAC.",
                _=>"Actual role assignment could not be established."},
            grant=="granted"?"Review additive access and least privilege; in-scope RBAC is not proof of a mailbox restriction. Do not remove a working grant automatically.":
                grant=="not_granted"?"Check the intended Exchange authorization model; do not grant broad rights merely because a direct assignment is absent.":
                "Verify Graph Application.Read.All consent, Exchange resource role and assignment inventory.");
        var audit=cloud.MailboxAudit;
        Add("Sender mailbox",audit?.MailboxIdentity=="verified"?"Observed":"Unverified",
            audit?.MailboxIdentity=="verified"?"Exact primary SMTP address observed.":"Mailbox existence or exact primary SMTP address not verified.",
            "Inspect the selected user/shared mailbox; an alias is not treated as an exact identity.");
        Add("Effective SMTP AUTH policy",audit?.EffectivePolicy switch {"enabled"=>"Observed","disabled"=>"Review",_=>"Unverified"},
            audit is null?"No exact mailbox policy observation.":"Organization: "+audit.OrganizationPolicy+
                "; mailbox: "+audit.MailboxPolicy+"; effective: "+audit.EffectivePolicy+".",
            audit?.EffectivePolicy=="disabled"?"Review the targeted mailbox SMTP AUTH policy and tenant security requirements; avoid blanket tenant changes.":
                "Review the organization and mailbox policy; other access controls may still prevent authentication.");
        Add("Exchange service principal",audit?.ExchangePrincipal=="verified"?"Observed":"Unverified",
            audit?.ExchangePrincipal=="verified"?"Exact Exchange application and enterprise object IDs match.":"Exchange registration not established.",
            "Inspect Get-ServicePrincipal for the exact enterprise object ID, not the application registration object ID.");
        Add("Exchange SMTP application RBAC",audit?.SmtpRbac switch {
                "in_scope"=>"Observed","out_of_scope" or "no_smtp_role"=>"Review",_=>"Unverified"},
            audit?.SmtpRbac switch {
                "in_scope"=>"Selected mailbox is in scope for an observed Application SMTP.SendAsApp role.",
                "out_of_scope"=>"Observed SMTP role does not include the selected mailbox.",
                "no_smtp_role"=>"No matching SMTP application RBAC role was observed.",
                _=>"Application RBAC could not be established."},
            "Review the intended authorization model and Test-ServicePrincipalAuthorization. Direct grants and other permissions may add access; do not infer exclusive scope.");
        Add("Live SMTP AUTH / delivery","Not tested","Configuration observations only.",
            "Use the separate no-mail AUTH test, then an explicitly approved delivery test if needed.");
        return rows;
    }

    internal static bool SelfTest()
    {
        var now=DateTimeOffset.UtcNow;
        if(!IsCurrent(now,now) || !IsCurrent(now,now.AddMinutes(5)) ||
            IsCurrent(now,now.AddMinutes(5).AddTicks(1)) || IsCurrent(now,now.AddTicks(-1)))
            return false;
        Guid tenant=Guid.NewGuid(),client=Guid.NewGuid(),enterprise=Guid.NewGuid();
        var certificate=new ActiveOAuthCertificateAudit("primary","relay@example.org",new string('a',64),
            now.AddDays(-1),now.AddDays(1),"match_current",now,new("expected","expected","absent","expected","absent","expected"));
        var selected=new ConfiguredOAuthIdentity(tenant,client,certificate);
        var audit=new CloudSmtpMailboxAudit(certificate.Mailbox,enterprise,"verified","disabled","enabled","enabled","verified","in_scope");
        var cloud=new CloudObjectsInventory(tenant,client,"found",Guid.NewGuid(),"fixture","found",enterprise,
            Array.Empty<CloudCredentialObject>(),Array.Empty<CloudConnectorObject>(),Array.Empty<CloudScopeObject>(),
            Array.Empty<CloudAssignmentObject>(),audit,"enabled","granted");
        var rows=Build(selected,cloud,certificate,now);
        if(rows.Count!=10 || rows.Single(x=>x.Check.StartsWith("Direct Entra grant",StringComparison.Ordinal)).State!="Review" ||
            rows.Single(x=>x.Check=="Live SMTP AUTH / delivery").State!="Not tested")return false;
        var absent=Build(selected,cloud with {SmtpAppGrant="not_granted"},certificate,now);
        if(absent.Single(x=>x.Check.StartsWith("Direct Entra grant",StringComparison.Ordinal)).State!="Observed")return false;
        var unknown=Build(selected,cloud with {MailboxAudit=null,SmtpAppGrant="unverified"},null,now);
        if(unknown.Single(x=>x.Check=="Effective SMTP AUTH policy").State!="Unverified" ||
            unknown.Single(x=>x.Check=="Linux / Entra certificate").State!="Unverified")return false;
        var disabled=Build(selected,cloud with {EnterpriseEnabled="disabled",MailboxAudit=audit with {
            MailboxPolicy="inherit",EffectivePolicy="disabled",SmtpRbac="out_of_scope"}},certificate,now);
        if(disabled.Count(x=>x.State=="Review")<4)return false;
        foreach(var mismatch in new[]{cloud with {Tenant=Guid.NewGuid()},cloud with {Client=Guid.NewGuid()},
            cloud with {MailboxAudit=audit with {Mailbox="other@example.org"}}})
        {
            try{Build(selected,mismatch,certificate,now);return false;}catch(InvalidDataException){}
        }
        return true;
    }
}
