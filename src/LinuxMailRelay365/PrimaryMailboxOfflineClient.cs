using System.Text.RegularExpressions;

namespace LinuxMailRelay365;

internal sealed record PrimaryMailboxOfflineReceipt(string Sha,string? RuntimeSha,string? Phase);

internal static class PrimaryMailboxOfflineClient
{
    internal const string Maintenance = "I_HAVE_PREVENTED_CONCURRENT_MAIL_AND_CONFIG_CHANGES";
    internal const string Auth = "VERIFY_PRIMARY_MAILBOX_SMTP_AUTH";
    internal const string AuthOnly = "CHECK_PRIMARY_MAILBOX_SMTP_AUTH_WITHOUT_MAIL";
    internal const string SidecarAuthOnly = "CHECK_SIDECAR_MAILBOX_SMTP_AUTH_WITHOUT_MAIL";
    internal const string EnforcingReview = "REVIEW_PRIMARY_MAILBOX_ENFORCING_WITHOUT_APPLY";
    internal const string EnforcingPlan = "REVIEW_STOPPED_ENFORCING_PEM_ROUTE";
    internal const string EnforcingApply = "APPLY_STOPPED_ENFORCING_PEM_ROUTE";
    internal const string EnforcingRestore = "RESTORE_STOPPED_ENFORCING_ROUTE";
    internal const string EnforcingVerify = "VERIFY_STOPPED_ENFORCING_PEM_ROUTE";
    internal const string EnforcingStart = "START_REVIEWED_ENFORCING_PEM_ROUTE";
    internal const string Apply = "APPLY_STOPPED_PRIMARY_MAILBOX_ROUTE";
    internal const string Restore = "RESTORE_STOPPED_PRIMARY_MAILBOX_ROUTE";
    internal const string Start = "START_REVIEWED_PRIMARY_MAILBOX_ROUTE";
    private const string Prefix = "PRIMARY_MAILBOX_OFFLINE_";

    internal static bool IsSha(string? value) => value is not null &&
        Regex.IsMatch(value,@"\A[a-f0-9]{64}\z",RegexOptions.CultureInvariant);

    internal static string Arguments(string action,string maintenance,string? mailbox,
        Guid? tenant,Guid? client,string? sha,string? confirmation,string? authConfirmation)
    {
        if (maintenance != Maintenance) throw new ArgumentException("Exclusive maintenance approval required.");
        string args;
        if(action is "enforcing-plan" or "enforcing-apply" or "enforcing-inspect" or "enforcing-restore" or "enforcing-verify" or "enforcing-start")
        {
            // Exact explicit mode; validate through the existing allowlisted
            // argument builder, then change only the fixed option and approval.
            (string legacy,string? required,string? original)=action switch {
                "enforcing-plan"=>("review",EnforcingPlan,Auth),
                "enforcing-apply"=>("apply",EnforcingApply,Apply),
                "enforcing-inspect"=>("inspect-backup",null,null),
                "enforcing-verify"=>("verify-applied",EnforcingVerify,Auth),
                "enforcing-start"=>("start",EnforcingStart,Start),
                _=>("restore",EnforcingRestore,Restore)
            };
            if(confirmation!=required)throw new ArgumentException("Explicit Enforcing operation approval required.");
            args=Arguments(legacy,maintenance,mailbox,tenant,client,sha,original,authConfirmation);
            string oldOption="--"+legacy;
            if(!args.StartsWith(oldOption,StringComparison.Ordinal))throw new InvalidOperationException("Unexpected argument prefix.");
            args="--"+action+args[oldOption.Length..];
            if(original is not null)
                args=args.Replace(" --confirm="+original," --confirm="+required,StringComparison.Ordinal);
            return args;
        }
        if (action is "review" or "apply" or "verify-applied" or "start")
        {
            if (mailbox is null || !PrimaryMailboxRoutePreview.ValidMailbox(mailbox) ||
                tenant is null || tenant == Guid.Empty || client is null || client == Guid.Empty)
                throw new ArgumentException("Exact primary mailbox, tenant and application required.");
            // The strict mailbox allowlist contains no shell quote, expansion,
            // whitespace, or command delimiter. GUIDs are canonical.
            string target = " --mailbox='" + mailbox + "' --tenant-id=" + tenant.Value.ToString("D") +
                " --client-id=" + client.Value.ToString("D");
            if (action == "review" && sha is null && confirmation == Auth && authConfirmation is null)
                args = "--review" + target + " --confirm=" + Auth;
            else if (action == "apply" && IsSha(sha) && confirmation == Apply && authConfirmation == Auth)
                args = "--apply" + target + " --expected-sha256=" + sha +
                    " --confirm=" + Apply + " --auth-confirmation=" + Auth;
            else if (action == "verify-applied" && IsSha(sha) && confirmation == Auth && authConfirmation is null)
                args = "--verify-applied=" + sha + target + " --confirm=" + Auth;
            else if (action == "start" && IsSha(sha) && confirmation == Start && authConfirmation == Auth)
                args = "--start=" + sha + target + " --confirm=" + Start + " --auth-confirmation=" + Auth;
            else throw new ArgumentException("Invalid reviewed route approval.");
        }
        else
        {
            if (!IsSha(sha) || mailbox is not null || tenant is not null || client is not null ||
                authConfirmation is not null)
                throw new ArgumentException("Exact backup identity required without OAuth arguments.");
            args = action switch {
                "inspect-backup" when confirmation is null => "--inspect-backup=" + sha,
                "restore" when confirmation == Restore => "--restore=" + sha + " --confirm=" + Restore,
                _ => throw new ArgumentException("Invalid backup operation approval.")
            };
        }
        return args + " --maintenance-confirmation=" + Maintenance;
    }

    internal static string AuthOnlyArguments(string mailbox,Guid tenant,Guid client,string nonce,string confirmation)
    {
        if(confirmation!=AuthOnly || !IsSha(nonce) || !PrimaryMailboxRoutePreview.ValidMailbox(mailbox) ||
            tenant==Guid.Empty || client==Guid.Empty)
            throw new ArgumentException("Exact identity and separate no-mail AUTH approval required.");
        return "--auth-only --mailbox='"+mailbox+"' --tenant-id="+tenant.ToString("D")+
            " --client-id="+client.ToString("D")+" --nonce="+nonce+" --confirm="+AuthOnly;
    }

    internal static string EnforcingReviewArguments(string mailbox,Guid tenant,Guid client,string nonce,string confirmation)
    {
        if(confirmation!=EnforcingReview)throw new ArgumentException("Explicit Enforcing review required.");
        string validated=AuthOnlyArguments(mailbox,tenant,client,nonce,AuthOnly);
        return validated.Replace("--auth-only ","--enforcing-review ",StringComparison.Ordinal)
            .Replace("--confirm="+AuthOnly,"--confirm="+EnforcingReview,StringComparison.Ordinal)+
            " --maintenance-confirmation="+Maintenance;
    }

    internal static (string Diagnostic,string Runtime) ParseEnforcingReview(string output,string nonce)
    {
        if(!IsSha(nonce) || output.Length>4096 || output.Contains('\0'))
            throw new InvalidDataException("Invalid Enforcing review receipt.");
        var fields=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(string line in output.Replace("\r\n","\n",StringComparison.Ordinal).Split('\n'))
        {
            if(line.Length==0)continue;
            int at=line.IndexOf('=');
            if(at<=Prefix.Length || !line.StartsWith(Prefix,StringComparison.Ordinal) ||
                !fields.TryAdd(line[Prefix.Length..at],line[(at+1)..]))
                throw new InvalidDataException("Invalid or duplicate Enforcing review field.");
        }
        string? Read(string key)=>fields.GetValueOrDefault(key);
        string? diagnostic=Read("DIAGNOSTIC_SHA256"),runtime=Read("RUNTIME_SHA256");
        if(fields.Count!=10 || Read("STATUS")!="enforcing_review_only" || Read("NONCE")!=nonce ||
            !IsSha(diagnostic) || !IsSha(runtime) || Read("SELINUX")!="enforcing" ||
            Read("SMTP_AUTH")!="observed" || Read("POSTFIX_CHANGED")!="no" ||
            Read("SERVICE_STARTED")!="no" || Read("MAIL_SUBMITTED")!="no" || Read("QUEUE_MODIFIED")!="no")
            throw new InvalidDataException("Unverified Enforcing review receipt.");
        return (diagnostic!,runtime!);
    }

    internal static string ParseAuthOnly(string output,string nonce)
    {
        if(!IsSha(nonce) || output.Length>4096 || output.Contains('\0'))
            throw new InvalidDataException("Invalid AUTH-only receipt.");
        var fields=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(string line in output.Replace("\r\n","\n",StringComparison.Ordinal).Split('\n'))
        {
            if(line.Length==0)continue;
            int at=line.IndexOf('=');
            if(at<=Prefix.Length || !line.StartsWith(Prefix,StringComparison.Ordinal) ||
                !fields.TryAdd(line[Prefix.Length..at],line[(at+1)..]))
                throw new InvalidDataException("Invalid or duplicate AUTH-only field.");
        }
        string? Read(string key)=>fields.GetValueOrDefault(key);
        string? sha=Read("RUNTIME_SHA256");
        if(fields.Count!=8 || Read("STATUS")!="auth_only_observed" || Read("NONCE")!=nonce ||
            !IsSha(sha) || Read("SMTP_AUTH")!="observed" || Read("POSTFIX_CHANGED")!="no" ||
            Read("SERVICE_STARTED")!="no" || Read("MAIL_SUBMITTED")!="no" || Read("QUEUE_MODIFIED")!="no")
            throw new InvalidDataException("Unverified AUTH-only receipt.");
        return sha!;
    }

    internal static string ParseSidecarAuthOnly(string output, string nonce, string certificateSha)
    {
        const string prefix = "SIDECAR_OAUTH_";
        if (!IsSha(nonce) || !IsSha(certificateSha) || output.Length > 4096 || output.Contains('\0'))
            throw new InvalidDataException("Invalid sidecar AUTH receipt.");
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string line in output.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.Length == 0) continue;
            int at = line.IndexOf('=');
            if (at <= prefix.Length || !line.StartsWith(prefix, StringComparison.Ordinal) ||
                !fields.TryAdd(line[prefix.Length..at], line[(at + 1)..]))
                throw new InvalidDataException("Invalid sidecar AUTH field.");
        }
        string? Read(string name) => fields.GetValueOrDefault(name);
        if (fields.Count != 9 || Read("STATUS") != "auth_only_observed" ||
            Read("NONCE") != nonce || Read("CERT_SHA256") != certificateSha ||
            !IsSha(Read("RUNTIME_SHA256")) || Read("SMTP_AUTH") != "observed" ||
            Read("POSTFIX_CHANGED") != "no" || Read("SERVICE_STARTED") != "no" ||
            Read("MAIL_SUBMITTED") != "no" || Read("QUEUE_MODIFIED") != "no")
            throw new InvalidDataException("Unverified sidecar AUTH receipt.");
        return Read("RUNTIME_SHA256")!;
    }

    internal static PrimaryMailboxOfflineReceipt Parse(string output,string action,string? expectedSha)
    {
        if (output.Length > 4096 || output.Contains('\0'))
            throw new InvalidDataException("Invalid offline receipt size.");
        var fields = new Dictionary<string,string>(StringComparer.Ordinal);
        foreach (string line in output.Replace("\r\n","\n",StringComparison.Ordinal).Split('\n'))
        {
            if (line.Length == 0) continue;
            int at=line.IndexOf('=');
            if (at <= Prefix.Length || !line.StartsWith(Prefix,StringComparison.Ordinal) ||
                !fields.TryAdd(line[Prefix.Length..at],line[(at+1)..]))
                throw new InvalidDataException("Invalid or duplicate offline receipt field.");
        }
        string? Read(string key) => fields.GetValueOrDefault(key);
        bool labeled=action is "enforcing-plan" or "enforcing-apply" or "enforcing-inspect" or "enforcing-restore" or "enforcing-verify" or "enforcing-start";
        if(labeled)
        {
            if(Read("SELINUX")!="enforcing")throw new InvalidDataException("Missing Enforcing policy evidence.");
            fields.Remove("SELINUX");
            action=action switch {
                "enforcing-plan"=>"review","enforcing-apply"=>"apply","enforcing-inspect"=>"inspect-backup",
                "enforcing-verify"=>"verify-applied","enforcing-start"=>"start",_=>"restore"
            };
        }
        bool review=action=="review", inspect=action=="inspect-backup", verify=action=="verify-applied", start=action=="start";
        if (action is not ("review" or "apply" or "restore" or "inspect-backup" or "verify-applied" or "start") ||
            fields.Count != (verify || start ? 9 : review || inspect ? 8 : 7) ||
            Read("SERVICE_STARTED")!=(start?"observed_running":"no") ||
            Read("MAIL_SUBMITTED")!=(start?"not_verified":"no") ||
            Read("QUEUE_MODIFIED")!=(start?"not_verified":"no"))
            throw new InvalidDataException("Unexpected offline operation flags.");
        string status=action switch {
            "review"=>"reviewed_experimental","apply"=>"applied_offline_not_started",
            "restore"=>"restored_offline_not_started","verify-applied"=>"applied_runtime_reverified_not_started",
            "start"=>"started_running_observed",_=>"backup_phase_observed" };
        string change=action switch { "apply"=>"yes","restore"=>"restored",_=>"no" };
        string? sha=Read(review?"SHA256":"BACKUP_SHA256");
        if (Read("STATUS")!=status || Read("POSTFIX_CHANGED")!=change ||
            Read("SMTP_AUTH")!=(action is "review" or "apply" or "verify-applied" or "start" ? "observed":"not_attempted") ||
            !IsSha(sha) || (review ? expectedSha is not null : !IsSha(expectedSha) || sha!=expectedSha))
            throw new InvalidDataException("Unverified offline operation receipt.");
        string? runtime=(review||verify||start)?Read("RUNTIME_SHA256"):null;
        string? phase=(inspect||verify||start)?Read("PHASE"):null;
        if (((review||verify||start) && !IsSha(runtime)) ||
            (inspect && phase is not ("before" or "after" or "pipe_only")) || ((verify||start) && phase!="after"))
            throw new InvalidDataException("Unverified runtime or recovery evidence.");
        return new(sha!,runtime,phase);
    }

    // The failure channel is separate from the successful receipt parser.
    // No remote exception, path, identity, or SMTP transcript is displayed.
    // Only an exact read-only refusal envelope with one known reason is useful.
    internal static string? ReviewFailureGuidance(string output)
    {
        if (output.Length > 4096 || output.Contains('\0')) return null;
        var fields=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach (string line in output.Replace("\r\n","\n",StringComparison.Ordinal).Split('\n'))
        {
            if (line.Length==0) continue;
            int at=line.IndexOf('=');
            if (at<=Prefix.Length || !line.StartsWith(Prefix,StringComparison.Ordinal) ||
                !fields.TryAdd(line[Prefix.Length..at],line[(at+1)..])) return null;
        }
        string? Read(string key)=>fields.GetValueOrDefault(key);
        if(fields.Count!=7 || Read("STATUS")!="refused_or_unverified" ||
            Read("SMTP_AUTH")!="unverified" || Read("POSTFIX_CHANGED")!="no" ||
            Read("SERVICE_STARTED")!="no" || Read("MAIL_SUBMITTED")!="no" ||
            Read("QUEUE_MODIFIED")!="no") return null;
        return Read("REVIEW_GUIDANCE") switch {
            "service_account_review"=>"Review the dedicated m365mailer account and its groups. The current route requires its own primary group without supplementary groups.",
            "tpm_device_access_review"=>"The restricted m365mailer credentials could not open the TPM2 resource manager. Ask the Linux security administrator to review the device access and SELinux context. Do not make the device world-writable or disable SELinux.",
            "tpm_pipe_sandbox_blocked"=>"Postfix uses a private device namespace with no observed TPM device binding. Managed TPM2 AUTH or Apply is blocked; ask the Linux security administrator to review the effective service policy. Do not disable PrivateDevices or SELinux.",
            "tpm_tool_review"=>"The TPM2 ReadPublic utility or its distribution alias could not be verified. Review the installed package; no key or route change was authorized.",
            "tpm_device_changed"=>"TPM2 resource-manager evidence changed during the review. Rediscover the Linux host and obtain a fresh review.",
            "tpm_device_metadata_review"=>"TPM2 resource-manager metadata is outside the supported security profile. Ask the Linux security administrator to review the device.",
            "selinux_offline_blocked"=>"Offline Apply on active SELinux is not enabled in this build. Use the read-only SELinux readiness check. Do not disable SELinux.",
            "extended_metadata_review"=>"The Postfix directory has extended metadata requiring manual review. Do not remove labels or ACLs to bypass this check.",
            "identity_selection_review"=>"The active Linux mailbox, tenant or application does not match the selection. Inspect the active identity and select the matching application.",
            "runtime_version_review"=>"The installed transport differs from this test build. Review the runtime version; do not overwrite an active transport automatically.",
            "runtime_install_review"=>"The active primary OAuth runtime could not be verified. Check the installed identity, certificate and trusted runtime files.",
            "smtp_auth_unavailable"=>"The no-mail SMTP AUTH process was unavailable or timed out. Check Linux connectivity, DNS, HTTPS 443 and SMTP 587.",
            "smtp_auth_unverified"=>"Microsoft 365 STARTTLS / XOAUTH2 was not verified. Review certificate validity, tenant/application permissions, mailbox SMTP AUTH and connectivity. No message was submitted.",
            "enforcing_review_required"=>"This separate review requires native SELinux Enforcing. Use the ordinary offline review on a supported host without active SELinux.",
            "enforcing_label_review"=>"The actual SELinux context or expected recovery policy is outside the exact supported baseline. Inspect labels with SELinux readiness. No relabeling or policy changes were attempted.",
            "route_scope_review"=>"The existing primary Postfix configuration is not a simple supported migration. Inspect routes and overrides before proceeding.",
            "enforcing_transaction_pem_only"=>"The separate Enforcing offline transaction currently supports only the active software PEM identity. TPM Broker cutover and delivery are separate acceptance steps; do not fall back automatically.",
            _=>null
        };
    }

    internal static bool SelfTest()
    {
        string a=new('a',64), b=new('b',64);
        Guid tenant=Guid.Parse("11111111-1111-1111-1111-111111111111");
        Guid app=Guid.Parse("22222222-2222-2222-2222-222222222222");
        const string mail="alerts@example.org";
        string Row(string key,string value)=>Prefix+key+"="+value+"\n";
        string common=Row("SERVICE_STARTED","no")+Row("MAIL_SUBMITTED","no")+Row("QUEUE_MODIFIED","no");
        string review=Row("STATUS","reviewed_experimental")+Row("SHA256",a)+Row("RUNTIME_SHA256",b)+
            Row("SMTP_AUTH","observed")+Row("POSTFIX_CHANGED","no")+common;
        string apply=Row("STATUS","applied_offline_not_started")+Row("BACKUP_SHA256",a)+
            Row("SMTP_AUTH","observed")+Row("POSTFIX_CHANGED","yes")+common;
        string restore=Row("STATUS","restored_offline_not_started")+Row("BACKUP_SHA256",a)+
            Row("SMTP_AUTH","not_attempted")+Row("POSTFIX_CHANGED","restored")+common;
        string inspect=Row("STATUS","backup_phase_observed")+Row("BACKUP_SHA256",a)+Row("PHASE","pipe_only")+
            Row("SMTP_AUTH","not_attempted")+Row("POSTFIX_CHANGED","no")+common;
        string verify=Row("STATUS","applied_runtime_reverified_not_started")+Row("BACKUP_SHA256",a)+
            Row("RUNTIME_SHA256",b)+Row("PHASE","after")+Row("SMTP_AUTH","observed")+Row("POSTFIX_CHANGED","no")+common;
        string start=Row("STATUS","started_running_observed")+Row("BACKUP_SHA256",a)+
            Row("RUNTIME_SHA256",b)+Row("PHASE","after")+Row("SMTP_AUTH","observed")+Row("POSTFIX_CHANGED","no")+
            Row("SERVICE_STARTED","observed_running")+Row("MAIL_SUBMITTED","not_verified")+Row("QUEUE_MODIFIED","not_verified");
        if (Parse(start,"start",a)!=new PrimaryMailboxOfflineReceipt(a,b,"after") ||
            !Arguments("start",Maintenance,mail,tenant,app,a,Start,Auth).Contains("--auth-confirmation="+Auth,StringComparison.Ordinal) ||
            Parse(verify,"verify-applied",a)!=new PrimaryMailboxOfflineReceipt(a,b,"after") ||
            !Arguments("verify-applied",Maintenance,mail,tenant,app,a,Auth,null).Contains("--verify-applied="+a,StringComparison.Ordinal) ||
            Parse(review,"review",null)!=new PrimaryMailboxOfflineReceipt(a,b,null) ||
            Parse(apply,"apply",a).Sha!=a || Parse(restore,"restore",a).Sha!=a ||
            Parse(inspect,"inspect-backup",a).Phase!="pipe_only") return false;
        string refused=Row("STATUS","refused_or_unverified")+Row("SMTP_AUTH","unverified")+
            Row("POSTFIX_CHANGED","no")+common;
        foreach (string reason in new[] {"service_account_review","tpm_device_access_review",
            "tpm_device_changed","tpm_device_metadata_review","selinux_offline_blocked","extended_metadata_review",
            "tpm_pipe_sandbox_blocked","tpm_tool_review","enforcing_label_review"})
        {
            string failure=refused+Row("REVIEW_GUIDANCE",reason);
            if (ReviewFailureGuidance(failure) is null ||
                ReviewFailureGuidance(failure+Row("REVIEW_GUIDANCE",reason)) is not null ||
                ReviewFailureGuidance(failure.Replace("POSTFIX_CHANGED=no","POSTFIX_CHANGED=inspect_recovery")) is not null ||
                ReviewFailureGuidance(failure.Replace("SERVICE_STARTED=no","SERVICE_STARTED=unverified")) is not null ||
                ReviewFailureGuidance(failure.Replace("QUEUE_MODIFIED=no","QUEUE_MODIFIED=not_verified")) is not null ||
                ReviewFailureGuidance(failure.Replace("MAIL_SUBMITTED=no","MAIL_SUBMITTED=yes")) is not null ||
                ReviewFailureGuidance(failure.Replace("SMTP_AUTH=unverified","SMTP_AUTH=observed")) is not null ||
                ReviewFailureGuidance(failure.Replace("STATUS=refused_or_unverified","STATUS=reviewed_experimental")) is not null ||
                ReviewFailureGuidance(failure+Row("RECOVERY_SHA256",a)) is not null) return false;
            try { Parse(failure,"review",null);return false; } catch(InvalidDataException) {}
        }
        if (ReviewFailureGuidance(refused) is not null ||
            ReviewFailureGuidance(refused+Row("REVIEW_GUIDANCE","private server output")) is not null ||
            ReviewFailureGuidance(review+Row("REVIEW_GUIDANCE","tpm_device_access_review")) is not null)
            return false;
        string authOnly=Row("STATUS","auth_only_observed")+Row("NONCE",a)+Row("RUNTIME_SHA256",b)+
            Row("SMTP_AUTH","observed")+Row("POSTFIX_CHANGED","no")+common;
        if(ParseAuthOnly(authOnly,a)!=b ||
            !EmbeddedAssets.BuildPrimaryMailboxAuthOnly(mail,tenant,app,a,AuthOnly).Contains(
                "--auth-only --mailbox='"+mail+"'",StringComparison.Ordinal) ||
            AuthOnlyArguments(mail,tenant,app,a,AuthOnly).Contains("--maintenance-confirmation",StringComparison.Ordinal))
            return false;
        foreach(string bad in new[]{authOnly+Row("NONCE",a),authOnly.Replace("MAIL_SUBMITTED=no","MAIL_SUBMITTED=yes"),
            authOnly.Replace("NONCE="+a,"NONCE="+b),authOnly.Replace("SMTP_AUTH=observed","SMTP_AUTH=unverified"),
            authOnly.Replace("POSTFIX_CHANGED=no","POSTFIX_CHANGED=yes"),review})
        {
            try{ParseAuthOnly(bad,a);return false;}catch(InvalidDataException){}
        }
        try{AuthOnlyArguments(mail,tenant,app,a,Auth);return false;}catch(ArgumentException){}
        try{Parse(authOnly,"review",null);return false;}catch(InvalidDataException){}
        string enforcing=Row("STATUS","enforcing_review_only")+Row("NONCE",a)+Row("DIAGNOSTIC_SHA256",b)+
            Row("RUNTIME_SHA256",a)+Row("SELINUX","enforcing")+Row("SMTP_AUTH","observed")+
            Row("POSTFIX_CHANGED","no")+common;
        if(ParseEnforcingReview(enforcing,a)!=(b,a) ||
            !EmbeddedAssets.BuildPrimaryMailboxEnforcingReview(mail,tenant,app,a,EnforcingReview)
                .Contains("--enforcing-review --mailbox='"+mail+"'",StringComparison.Ordinal))return false;
        foreach(string bad in new[]{enforcing+Row("NONCE",a),enforcing.Replace("SELINUX=enforcing","SELINUX=permissive"),
            enforcing.Replace("POSTFIX_CHANGED=no","POSTFIX_CHANGED=yes"),enforcing.Replace("NONCE="+a,"NONCE="+b),
            authOnly,review})
        {
            try{ParseEnforcingReview(bad,a);return false;}catch(InvalidDataException){}
        }
        try{Parse(enforcing,"review",null);return false;}catch(InvalidDataException){}
        try{EnforcingReviewArguments(mail,tenant,app,a,AuthOnly);return false;}catch(ArgumentException){}
        string label=Row("SELINUX","enforcing");
        if(Parse(review+label,"enforcing-plan",null)!=new PrimaryMailboxOfflineReceipt(a,b,null) ||
            Parse(apply+label,"enforcing-apply",a).Sha!=a ||
            Parse(inspect+label,"enforcing-inspect",a).Phase!="pipe_only" ||
            Parse(restore+label,"enforcing-restore",a).Sha!=a ||
            !Arguments("enforcing-plan",Maintenance,mail,tenant,app,null,EnforcingPlan,null).Contains("--confirm="+EnforcingPlan,StringComparison.Ordinal) ||
            !Arguments("enforcing-apply",Maintenance,mail,tenant,app,a,EnforcingApply,Auth).StartsWith("--enforcing-apply ",StringComparison.Ordinal) ||
            !Arguments("enforcing-inspect",Maintenance,null,null,null,a,null,null).StartsWith("--enforcing-inspect="+a,StringComparison.Ordinal) ||
            !Arguments("enforcing-restore",Maintenance,null,null,null,a,EnforcingRestore,null).Contains("--confirm="+EnforcingRestore,StringComparison.Ordinal))
            return false;
        try{Parse(review+label,"review",null);return false;}catch(InvalidDataException){}
        try{Parse(review,"enforcing-plan",null);return false;}catch(InvalidDataException){}
        try{Parse(enforcing,"enforcing-plan",null);return false;}catch(InvalidDataException){}
        try{Arguments("enforcing-apply",Maintenance,mail,tenant,app,a,Apply,Auth);return false;}catch(ArgumentException){}
        try{Arguments("enforcing-restore",Maintenance,null,null,null,a,Restore,null);return false;}catch(ArgumentException){}
        if(Parse(verify+label,"enforcing-verify",a)!=new PrimaryMailboxOfflineReceipt(a,b,"after") ||
            Parse(start+label,"enforcing-start",a)!=new PrimaryMailboxOfflineReceipt(a,b,"after") ||
            !Arguments("enforcing-verify",Maintenance,mail,tenant,app,a,EnforcingVerify,null).StartsWith("--enforcing-verify="+a,StringComparison.Ordinal) ||
            !Arguments("enforcing-start",Maintenance,mail,tenant,app,a,EnforcingStart,Auth).Contains("--confirm="+EnforcingStart,StringComparison.Ordinal))
            return false;
        try{Parse(start,"enforcing-start",a);return false;}catch(InvalidDataException){}
        try{Parse(verify+label,"enforcing-start",a);return false;}catch(InvalidDataException){}
        try{Parse(start+Row("SELINUX","permissive"),"enforcing-start",a);return false;}catch(InvalidDataException){}
        try{Arguments("enforcing-start",Maintenance,mail,tenant,app,a,Start,Auth);return false;}catch(ArgumentException){}
        try{Arguments("enforcing-start",Maintenance,mail,tenant,app,a,EnforcingStart,null);return false;}catch(ArgumentException){}
        string args=Arguments("apply",Maintenance,mail,tenant,app,a,Apply,Auth);
        if (!args.Contains("--expected-sha256="+a,StringComparison.Ordinal) ||
            !args.Contains("--auth-confirmation="+Auth,StringComparison.Ordinal) ||
            Arguments("restore",Maintenance,null,null,null,a,Restore,null).Contains("--mailbox",StringComparison.Ordinal))
            return false;
        string bundle=EmbeddedAssets.BuildPrimaryMailboxOffline("review",Maintenance,mail,tenant,app,confirmation:Auth);
        if (!bundle.Contains("/run/lmr365-primary-mailbox.",StringComparison.Ordinal) ||
            !bundle.Contains("\"$work/m365_hardware_signer.py\"",StringComparison.Ordinal) ||
            !bundle.Contains("\"$work/manage-primary-mailbox-offline.py\" --review",StringComparison.Ordinal)) return false;
        foreach (string bad in new[] {review+Row("STATUS","reviewed_experimental"),
            review.Replace("MAIL_SUBMITTED=no","MAIL_SUBMITTED=yes"),
            review.Replace("RUNTIME_SHA256="+b,"RUNTIME_SHA256=wrong"),
            review.Replace("SMTP_AUTH=observed","SMTP_AUTH=not_attempted")})
        {
            try { Parse(bad,"review",null);return false; } catch (InvalidDataException) {}
        }
        foreach (string bad in new[] {
            start.Replace("SERVICE_STARTED=observed_running","SERVICE_STARTED=unverified"),
            start.Replace("QUEUE_MODIFIED=not_verified","QUEUE_MODIFIED=no"),
            start.Replace("MAIL_SUBMITTED=not_verified","MAIL_SUBMITTED=no"),
            start.Replace("PHASE=after","PHASE=pipe_only"),
            start.Replace("SMTP_AUTH=observed","SMTP_AUTH=unverified"),
            start.Replace("RUNTIME_SHA256="+b,"RUNTIME_SHA256=bad"),
            start+Row("STATUS","started_running_observed") })
        {
            try { Parse(bad,"start",a);return false; } catch (InvalidDataException) {}
        }
        try { Parse(start,"start",b);return false; } catch (InvalidDataException) {}
        try { Parse(start,"verify-applied",a);return false; } catch (InvalidDataException) {}
        try { Arguments("start",Maintenance,mail,tenant,app,a,Start,null);return false; } catch (ArgumentException) {}
        try { Arguments("start",Maintenance,mail,tenant,app,a,Auth,Auth);return false; } catch (ArgumentException) {}
        try { Parse(apply,"apply",b);return false; } catch (InvalidDataException) {}
        try { Parse(verify.Replace("PHASE=after","PHASE=pipe_only"),"verify-applied",a);return false; } catch (InvalidDataException) {}
        try { Parse(verify.Replace("SMTP_AUTH=observed","SMTP_AUTH=not_attempted"),"verify-applied",a);return false; } catch (InvalidDataException) {}
        try { Parse(verify,"verify-applied",b);return false; } catch (InvalidDataException) {}
        try { Arguments("verify-applied",Maintenance,mail,tenant,app,a,null,null);return false; } catch (ArgumentException) {}
        try { Parse(inspect.Replace("pipe_only","ready"),"inspect-backup",a);return false; } catch (InvalidDataException) {}
        try { Arguments("apply",Maintenance,mail,tenant,app,a,Apply,null);return false; } catch (ArgumentException) {}
        try { Arguments("review",Maintenance,"x'@example.org",tenant,app,null,Auth,null);return false; } catch (ArgumentException) {}
        try { Arguments("restore",Maintenance,mail,tenant,app,a,Restore,null);return false; } catch (ArgumentException) {}
        try { Arguments("inspect-backup","",null,null,null,a,null,null);return false; } catch (ArgumentException) {}
        return true;
    }
}
