using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LinuxMailRelay365;

internal sealed record PrimaryTpmBrokerPackageCheck(string ManifestSha,int Files,string Script);
internal sealed record PrimaryTpmBrokerAccountIds(string Maintenance,int[] Candidates);
internal sealed record PrimaryTpmBrokerPreparedPlan(string Approval,string Maintenance,int Uid,int Gid,string Report);
internal sealed record PrimaryTpmBrokerInstalledPlan(string Approval,string Maintenance,string Journal,int Uid,int Gid,string Report);

internal sealed record PrimaryTpmBrokerRebootPlan(string Maintenance,string InstallApproval,string InstallJournal,
    string TargetReview,string Proposal,string ReversePlan,string PreviousBoot,string CurrentBoot,
    string CurrentDevice,string TargetDevice,uint CurrentGid,int CurrentMode,uint TargetGid,int TargetMode,
    string? RecoveryJournal,string Report)
{
    internal bool SameReview(PrimaryTpmBrokerRebootPlan other) =>
        (this with {RecoveryJournal=null,Report=""})==(other with {RecoveryJournal=null,Report=""});
}

internal sealed record PrimaryTpmBrokerInterruptedObservation(string Manifest,string ObservationSha,string EvidenceJson,
    string CurrentBoot,int ObservedInstalled,bool Contiguous,string Report);

internal sealed record PrimaryTpmBrokerInterruptedTarget(PrimaryTpmBrokerInterruptedObservation Observation,
    string TargetSha,string EvidenceJson,string Report)
{
    internal bool SameReview(PrimaryTpmBrokerInterruptedTarget other) =>
        Observation.ObservationSha==other.Observation.ObservationSha &&
        Observation.Manifest==other.Observation.Manifest && Observation.EvidenceJson==other.Observation.EvidenceJson &&
        TargetSha==other.TargetSha && EvidenceJson==other.EvidenceJson;
}

internal sealed record PrimaryTpmBrokerInterruptedPrepared(PrimaryTpmBrokerInterruptedTarget Target,
    string Directory,string ProposalSha,string JournalSha,string PlanSha,string? ReviewSha,string Report)
{
    internal bool SameReview(PrimaryTpmBrokerInterruptedPrepared other) =>
        Target.SameReview(other.Target) && Directory==other.Directory && ProposalSha==other.ProposalSha &&
        JournalSha==other.JournalSha && PlanSha==other.PlanSha;
}

internal sealed record PrimaryTpmBrokerInterruptedProgress(string Manifest,string ProposalSha,string JournalSha,
    string ReviewSha,string EvidenceJson,string Boot,string Phase,int Revision,string[] Remaining,string Report)
{
    internal bool CanResume => Phase=="rollback";
    internal bool SameReview(PrimaryTpmBrokerInterruptedProgress other) =>
        Manifest==other.Manifest && ProposalSha==other.ProposalSha && JournalSha==other.JournalSha &&
        ReviewSha==other.ReviewSha && EvidenceJson==other.EvidenceJson && Boot==other.Boot &&
        Phase==other.Phase && Revision==other.Revision && Remaining.SequenceEqual(other.Remaining);
}

internal sealed record PrimaryTpmBrokerUpdatePlan(string Previous,string Target,bool Reverse,string ReviewSha,
    string Slot,string HistoryState,string? HistorySha,bool? SourcesMatch,bool Compatible,string ChangedFiles)
{
    internal bool CanSwitch => Compatible && HistoryState is "absent" or "installed" or "rolled_back" or "recovery_complete";
}

internal static class PrimaryTpmBrokerPackageClient
{
    private const string Kind="primary-tpm-broker-experimental";
    private const string Verifier="verify-primary-tpm-broker-package.py";
    internal const string StageConfirmation="STAGE_EXPERIMENTAL_PRIMARY_TPM_BROKER_PACKAGE";
    private const string Boundary="LMR365_PRIMARY_BROKER_PACKAGE_VERIFY";
    // Same fixed scope as the independent Python verifier. Existing resources
    // keep their original names. No discovery of arbitrary embedded payloads.
    private static readonly (string Path,string Resource)[] Assets = [
        ("conditional-postfix-transaction.py","LinuxMailRelay365.linux.conditional-postfix-transaction.py"),
        ("export-hardware-oauth-cert.py","LinuxMailRelay365.linux.entra-public-cert-export.py"),
        ("inspect-conditional-postfix-activation.py","LinuxMailRelay365.linux.inspect-conditional-postfix-activation.py"),
        ("inspect-primary-tpm-broker-install.py","LinuxMailRelay365.TpmBrokerCandidate.inspect-primary-tpm-broker-install.py"),
        ("inspect-primary-tpm-broker-status.py","LinuxMailRelay365.linux.inspect-primary-tpm-broker-status.py"),
        ("m365_hardware_signer.py","LinuxMailRelay365.linux.hardware-signer.py"),
        ("m365_tpm_broker_account.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_account.py"),
        ("m365_tpm_broker_activation.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_activation.py"),
        ("m365_tpm_broker_bootstrap.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_bootstrap.py"),
        ("m365_tpm_broker_coordinator.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_coordinator.py"),
        ("m365_tpm_broker_cutover.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_cutover.py"),
        ("m365_tpm_broker_device.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_device.py"),
        ("m365_tpm_broker_files.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_files.py"),
        ("m365_tpm_broker_identity.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_identity.py"),
        ("m365_tpm_broker_installer.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_installer.py"),
        ("m365_tpm_broker_maintenance.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_maintenance.py"),
        ("m365_tpm_broker_policy.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_policy.py"),
        ("m365_tpm_broker_postfix.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_postfix.py"),
        ("m365_tpm_broker_postfix_files.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_postfix_files.py"),
        ("m365_tpm_broker_postfix_launcher.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_postfix_launcher.py"),
        ("m365_tpm_broker_protocol.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_protocol.py"),
        ("m365_tpm_broker_reboot.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_reboot.py"),
        ("m365_tpm_broker_reboot_rollback.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_reboot_rollback.py"),
        ("m365_tpm_broker_reboot_target.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_reboot_target.py"),
        ("m365_tpm_broker_recovery_executor.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_recovery_executor.py"),
        ("m365_tpm_broker_recovery_journal.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_recovery_journal.py"),
        ("m365_tpm_broker_recovery_native.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_recovery_native.py"),
        ("m365_tpm_broker_route.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_route.py"),
        ("m365_tpm_broker_route_transaction.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_route_transaction.py"),
        ("m365_tpm_broker_service.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_service.py"),
        ("m365_tpm_broker_systemd.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_systemd.py"),
        ("m365_tpm_broker_transaction.py","LinuxMailRelay365.TpmBrokerCandidate.m365_tpm_broker_transaction.py"),
        ("m365_xoauth2_transport.py","LinuxMailRelay365.linux.transport.py"),
        ("manage-primary-tpm-broker-candidate.py","LinuxMailRelay365.TpmBrokerCandidate.manage-primary-tpm-broker-candidate.py"),
        ("preview-primary-mailbox-route.py","LinuxMailRelay365.linux.primary-mailbox-route-preview.py"),
        ("selinux/lmr365_tpm_signer.fc","LinuxMailRelay365.TpmBrokerCandidate.selinux/lmr365_tpm_signer.fc"),
        ("stage-conditional-postfix-maps.py","LinuxMailRelay365.linux.stage-conditional-postfix-maps.py"),
        ("selinux/lmr365_tpm_signer.te","LinuxMailRelay365.TpmBrokerCandidate.selinux/lmr365_tpm_signer.te"),
        ("systemd/linuxmailrelay365-primary-tpm-broker.service","LinuxMailRelay365.TpmBrokerCandidate.systemd/linuxmailrelay365-primary-tpm-broker.service"),
        ("udev/99-lmr365-primary-tpm-broker.rules","LinuxMailRelay365.TpmBrokerCandidate.udev/99-lmr365-primary-tpm-broker.rules"),
        ("verify-primary-tpm-broker-package.py","LinuxMailRelay365.TpmBrokerCandidate.verify-primary-tpm-broker-package.py"),
    ];

    private static void Need(bool valid)
    {
        if(!valid)throw new InvalidDataException("Unverified TPM Broker candidate package.");
    }

    private static string Sha(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private static SortedDictionary<string,byte[]> ReadAssets()
    {
        var result=new SortedDictionary<string,byte[]>(StringComparer.Ordinal);
        long total=0;
        foreach(var item in Assets)
        {
            using var resource=typeof(PrimaryTpmBrokerPackageClient).Assembly.GetManifestResourceStream(item.Resource)
                ?? throw new InvalidDataException("Candidate package resource missing.");
            Need(resource.Length is >0 and <=2097152);
            using var data=new MemoryStream();
            resource.CopyTo(data);
            var bytes=data.ToArray();
            Need(bytes.Length==resource.Length && !bytes.Contains((byte)13));
            total+=bytes.Length;
            Need(total<=16777216);
            result.Add(item.Path,bytes);
        }
        Need(result.Count==Assets.Length);
        return result;
    }

    internal static byte[] Manifest(SortedDictionary<string,byte[]> assets)
    {
        // Match Python json.dumps(sort_keys=True,separators=(",",":"),ensure_ascii=True).
        // All names are fixed ASCII relative paths, and only integer sizes and hex digests
        // are emitted. Preserve original resource bytes, including final newlines.
        using var output=new MemoryStream();
        using(var writer=new Utf8JsonWriter(output))
        {
            writer.WriteStartObject();
            writer.WritePropertyName("files");writer.WriteStartObject();
            foreach(var item in assets.OrderBy(x=>x.Key,StringComparer.Ordinal))
            {
                writer.WritePropertyName(item.Key);writer.WriteStartObject();
                writer.WriteNumber("bytes",item.Value.Length);
                writer.WriteString("sha256",Sha(item.Value));writer.WriteEndObject();
            }
            writer.WriteEndObject();
            writer.WriteString("kind",Kind);writer.WriteNumber("schema",1);
            writer.WriteEndObject();writer.Flush();
        }
        return output.ToArray();
    }

    internal static PrimaryTpmBrokerPackageCheck Build(string nonce)
    {
        Need(PrimaryMailboxOfflineClient.IsSha(nonce));
        var assets=ReadAssets();
        string expected=Sha(Manifest(assets));
        string verifier=new UTF8Encoding(false,true).GetString(assets[Verifier]);
        Need(!verifier.Split('\n').Contains(Boundary) && !verifier.Contains('\0'));
        // The independent verifier comes from the local application, not the
        // untrusted directory. The remote candidate is never imported here.
        string script="set -eu\n/usr/bin/python3 -I -B - --expected-manifest-sha="+expected+
            " --nonce="+nonce+" <<'"+Boundary+"'\n"+verifier+"\n"+Boundary+"\n";
        return new(expected,assets.Count,script);
    }

    // Experimental first placement only; no service or installer call.
    // The only payload is this application's fixed embedded asset set.
    internal static PrimaryTpmBrokerPackageCheck BuildStage(string nonce,string confirmation)
    {
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && confirmation==StageConfirmation);
        var assets=ReadAssets();
        string expected=Sha(Manifest(assets));
        string verifier=new UTF8Encoding(false,true).GetString(assets[Verifier]);
        Need(!verifier.Split('\n').Contains(Boundary) && !verifier.Contains('\0'));
        string encoded=Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(
            assets.ToDictionary(x=>x.Key,x=>Convert.ToBase64String(x.Value),StringComparer.Ordinal)));
        Need(encoded.Length<=33554432);
        string script="set -eu\n/usr/bin/python3 -I -B - --expected-manifest-sha="+expected+
            " --nonce="+nonce+" --stage-embedded-candidate --confirm="+StageConfirmation+
            " <<'"+Boundary+"'\nEMBEDDED_PAYLOAD = '"+encoded+"'\n"+verifier+"\n"+Boundary+"\n";
        return new(expected,assets.Count,script);
    }

    internal const string UpdateStageConfirmation="STAGE_EXPERIMENTAL_PRIMARY_TPM_BROKER_UPDATE";
    internal const string UpdateSwitchConfirmation="SWITCH_EXPERIMENTAL_PRIMARY_TPM_BROKER_PACKAGE";
    internal const string UpdateRestoreConfirmation="RESTORE_EXPERIMENTAL_PRIMARY_TPM_BROKER_PACKAGE";
    internal const string UpdateExclusion="EXCLUDE_ALL_PRIMARY_TPM_BROKER_PACKAGE_MANAGERS";
    private const string UpdateSlotPrefix="primary-tpm-broker-candidate-pending-";

    internal static string EmbeddedManifestSha()=>Sha(Manifest(ReadAssets()));

    internal static PrimaryTpmBrokerPackageCheck BuildUpdateStage(string nonce,string old)
    {
        var check=BuildStage(nonce,StageConfirmation);
        Need(PrimaryMailboxOfflineClient.IsSha(old) && old!=check.ManifestSha);
        string command=" --stage-embedded-candidate --confirm="+StageConfirmation;
        Need(check.Script.Contains(command,StringComparison.Ordinal));
        return check with {Script=check.Script.Replace(command,
            " --stage-update-candidate --previous-manifest-sha="+old+
            " --confirm="+UpdateStageConfirmation,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerPackageCheck BuildUpdateReview(string nonce,string old,bool reverse)
    {
        var check=Build(nonce);
        Need(PrimaryMailboxOfflineClient.IsSha(old) && old!=check.ManifestSha);
        string active=reverse?check.ManifestSha:old, target=reverse?old:check.ManifestSha;
        string anchor=" <<'"+Boundary+"'";
        Need(check.Script.Contains(anchor,StringComparison.Ordinal));
        return check with {ManifestSha=target,Script=check.Script
            .Replace("--expected-manifest-sha="+check.ManifestSha,"--expected-manifest-sha="+target,StringComparison.Ordinal)
            .Replace(anchor,(reverse?" --review-restore-candidate":" --review-update-candidate")+
                " --previous-manifest-sha="+active+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerPackageCheck BuildUpdateSwitch(string nonce,string old,PrimaryTpmBrokerUpdatePlan plan)
    {
        var check=BuildUpdateReview(nonce,old,plan.Reverse);
        string local=plan.Reverse?plan.Previous:plan.Target;
        Need(plan.CanSwitch && PrimaryMailboxOfflineClient.IsSha(plan.ReviewSha) &&
            local==EmbeddedManifestSha() && plan.Target==check.ManifestSha &&
            plan.Previous==(plan.Reverse?local:old) &&
            plan.Slot==UpdateSlotPrefix+local);
        string reviewMode=plan.Reverse?" --review-restore-candidate":" --review-update-candidate";
        Need(check.Script.Contains(reviewMode,StringComparison.Ordinal));
        return check with {Script=check.Script.Replace(reviewMode,
            (plan.Reverse?" --restore-update-candidate":" --switch-update-candidate")+
            " --update-review-sha="+plan.ReviewSha+" --confirm="+
            (plan.Reverse?UpdateRestoreConfirmation:UpdateSwitchConfirmation)+
            " --package-exclusion="+UpdateExclusion,StringComparison.Ordinal)};
    }

    private static void UpdateHeader(JsonElement root,string nonce)
    {
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) &&
            root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce);
    }

    private static void UpdateFlags(JsonElement root,params string[] flags)
    {
        foreach(string flag in flags)Need(root.GetProperty(flag).ValueKind==JsonValueKind.False);
    }

    private static (string State,string? Digest,bool? SourcesMatch) UpdateHistory(JsonElement history)
    {
        PrimaryMailboxDeliveryClient.Exact(history,"state","digest","source_bindings_match");
        string state=PrimaryMailboxDeliveryClient.Read(history,"state");
        var digest=history.GetProperty("digest");
        var match=history.GetProperty("source_bindings_match");
        if(state=="absent")
        {
            Need(digest.ValueKind==JsonValueKind.Null && match.ValueKind==JsonValueKind.Null);
            return (state,null,null);
        }
        Need(state is "prepared" or "installed" or "rolled_back" or "recovery_prepared" or "recovery_complete");
        Need(digest.ValueKind==JsonValueKind.String && PrimaryMailboxOfflineClient.IsSha(digest.GetString()!) &&
            match.ValueKind is JsonValueKind.True or JsonValueKind.False);
        return (state,digest.GetString(),match.GetBoolean());
    }

    internal static string ParseUpdateStage(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,string old)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","state","manifest_sha256","previous_manifest_sha256",
            "files","package_files_written","active_package_changed","journals_changed","services_changed",
            "installer_executed","activation_supported","publisher_verified","production_ready");
        UpdateHeader(root,nonce);
        string state=PrimaryMailboxDeliveryClient.Read(root,"state");
        Need(PrimaryMailboxOfflineClient.IsSha(old) && old!=expected.ManifestSha &&
            PrimaryMailboxDeliveryClient.Read(root,"previous_manifest_sha256")==old &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha &&
            root.GetProperty("files").GetInt32()==expected.Files &&
            state is "candidate_update_staged" or "candidate_update_already_present" &&
            root.GetProperty("package_files_written").ValueKind==
                (state=="candidate_update_staged"?JsonValueKind.True:JsonValueKind.False));
        UpdateFlags(root,"active_package_changed","journals_changed","services_changed",
            "installer_executed","activation_supported","publisher_verified","production_ready");
        return state;
    }

    internal static PrimaryTpmBrokerUpdatePlan ParseUpdateReview(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected,string old,bool reverse)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","state","evidence","review_sha256",
            "activation_supported","native_host_verified","publisher_verified","changes_applied","production_ready");
        UpdateHeader(root,nonce);
        UpdateFlags(root,"activation_supported","native_host_verified","publisher_verified","changes_applied","production_ready");
        var e=root.GetProperty("evidence");
        PrimaryMailboxDeliveryClient.Exact(e,"schema","previous_manifest_sha256","manifest_sha256","changed_files",
            "history","verifier_only_compatible","direction","exchange_slot");
        string local=EmbeddedManifestSha(), active=reverse?local:old,target=reverse?old:local;
        string sha=PrimaryMailboxDeliveryClient.Read(root,"review_sha256");
        string slot=PrimaryMailboxDeliveryClient.Read(e,"exchange_slot");
        Need(PrimaryMailboxOfflineClient.IsSha(old) && old!=local && target==expected.ManifestSha &&
            PrimaryMailboxDeliveryClient.Read(root,"state")=="candidate_update_compatibility_reviewed" &&
            PrimaryMailboxOfflineClient.IsSha(sha) && Sha(Encoding.UTF8.GetBytes(e.GetRawText()))==sha &&
            e.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(e,"previous_manifest_sha256")==active &&
            PrimaryMailboxDeliveryClient.Read(e,"manifest_sha256")==target &&
            PrimaryMailboxDeliveryClient.Read(e,"direction")== (reverse?"reverse":"forward") &&
            slot==UpdateSlotPrefix+local);
        var files=e.GetProperty("changed_files");
        Need(files.ValueKind==JsonValueKind.Array && files.GetArrayLength()<=Assets.Length);
        string[] changed=files.EnumerateArray().Select(x=>x.GetString() ?? "").ToArray();
        Need(changed.SequenceEqual(changed.Distinct(StringComparer.Ordinal).OrderBy(x=>x,StringComparer.Ordinal)) &&
            changed.All(x=>Assets.Any(asset=>asset.Path==x)));
        var history=UpdateHistory(e.GetProperty("history"));
        bool compatible=changed.Length>0 && changed.All(x=>x==Verifier) && history.SourcesMatch!=false;
        Need(e.GetProperty("verifier_only_compatible").ValueKind==
            (compatible?JsonValueKind.True:JsonValueKind.False));
        return new(active,target,reverse,sha,slot,history.State,history.Digest,history.SourcesMatch,
            compatible,string.Join(", ",changed));
    }

    internal static string ParseUpdateSwitch(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        PrimaryTpmBrokerUpdatePlan plan)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","state","previous_manifest_sha256","manifest_sha256",
            "review_sha256","exchange_slot","history","active_package_changed","previous_package_retained",
            "journals_changed","services_changed","installer_executed","native_host_verified","kernel_exclusion_proven",
            "automatic_retry","production_ready");
        UpdateHeader(root,nonce);
        UpdateFlags(root,"journals_changed","services_changed","installer_executed","native_host_verified",
            "kernel_exclusion_proven","automatic_retry","production_ready");
        var history=UpdateHistory(root.GetProperty("history"));
        string state=PrimaryMailboxDeliveryClient.Read(root,"state");
        Need(plan.CanSwitch && expected.ManifestSha==plan.Target &&
            state==(plan.Reverse?"candidate_package_restored":"candidate_package_switched") &&
            PrimaryMailboxDeliveryClient.Read(root,"previous_manifest_sha256")==plan.Previous &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==plan.Target &&
            PrimaryMailboxDeliveryClient.Read(root,"review_sha256")==plan.ReviewSha &&
            PrimaryMailboxDeliveryClient.Read(root,"exchange_slot")==plan.Slot &&
            history==(plan.HistoryState,plan.HistorySha,plan.SourcesMatch) &&
            root.GetProperty("active_package_changed").ValueKind==JsonValueKind.True &&
            root.GetProperty("previous_package_retained").ValueKind==JsonValueKind.True);
        return state;
    }

    internal static PrimaryTpmBrokerPackageCheck BuildReview(PrimaryTpmBrokerManagedRequest request)
    {
        Need(request.Valid() && request.Action=="review");
        var verified=Build(request.Nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        return verified with {Script=verified.Script.Replace(anchor,
            " --review-managed-candidate"+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerManagedReceipt ParseReview(string raw,PrimaryTpmBrokerManagedRequest request,
        PrimaryTpmBrokerPackageCheck expected)
    {
        Need(request.Valid() && request.Action=="review");
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","managed_review");
        Need(root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==request.Nonce &&
            PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        return PrimaryTpmBrokerManagedClient.Parse(root.GetProperty("managed_review").GetRawText(),request);
    }

    internal static PrimaryTpmBrokerPackageCheck BuildPrepare(PrimaryTpmBrokerManagedRequest request)
    {
        Need(request.Valid() && request.Action=="prepare" && request.Uid==request.Gid);
        var verified=Build(request.Nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        string args=" --prepare-managed-candidate --maintenance-sha="+request.Maintenance+
            " --selected-id="+request.Uid!.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)+
            " --confirm="+PrimaryTpmBrokerManagedRequest.PreparePhrase+
            " --maintenance-confirmation="+PrimaryTpmBrokerManagedRequest.MaintenancePhrase;
        return verified with {Script=verified.Script.Replace(anchor,args+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerManagedReceipt ParsePrepare(string raw,PrimaryTpmBrokerManagedRequest request,
        PrimaryTpmBrokerPackageCheck expected)
    {
        Need(request.Valid() && request.Action=="prepare" && request.Uid==request.Gid);
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","managed_prepare");
        Need(root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==request.Nonce &&
            PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        return PrimaryTpmBrokerManagedClient.Parse(root.GetProperty("managed_prepare").GetRawText(),request);
    }

    internal static PrimaryTpmBrokerPackageCheck BuildAccountIds(string nonce)
    {
        var verified=Build(nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        return verified with {Script=verified.Script.Replace(anchor,
            " --review-account-ids"+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerAccountIds ParseAccountIds(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","account_ids_review");
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        var value=root.GetProperty("account_ids_review");
        PrimaryMailboxDeliveryClient.Exact(value,"version","nonce","state","maintenance","candidates",
            "reserved","file_ownership_verified","external_identity_verified","journal_written",
            "changes_applied","production_ready","operator_exclusion_required");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(value,key);
        string maintenance=Read("maintenance");
        Need(value.GetProperty("version").GetInt32()==1 && Read("nonce")==nonce &&
            Read("state")=="account_ids_observed" && PrimaryMailboxOfflineClient.IsSha(maintenance) &&
            value.GetProperty("operator_exclusion_required").ValueKind==JsonValueKind.True);
        foreach(string key in new[]{"reserved","file_ownership_verified","external_identity_verified",
            "journal_written","changes_applied","production_ready"})
            Need(value.GetProperty(key).ValueKind==JsonValueKind.False);
        var values=value.GetProperty("candidates");
        Need(values.ValueKind==JsonValueKind.Array && values.GetArrayLength()<=3);
        var result=new List<int>();
        int previous=1000;
        foreach(var item in values.EnumerateArray())
        {
            int id=item.GetInt32();
            Need(id>=201 && id<previous);
            result.Add(id);previous=id;
        }
        return new(maintenance,result.ToArray());
    }

    private static readonly string[] PlanStages=["account","runtime","policy","device","udev_rule","unit","activation"];

    internal static PrimaryTpmBrokerPackageCheck BuildPreparedReview(string nonce)
    {
        var verified=Build(nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        return verified with {Script=verified.Script.Replace(anchor,
            " --inspect-prepared-candidate"+anchor,StringComparison.Ordinal)};
    }

    internal static string DescribePreparedReview(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        string? expectedApproval=null,string? expectedMaintenance=null,int? expectedId=null) =>
        ParsePreparedReview(raw,nonce,expected,expectedApproval,expectedMaintenance,expectedId).Report;

    internal static PrimaryTpmBrokerPreparedPlan ParsePreparedReview(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        string? expectedApproval=null,string? expectedMaintenance=null,int? expectedId=null) =>
        ParsePlanReview(raw,nonce,expected,false,expectedApproval,expectedMaintenance,expectedId).Plan;

    internal static PrimaryTpmBrokerPackageCheck BuildInstalledReview(string nonce)
    {
        var verified=Build(nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        return verified with {Script=verified.Script.Replace(anchor,
            " --inspect-installed-candidate"+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerInstalledPlan ParseInstalledReview(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected)
    {
        var (plan,journal)=ParsePlanReview(raw,nonce,expected,true,null,null,null);
        Need(journal is not null && PrimaryMailboxOfflineClient.IsSha(journal));
        return new(plan.Approval,plan.Maintenance,journal!,plan.Uid,plan.Gid,plan.Report);
    }

    private static (PrimaryTpmBrokerPreparedPlan Plan,string? Journal) ParsePlanReview(
        string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,bool installed,
        string? expectedApproval,string? expectedMaintenance,int? expectedId)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string member=installed?"installed_review":"prepared_review";
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256",member);
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        var value=root.GetProperty(member);
        string nativeFlag=installed?"native_installed_verified":"native_baseline_verified";
        string[] fields=["version","nonce","state","maintenance","approval","plan",
            "uid","gid","baseline_gid","baseline_mode","target_mode","policy_sha",
            nativeFlag,"operator_exclusion_required","journal_written","changes_applied","production_ready"];
        PrimaryMailboxDeliveryClient.Exact(value,installed?[..fields,"journal"]:fields);
        string? journal=installed?PrimaryMailboxDeliveryClient.Read(value,"journal"):null;
        Need(!installed || (journal is not null && PrimaryMailboxOfflineClient.IsSha(journal)));
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(value,key);
        int uid=value.GetProperty("uid").GetInt32(),gid=value.GetProperty("gid").GetInt32();
        uint baselineGid=value.GetProperty("baseline_gid").GetUInt32();
        int baselineMode=value.GetProperty("baseline_mode").GetInt32(),targetMode=value.GetProperty("target_mode").GetInt32();
        string approval=Read("approval"),maintenance=Read("maintenance"),policy=Read("policy_sha");
        Need(value.GetProperty("version").GetInt32()==1 && Read("nonce")==nonce &&
            Read("state")==(installed?"installed_plan_verified":"prepared_plan_verified") &&
            new[]{approval,maintenance,policy}.All(PrimaryMailboxOfflineClient.IsSha) &&
            uid is >=201 and <=999 && gid is >=201 and <=999 && baselineGid<uint.MaxValue &&
            baselineGid!=(uint)gid && baselineMode is 384 or 432 && targetMode==432);
        foreach(string key in new[]{nativeFlag,"operator_exclusion_required"})
            Need(value.GetProperty(key).ValueKind==JsonValueKind.True);
        foreach(string key in new[]{"journal_written","changes_applied","production_ready"})
            Need(value.GetProperty(key).ValueKind==JsonValueKind.False);
        var plan=value.GetProperty("plan");
        PrimaryMailboxDeliveryClient.Exact(plan,"preview","stages");
        string preview=PrimaryMailboxDeliveryClient.Read(plan,"preview");
        var steps=plan.GetProperty("stages");
        Need(PrimaryMailboxOfflineClient.IsSha(preview) && steps.ValueKind==JsonValueKind.Array &&
            steps.GetArrayLength()==PlanStages.Length);
        var canonicalStages=new List<object>();
        int index=0;
        foreach(var step in steps.EnumerateArray())
        {
            PrimaryMailboxDeliveryClient.Exact(step,"name","before","after");
            string name=PrimaryMailboxDeliveryClient.Read(step,"name"),
                before=PrimaryMailboxDeliveryClient.Read(step,"before"),after=PrimaryMailboxDeliveryClient.Read(step,"after");
            Need(name==PlanStages[index++] && PrimaryMailboxOfflineClient.IsSha(before) &&
                PrimaryMailboxOfflineClient.IsSha(after) && before!=after);
            canonicalStages.Add(new {after,before,name});
        }
        Need(Sha(JsonSerializer.SerializeToUtf8Bytes(new {preview,stages=canonicalStages}))==approval &&
            (expectedApproval is null || approval==expectedApproval) &&
            (expectedMaintenance is null || maintenance==expectedMaintenance) &&
            (expectedId is null || (uid==expectedId && gid==expectedId)));
        string report=string.Join(Environment.NewLine,new[]{
            "Prepared plan: seven native initial stages verified (current boot).",
            "Plan SHA-256: "+approval,"Maintenance SHA-256: "+maintenance,"SELinux policy SHA-256: "+policy,
            "Broker UID / GID: "+uid+" / "+gid,
            "TPM resource manager: GID "+baselineGid+" -> "+gid+"; mode 0"+Convert.ToString(baselineMode,8)+
                " -> 0"+Convert.ToString(targetMode,8),
            "1. Dedicated account and group","2. Private runtime","3. SELinux policy",
            "4. TPM resource-manager permissions","5. Dedicated udev rule","6. systemd unit",
            "7. Service activation and startup signing check",
            "No journal or system changes. Separate approval and administrative exclusion still required."
        });
        if(installed)
            report=string.Join(Environment.NewLine,new[]{
                "Installed plan: seven native installed stages verified (current boot).",
                "Plan SHA-256: "+approval,"Maintenance SHA-256: "+maintenance,
                "Installed journal SHA-256: "+journal,"SELinux policy SHA-256: "+policy,
                "Broker UID / GID: "+uid+" / "+gid,
                "Restore TPM resource manager: GID "+gid+" -> "+baselineGid+"; mode 0"+Convert.ToString(targetMode,8)+
                    " -> 0"+Convert.ToString(baselineMode,8),
                "Reverse order: service activation, systemd unit, udev rule, device permissions, SELinux policy, runtime, account.",
                "Read-only review. Separate approval and administrative exclusion are required. Postfix stays stopped."});
        return (new PrimaryTpmBrokerPreparedPlan(approval,maintenance,uid,gid,report),journal);
    }

    internal static PrimaryTpmBrokerPackageCheck BuildApply(PrimaryTpmBrokerManagedRequest request)
    {
        Need(request.Valid() && request.Action=="apply");
        var verified=Build(request.Nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        string args=" --apply-managed-candidate --maintenance-sha="+request.Maintenance+
            " --approval-sha="+request.Approval+
            " --confirm="+PrimaryTpmBrokerManagedRequest.ApplyPhrase+
            " --maintenance-confirmation="+PrimaryTpmBrokerManagedRequest.MaintenancePhrase;
        return verified with {Script=verified.Script.Replace(anchor,args+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerManagedReceipt ParseApply(string raw,PrimaryTpmBrokerManagedRequest request,
        PrimaryTpmBrokerPackageCheck expected)
    {
        Need(request.Valid() && request.Action=="apply");
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","managed_apply");
        Need(root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==request.Nonce &&
            PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        return PrimaryTpmBrokerManagedClient.Parse(root.GetProperty("managed_apply").GetRawText(),request);
    }

    internal static PrimaryTpmBrokerPackageCheck BuildRollback(PrimaryTpmBrokerManagedRequest request,string journal)
    {
        Need(request.Valid() && request.Action=="rollback" && PrimaryMailboxOfflineClient.IsSha(journal));
        var verified=Build(request.Nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        string args=" --rollback-managed-candidate --maintenance-sha="+request.Maintenance+
            " --approval-sha="+request.Approval+" --journal-sha="+journal+
            " --confirm="+PrimaryTpmBrokerManagedRequest.RollbackPhrase+
            " --maintenance-confirmation="+PrimaryTpmBrokerManagedRequest.MaintenancePhrase;
        return verified with {Script=verified.Script.Replace(anchor,args+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerManagedReceipt ParseRollback(string raw,PrimaryTpmBrokerManagedRequest request,
        PrimaryTpmBrokerPackageCheck expected,string previousJournal)
    {
        Need(request.Valid() && request.Action=="rollback" && PrimaryMailboxOfflineClient.IsSha(previousJournal));
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","managed_rollback");
        Need(root.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxDeliveryClient.Read(root,"nonce")==request.Nonce &&
            PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        var receipt=PrimaryTpmBrokerManagedClient.Parse(root.GetProperty("managed_rollback").GetRawText(),request);
        Need(receipt.Journal is not null && receipt.Journal!=previousJournal);
        return receipt;
    }


    // Read-only new-boot inspection of an interrupted install. These receipts
    // deliberately cannot be converted to the completed-install recovery plan.
    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedNewBootReview(string nonce,string? observation=null)
    {
        Need(observation is null || PrimaryMailboxOfflineClient.IsSha(observation));
        var verified=Build(nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        string args=observation is null?" --review-interrupted-new-boot":
            " --review-interrupted-new-boot-target --interrupted-review-sha="+observation;
        return verified with {Script=verified.Script.Replace(anchor,args+anchor,StringComparison.Ordinal)};
    }

    private static bool InterruptedBoot(string value) =>
        Guid.TryParseExact(value,"D",out var boot) && boot.ToString("D")==value;

    private static void InterruptedHashes(JsonElement value,params string[] keys)
    {
        foreach(string key in keys)Need(PrimaryMailboxOfflineClient.IsSha(PrimaryMailboxDeliveryClient.Read(value,key)));
    }

    private static void InterruptedDevice(JsonElement value,string boot)
    {
        PrimaryMailboxDeliveryClient.Exact(value,"boot","fsdev","inode","rdev","sysfs","label","uid","gid","mode");
        string sysfs=PrimaryMailboxDeliveryClient.Read(value,"sysfs"),label=PrimaryMailboxDeliveryClient.Read(value,"label");
        Need(PrimaryMailboxDeliveryClient.Read(value,"boot")==boot &&
             value.GetProperty("fsdev").TryGetUInt64(out _) &&
             value.GetProperty("inode").TryGetUInt64(out ulong inode) && inode>0 &&
             value.GetProperty("rdev").TryGetUInt64(out ulong rdev) && rdev>0 &&
             value.GetProperty("uid").GetUInt32()==0 && value.GetProperty("gid").TryGetUInt32(out _) &&
             value.GetProperty("mode").GetInt32() is 384 or 432 &&
             sysfs.StartsWith("/sys/devices/",StringComparison.Ordinal) && sysfs.EndsWith("/tpmrm0",StringComparison.Ordinal) &&
             !sysfs.Split('/').Any(x=>x is "." or "..") &&
             System.Text.RegularExpressions.Regex.IsMatch(label,@"\A[A-Za-z0-9_]+:object_r:tpm_device_t:[A-Za-z0-9_.,:-]+\z"));
    }

    private static string[] InterruptedPositions(JsonElement rows)
    {
        Need(rows.ValueKind==JsonValueKind.Array && rows.GetArrayLength()==PlanStages.Length);
        var positions=new List<string>();
        foreach(var row in rows.EnumerateArray())
        {
            PrimaryMailboxDeliveryClient.Exact(row,"name","position","fingerprint");
            string position=PrimaryMailboxDeliveryClient.Read(row,"position");
            Need(PrimaryMailboxDeliveryClient.Read(row,"name")==PlanStages[positions.Count] &&
                 position is "before" or "after");
            InterruptedHashes(row,"fingerprint");positions.Add(position);
        }
        return positions.ToArray();
    }

    private static void InterruptedStage(JsonElement stage,JsonElement row)
    {
        PrimaryMailboxDeliveryClient.Exact(stage,"name","before","after");
        InterruptedHashes(stage,"before","after");
        string position=PrimaryMailboxDeliveryClient.Read(row,"position");
        Need(PrimaryMailboxDeliveryClient.Read(stage,"name")=="device" &&
             PrimaryMailboxDeliveryClient.Read(stage,"before")!=PrimaryMailboxDeliveryClient.Read(stage,"after") &&
             PrimaryMailboxDeliveryClient.Read(stage,position)==PrimaryMailboxDeliveryClient.Read(row,"fingerprint"));
    }

    private static void InterruptedFlags(JsonElement root,string[] trueFlags,string[] falseFlags)
    {
        foreach(string flag in trueFlags)Need(root.GetProperty(flag).ValueKind==JsonValueKind.True);
        foreach(string flag in falseFlags)Need(root.GetProperty(flag).ValueKind==JsonValueKind.False);
    }

    internal static PrimaryTpmBrokerInterruptedObservation ParseInterruptedNewBootReview(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string[] flags=["journal_written","changes_applied","rollback_supported","resume_supported",
            "target_dac_verified","kernel_exclusion_proven","physical_tpm_verified","automatic_retry","production_ready"];
        PrimaryMailboxDeliveryClient.Exact(root,["schema","nonce","state","evidence","review_sha256",..flags]);
        InterruptedFlags(root,[],flags);
        string hash=PrimaryMailboxDeliveryClient.Read(root,"review_sha256");
        var e=root.GetProperty("evidence");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(e,key);
        PrimaryMailboxDeliveryClient.Exact(e,"schema","manifest_sha256","journal_sha256","approval","review_sha256",
            "identity_sha256","maintenance_sha256","boot","transaction_id","phase","revision","completed",
            "pending","pending_position","observations","observed_installed","previous_boot","historical_maintenance_sha256",
            "historical_device","current_device","device_position","device_cursor_matches","current_device_stage",
            "udev_inventory_sha256","activation_invocation","target_dac_independently_verified");
        InterruptedHashes(e,"manifest_sha256","journal_sha256","approval","review_sha256","identity_sha256",
            "maintenance_sha256","historical_maintenance_sha256","udev_inventory_sha256");
        string current=Read("boot"),previous=Read("previous_boot"),phase=Read("phase");
        int completed=e.GetProperty("completed").GetInt32(),revision=e.GetProperty("revision").GetInt32();
        int count=e.GetProperty("observed_installed").GetInt32();
        Need(root.GetProperty("schema").GetInt32()==1 && e.GetProperty("schema").GetInt32()==1 &&
             PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
             PrimaryMailboxDeliveryClient.Read(root,"state")=="candidate_interrupted_new_boot_reviewed" &&
             Read("manifest_sha256")==expected.ManifestSha && Read("maintenance_sha256")!=Read("historical_maintenance_sha256") &&
             PrimaryMailboxOfflineClient.IsSha(hash) && Sha(Encoding.UTF8.GetBytes(e.GetRawText()))==hash &&
             InterruptedBoot(current) && InterruptedBoot(previous) && current!=previous &&
             phase is "install" or "rollback" && revision is >=0 and <=10000 &&
             completed>=0 && completed<=PlanStages.Length &&
             System.Text.RegularExpressions.Regex.IsMatch(Read("transaction_id"),@"\A[a-f0-9]{32}\z") &&
             e.GetProperty("target_dac_independently_verified").ValueKind==JsonValueKind.False);
        var rows=e.GetProperty("observations");
        var positions=InterruptedPositions(rows);
        Need(count==positions.Count(x=>x=="after"));
        int pendingIndex=-1;
        var pending=e.GetProperty("pending");
        if(pending.ValueKind!=JsonValueKind.Null)
        {
            PrimaryMailboxDeliveryClient.Exact(pending,"name","direction");
            pendingIndex=phase=="install"?completed:completed-1;
            Need(pendingIndex>=0 && pendingIndex<PlanStages.Length &&
                 PrimaryMailboxDeliveryClient.Read(pending,"name")==PlanStages[pendingIndex] &&
                 PrimaryMailboxDeliveryClient.Read(pending,"direction")==phase &&
                 Read("pending_position")==positions[pendingIndex]);
        }
        else Need(e.GetProperty("pending_position").ValueKind==JsonValueKind.Null);
        int deviceIndex=Array.IndexOf(PlanStages,"device");
        for(int index=0;index<positions.Length;index++)
            if(index!=pendingIndex && index!=deviceIndex)
                Need(positions[index]==(index<completed?"after":"before"));
        Need(Read("device_position")==positions[deviceIndex] &&
             e.GetProperty("device_cursor_matches").GetBoolean()==
                (pendingIndex==deviceIndex || positions[deviceIndex]==(deviceIndex<completed?"after":"before")));
        InterruptedStage(e.GetProperty("current_device_stage"),rows[deviceIndex]);
        var oldDevice=e.GetProperty("historical_device");var device=e.GetProperty("current_device");
        InterruptedDevice(oldDevice,previous);InterruptedDevice(device,current);
        foreach(string key in new[]{"sysfs","label","uid"})
            Need(oldDevice.GetProperty(key).GetRawText()==device.GetProperty(key).GetRawText());
        bool baselineDac=oldDevice.GetProperty("gid").GetUInt32()==device.GetProperty("gid").GetUInt32() &&
                         oldDevice.GetProperty("mode").GetInt32()==device.GetProperty("mode").GetInt32();
        Need(positions[deviceIndex]=="before"?baselineDac:!baselineDac &&
            device.GetProperty("gid").GetUInt32() is >=201 and <=999 && device.GetProperty("mode").GetInt32()==432);
        var invocation=e.GetProperty("activation_invocation");
        Need(positions[^1]=="after"?
            invocation.ValueKind==JsonValueKind.String &&
            System.Text.RegularExpressions.Regex.IsMatch(invocation.GetString()!,@"\A[a-f0-9]{32}\z") &&
            invocation.GetString()!=new string('0',32):invocation.ValueKind==JsonValueKind.Null);
        bool contiguous=positions.Select((p,i)=>p==(i<count?"after":"before")).All(x=>x);
        string report=string.Join(Environment.NewLine,new[]{
            "Interrupted installation after reboot — observation only",
            "Previous boot: "+previous,"Current boot: "+current,"Original journal SHA-256: "+Read("journal_sha256"),
            "Observation SHA-256: "+hash,"Recorded completed: "+completed,"Observed installed: "+count,
            "TPM DAC matches recorded cursor: "+e.GetProperty("device_cursor_matches").GetBoolean(),
            "Observed stages: "+string.Join(", ",PlanStages.Zip(positions,(name,position)=>name+"="+position)),
            contiguous?"Contiguous prefix: yes. A separate target review is required.":
                "Non-contiguous state: manual investigation required. No reverse plan approved.",
            "No journal or system changes. No approval to execute."});
        return new(expected.ManifestSha,hash,e.GetRawText(),current,count,contiguous,report);
    }

    internal static PrimaryTpmBrokerInterruptedTarget ParseInterruptedTargetReview(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        PrimaryTpmBrokerInterruptedObservation observed)
    {
        Need(observed.Contiguous && observed.Manifest==expected.ManifestSha &&
             PrimaryMailboxOfflineClient.IsSha(observed.ObservationSha) &&
             Sha(Encoding.UTF8.GetBytes(observed.EvidenceJson))==observed.ObservationSha);
        using var original=PrimaryMailboxDeliveryClient.Document(observed.EvidenceJson);
        var old=original.RootElement;
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string[] trueFlags=["target_dac_reviewed","target_group_verified","udev_inventory_verified"];
        string[] falseFlags=["udev_rule_semantics_verified","future_device_dac_verified","journal_written","changes_applied",
            "rollback_supported","resume_supported","kernel_exclusion_proven","physical_tpm_verified","automatic_retry","production_ready"];
        PrimaryMailboxDeliveryClient.Exact(root,["schema","nonce","state","evidence","target_review_sha256",..trueFlags,..falseFlags]);
        InterruptedFlags(root,trueFlags,falseFlags);
        var e=root.GetProperty("evidence");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(e,key);
        PrimaryMailboxDeliveryClient.Exact(e,"schema","observation_sha256","manifest_sha256","historical_journal_sha256",
            "historical_approval","identity_sha256","current_boot","current_maintenance_sha256","current_device",
            "target_device","current_device_stage","target_group_sha256","udev_inventory_sha256","normalized_udev_sha256",
            "activation_invocation","observations","observed_installed","reviewed_reverse_order");
        InterruptedHashes(e,"observation_sha256","manifest_sha256","historical_journal_sha256","historical_approval",
            "identity_sha256","current_maintenance_sha256","target_group_sha256","udev_inventory_sha256","normalized_udev_sha256");
        string hash=PrimaryMailboxDeliveryClient.Read(root,"target_review_sha256");
        Need(root.GetProperty("schema").GetInt32()==1 && e.GetProperty("schema").GetInt32()==1 &&
            PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
            PrimaryMailboxDeliveryClient.Read(root,"state")=="candidate_interrupted_new_boot_target_reviewed" &&
            Read("observation_sha256")==observed.ObservationSha && Read("manifest_sha256")==expected.ManifestSha &&
            Read("current_boot")==observed.CurrentBoot && PrimaryMailboxOfflineClient.IsSha(hash) &&
            Sha(Encoding.UTF8.GetBytes(e.GetRawText()))==hash &&
            e.GetProperty("observed_installed").GetInt32()==observed.ObservedInstalled);
        foreach(var pair in new (string New,string Old)[]{
            ("historical_journal_sha256","journal_sha256"),("historical_approval","approval"),
            ("current_maintenance_sha256","maintenance_sha256"),("identity_sha256","identity_sha256"),
            ("current_device","current_device"),("current_device_stage","current_device_stage"),
            ("udev_inventory_sha256","udev_inventory_sha256"),("activation_invocation","activation_invocation"),
            ("observations","observations"),("observed_installed","observed_installed")})
            Need(e.GetProperty(pair.New).GetRawText()==old.GetProperty(pair.Old).GetRawText());
        var target=e.GetProperty("target_device");var current=e.GetProperty("current_device");
        InterruptedDevice(target,observed.CurrentBoot);
        foreach(var property in target.EnumerateObject())
            Need(property.Value.GetRawText()==(property.Name is "gid" or "mode"?
                old.GetProperty("historical_device"):current).GetProperty(property.Name).GetRawText());
        var order=e.GetProperty("reviewed_reverse_order");
        Need(order.ValueKind==JsonValueKind.Array &&
            order.EnumerateArray().Select(x=>x.GetString()).SequenceEqual(PlanStages.Take(observed.ObservedInstalled).Reverse()));
        string report=observed.Report+Environment.NewLine+Environment.NewLine+string.Join(Environment.NewLine,new[]{
            "Independent TPM target review — read-only","Target review SHA-256: "+hash,
            "Target GID: "+target.GetProperty("gid").GetUInt32(),
            "Target mode: 0"+Convert.ToString(target.GetProperty("mode").GetInt32(),8),
            "Proposed reverse order: "+string.Join(", ",PlanStages.Take(observed.ObservedInstalled).Reverse()),
            "No recovery journal created. Separate Prepare and Execute approvals are required.",
            "Future boot DAC, rule semantics, physical TPM and mail delivery are not verified."});
        return new(observed,hash,e.GetRawText(),report);
    }


    internal const string InterruptedPreparePhrase="PREPARE_REVIEWED_INTERRUPTED_NEW_BOOT_RECOVERY";
    internal const string InterruptedExecutePhrase="EXECUTE_REVIEWED_INTERRUPTED_NEW_BOOT_RECOVERY";
    internal const string InterruptedExclusion="EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS";
    private const string InterruptedDirectoryPrefix="linuxmailrelay365-primary-tpm-broker-recovery-interrupted-recovery-";

    private static void ValidateInterruptedTarget(PrimaryTpmBrokerInterruptedTarget target,string manifest)
    {
        var observed=target.Observation;
        Need(observed.Contiguous && observed.Manifest==manifest &&
             observed.ObservedInstalled>=0 && observed.ObservedInstalled<=PlanStages.Length &&
             InterruptedBoot(observed.CurrentBoot) &&
             new[]{manifest,observed.ObservationSha,target.TargetSha}.All(PrimaryMailboxOfflineClient.IsSha) &&
             Sha(Encoding.UTF8.GetBytes(observed.EvidenceJson))==observed.ObservationSha &&
             Sha(Encoding.UTF8.GetBytes(target.EvidenceJson))==target.TargetSha);
    }

    private static PrimaryTpmBrokerPackageCheck InterruptedCommand(string nonce,string manifest,string args)
    {
        var verified=Build(nonce);
        Need(verified.ManifestSha==manifest);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        return verified with {Script=verified.Script.Replace(anchor,args+anchor,StringComparison.Ordinal)};
    }

    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedPrepare(string nonce,PrimaryTpmBrokerInterruptedTarget target)
    {
        ValidateInterruptedTarget(target,target.Observation.Manifest);
        return InterruptedCommand(nonce,target.Observation.Manifest,
            " --prepare-interrupted-new-boot-recovery --interrupted-review-sha="+target.Observation.ObservationSha+
            " --interrupted-target-review-sha="+target.TargetSha+" --confirm="+InterruptedPreparePhrase+
            " --retirement-exclusion="+InterruptedExclusion);
    }

    internal static PrimaryTpmBrokerInterruptedPrepared ParseInterruptedPrepare(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected,PrimaryTpmBrokerInterruptedTarget target)
    {
        ValidateInterruptedTarget(target,expected.ManifestSha);
        using var observation=PrimaryMailboxDeliveryClient.Document(target.Observation.EvidenceJson);
        var old=observation.RootElement;
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string[] hashes=["manifest_sha256","observation_sha256","target_review_sha256","original_journal_sha256",
            "proposal_sha256","recovery_journal_sha256","plan_sha256","identity_sha256"];
        string[] trueFlags=["original_journal_unchanged","recovery_journal_written"];
        string[] falseFlags=["changes_applied","rollback_supported","resume_supported",
            "kernel_exclusion_proven","automatic_retry","production_ready"];
        PrimaryMailboxDeliveryClient.Exact(root,["schema","nonce","state","recovery_directory","completed",
            "current_boot",..hashes,..trueFlags,..falseFlags]);
        InterruptedHashes(root,hashes);InterruptedFlags(root,trueFlags,falseFlags);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        Need(root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxOfflineClient.IsSha(nonce) &&
             Read("nonce")==nonce && Read("state")=="candidate_interrupted_new_boot_recovery_prepared" &&
             Read("manifest_sha256")==expected.ManifestSha && Read("observation_sha256")==target.Observation.ObservationSha &&
             Read("target_review_sha256")==target.TargetSha && Read("current_boot")==target.Observation.CurrentBoot &&
             Read("original_journal_sha256")==PrimaryMailboxDeliveryClient.Read(old,"journal_sha256") &&
             Read("identity_sha256")==PrimaryMailboxDeliveryClient.Read(old,"identity_sha256") &&
             Read("recovery_directory")==InterruptedDirectoryPrefix+PrimaryMailboxDeliveryClient.Read(old,"transaction_id") &&
             root.GetProperty("completed").GetInt32()==target.Observation.ObservedInstalled &&
             new[]{Read("proposal_sha256"),Read("recovery_journal_sha256"),Read("plan_sha256"),
                 Read("original_journal_sha256")}.Distinct(StringComparer.Ordinal).Count()==4);
        string report=target.Report+Environment.NewLine+Environment.NewLine+string.Join(Environment.NewLine,new[]{
            "Independent recovery journal created; no native rollback performed.",
            "Proposal SHA-256: "+Read("proposal_sha256"),"Recovery journal SHA-256: "+Read("recovery_journal_sha256"),
            "Reverse plan SHA-256: "+Read("plan_sha256"),"Fresh review of the saved cursor is required."});
        return new(target,Read("recovery_directory"),Read("proposal_sha256"),Read("recovery_journal_sha256"),
            Read("plan_sha256"),null,report);
    }

    private static void ValidateInterruptedPrepared(PrimaryTpmBrokerInterruptedPrepared saved,bool execute)
    {
        ValidateInterruptedTarget(saved.Target,saved.Target.Observation.Manifest);
        using var observation=PrimaryMailboxDeliveryClient.Document(saved.Target.Observation.EvidenceJson);
        var old=observation.RootElement;
        Need(saved.Directory==InterruptedDirectoryPrefix+PrimaryMailboxDeliveryClient.Read(old,"transaction_id") &&
             new[]{saved.ProposalSha,saved.JournalSha,saved.PlanSha}.All(PrimaryMailboxOfflineClient.IsSha) &&
             new[]{saved.ProposalSha,saved.JournalSha,saved.PlanSha,
                 PrimaryMailboxDeliveryClient.Read(old,"journal_sha256")}.Distinct(StringComparer.Ordinal).Count()==4 &&
             (execute?saved.ReviewSha is { } review && PrimaryMailboxOfflineClient.IsSha(review):
                 saved.ReviewSha is null || PrimaryMailboxOfflineClient.IsSha(saved.ReviewSha)));
    }


    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedDiscovery(string nonce,PrimaryTpmBrokerInterruptedTarget target)
    {
        ValidateInterruptedTarget(target,target.Observation.Manifest);
        return InterruptedCommand(nonce,target.Observation.Manifest," --discover-interrupted-recovery");
    }

    // Null is returned only for an exact, verified absence receipt. Any
    // malformed, conflicting or progressed sibling is an error, never absence.
    internal static PrimaryTpmBrokerInterruptedPrepared? ParseInterruptedDiscovery(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected,PrimaryTpmBrokerInterruptedTarget target)
    {
        ValidateInterruptedTarget(target,expected.ManifestSha);
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string state=PrimaryMailboxDeliveryClient.Read(root,"state");
        if(state=="candidate_interrupted_recovery_absent")
        {
            string[] flags=["journal_written","changes_applied","rollback_supported","automatic_retry","production_ready"];
            PrimaryMailboxDeliveryClient.Exact(root,["schema","nonce","state","manifest_sha256",
                "original_journal_sha256",..flags]);
            InterruptedFlags(root,[],flags);
            InterruptedHashes(root,"manifest_sha256","original_journal_sha256");
            using var observation=PrimaryMailboxDeliveryClient.Document(target.Observation.EvidenceJson);
            Need(root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxOfflineClient.IsSha(nonce) &&
                 PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
                 PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha &&
                 PrimaryMailboxDeliveryClient.Read(root,"original_journal_sha256")==
                    PrimaryMailboxDeliveryClient.Read(observation.RootElement,"journal_sha256"));
            return null;
        }
        Need(state=="candidate_interrupted_new_boot_recovery_reviewed");
        var e=root.GetProperty("evidence");
        var found=new PrimaryTpmBrokerInterruptedPrepared(target,
            PrimaryMailboxDeliveryClient.Read(e,"recovery_directory"),
            PrimaryMailboxDeliveryClient.Read(e,"proposal_sha256"),
            PrimaryMailboxDeliveryClient.Read(e,"recovery_journal_sha256"),
            PrimaryMailboxDeliveryClient.Read(e,"plan_sha256"),null,"");
        // Same strict validation as reviewing a journal from this session.
        var verified=ParseInterruptedPreparedReview(raw,nonce,expected,found);
        return verified with {Report="Existing recovery journal found. No new journal was created."+
            Environment.NewLine+Environment.NewLine+verified.Report};
    }

    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedPreparedReview(string nonce,PrimaryTpmBrokerInterruptedPrepared saved)
    {
        ValidateInterruptedPrepared(saved,false);
        return InterruptedCommand(nonce,saved.Target.Observation.Manifest,
            " --review-prepared-interrupted-recovery --interrupted-proposal-sha="+saved.ProposalSha+
            " --interrupted-journal-sha="+saved.JournalSha);
    }

    internal static PrimaryTpmBrokerInterruptedPrepared ParseInterruptedPreparedReview(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected,PrimaryTpmBrokerInterruptedPrepared saved)
    {
        ValidateInterruptedPrepared(saved,false);
        ValidateInterruptedTarget(saved.Target,expected.ManifestSha);
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string[] trueFlags=["initial_cursor_verified","original_journal_unchanged"];
        string[] falseFlags=["journal_written","changes_applied","rollback_supported","resume_supported",
            "kernel_exclusion_proven","automatic_retry","production_ready"];
        PrimaryMailboxDeliveryClient.Exact(root,["schema","nonce","state","evidence","review_sha256",..trueFlags,..falseFlags]);
        InterruptedFlags(root,trueFlags,falseFlags);
        var e=root.GetProperty("evidence");
        string[] hashes=["manifest_sha256","original_journal_sha256","proposal_sha256","proposal_file_sha256",
            "recovery_journal_sha256","plan_sha256","observation_sha256","target_review_sha256","identity_sha256","maintenance_sha256"];
        PrimaryMailboxDeliveryClient.Exact(e,["schema","recovery_directory","current_boot","completed","rollback_order",..hashes]);
        InterruptedHashes(e,hashes);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(e,key);
        string review=PrimaryMailboxDeliveryClient.Read(root,"review_sha256");
        using var target=PrimaryMailboxDeliveryClient.Document(saved.Target.EvidenceJson);
        var approved=target.RootElement;
        Need(root.GetProperty("schema").GetInt32()==1 && e.GetProperty("schema").GetInt32()==1 &&
             PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
             PrimaryMailboxDeliveryClient.Read(root,"state")=="candidate_interrupted_new_boot_recovery_reviewed" &&
             PrimaryMailboxOfflineClient.IsSha(review) && Sha(Encoding.UTF8.GetBytes(e.GetRawText()))==review &&
             (saved.ReviewSha is null || saved.ReviewSha==review) &&
             Read("manifest_sha256")==expected.ManifestSha && Read("recovery_directory")==saved.Directory &&
             Read("proposal_sha256")==saved.ProposalSha && Read("recovery_journal_sha256")==saved.JournalSha &&
             Read("plan_sha256")==saved.PlanSha && Read("observation_sha256")==saved.Target.Observation.ObservationSha &&
             Read("target_review_sha256")==saved.Target.TargetSha && Read("current_boot")==saved.Target.Observation.CurrentBoot &&
             e.GetProperty("completed").GetInt32()==saved.Target.Observation.ObservedInstalled &&
             e.GetProperty("rollback_order").GetRawText()==approved.GetProperty("reviewed_reverse_order").GetRawText());
        foreach(var pair in new (string New,string Old)[]{
            ("original_journal_sha256","historical_journal_sha256"),("identity_sha256","identity_sha256"),
            ("maintenance_sha256","current_maintenance_sha256")})
            Need(Read(pair.New)==PrimaryMailboxDeliveryClient.Read(approved,pair.Old));
        return saved with {ReviewSha=review,Report=saved.Target.Report+Environment.NewLine+Environment.NewLine+
            "Prepared journal independently verified (untouched)."+Environment.NewLine+
            "Proposal SHA-256: "+saved.ProposalSha+Environment.NewLine+"Recovery journal SHA-256: "+saved.JournalSha+
            Environment.NewLine+"Prepared review SHA-256: "+review+Environment.NewLine+
            "No rollback performed. A separate explicit execution confirmation is required."};
    }

    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedExecute(string nonce,PrimaryTpmBrokerInterruptedPrepared saved)
    {
        ValidateInterruptedPrepared(saved,true);
        return InterruptedCommand(nonce,saved.Target.Observation.Manifest,
            " --execute-prepared-interrupted-recovery --interrupted-proposal-sha="+saved.ProposalSha+
            " --interrupted-journal-sha="+saved.JournalSha+" --interrupted-prepared-review-sha="+saved.ReviewSha+
            " --confirm="+InterruptedExecutePhrase+" --maintenance-confirmation="+PrimaryTpmBrokerManagedRequest.MaintenancePhrase+
            " --retirement-exclusion="+InterruptedExclusion);
    }

    internal static string ParseInterruptedExecute(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        PrimaryTpmBrokerInterruptedPrepared saved)
    {
        ValidateInterruptedPrepared(saved,true);
        ValidateInterruptedTarget(saved.Target,expected.ManifestSha);
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","state","execution",
            "journal_written","changes_applied","production_ready");
        InterruptedFlags(root,["journal_written"],["production_ready"]);
        Need(root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxOfflineClient.IsSha(nonce) &&
             PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
             PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha &&
             PrimaryMailboxDeliveryClient.Read(root,"state")=="candidate_interrupted_new_boot_recovery_executed" &&
             root.GetProperty("changes_applied").ValueKind==(saved.Target.Observation.ObservedInstalled>0?
                 JsonValueKind.True:JsonValueKind.False));
        var e=root.GetProperty("execution");
        string[] falseFlags=["resume_supported","automatic_retry","production_ready","future_device_dac_verified",
            "physical_tpm_verified","cloud_delivery_verified"];
        PrimaryMailboxDeliveryClient.Exact(e,["state","review_sha256","proposal_sha256","initial_journal_sha256",
            "journal_sha256","restored_order","original_journal_unchanged",..falseFlags]);
        InterruptedFlags(e,["original_journal_unchanged"],falseFlags);
        InterruptedHashes(e,"review_sha256","proposal_sha256","initial_journal_sha256","journal_sha256");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(e,key);
        string journal=Read("journal_sha256");
        var order=e.GetProperty("restored_order");
        Need(Read("state")=="interrupted_rollback_verified_current_boot" && Read("review_sha256")==saved.ReviewSha &&
             Read("proposal_sha256")==saved.ProposalSha && Read("initial_journal_sha256")==saved.JournalSha &&
             journal!=saved.JournalSha && order.ValueKind==JsonValueKind.Array &&
             order.EnumerateArray().Select(x=>x.GetString()).SequenceEqual(PlanStages.Take(saved.Target.Observation.ObservedInstalled).Reverse()));
        return journal;
    }


    internal const string InterruptedResumePhrase="RESUME_REVIEWED_INTERRUPTED_RECOVERY_SAME_BOOT";

    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedProgressReview(string nonce)
    {
        var verified=Build(nonce);
        return InterruptedCommand(nonce,verified.ManifestSha," --review-interrupted-recovery-progress");
    }

    private static PrimaryTpmBrokerInterruptedProgress ReadInterruptedProgressEvidence(JsonElement e,string manifest,
        string review,bool canResume)
    {
        string[] hashes=["manifest_sha256","original_journal_sha256","proposal_sha256","proposal_file_sha256",
            "recovery_journal_sha256","initial_recovery_journal_sha256","plan_sha256","observation_sha256",
            "target_review_sha256","identity_sha256","maintenance_sha256"];
        PrimaryMailboxDeliveryClient.Exact(e,["schema","recovery_directory","current_boot","completed","rollback_order",
            "phase","revision","pending","pending_position","observations","remaining_mutations",..hashes]);
        InterruptedHashes(e,hashes);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(e,key);
        string boot=Read("current_boot"),phase=Read("phase"),directory=Read("recovery_directory");
        string journal=Read("recovery_journal_sha256"),initial=Read("initial_recovery_journal_sha256");
        int count=e.GetProperty("completed").GetInt32(),revision=e.GetProperty("revision").GetInt32();
        var order=e.GetProperty("rollback_order");
        Need(order.ValueKind==JsonValueKind.Array && order.GetArrayLength()<=PlanStages.Length);
        int start=order.GetArrayLength();
        Need(order.EnumerateArray().Select(x=>x.GetString()).SequenceEqual(PlanStages.Take(start).Reverse()) &&
             e.GetProperty("schema").GetInt32()==1 && Read("manifest_sha256")==manifest &&
             PrimaryMailboxOfflineClient.IsSha(review) && Sha(Encoding.UTF8.GetBytes(e.GetRawText()))==review &&
             InterruptedBoot(boot) && phase is "rollback" or "rolled_back" && canResume==(phase=="rollback") &&
             directory.StartsWith(InterruptedDirectoryPrefix,StringComparison.Ordinal) &&
             System.Text.RegularExpressions.Regex.IsMatch(directory[InterruptedDirectoryPrefix.Length..],@"\A[a-f0-9]{32}\z") &&
             journal!=initial && count>=0 && count<=start && revision>0);
        var pending=e.GetProperty("pending");
        var positions=InterruptedPositions(e.GetProperty("observations"));
        int pendingIndex=-1;
        if(pending.ValueKind==JsonValueKind.Null)
            Need(e.GetProperty("pending_position").ValueKind==JsonValueKind.Null);
        else
        {
            PrimaryMailboxDeliveryClient.Exact(pending,"name","direction");
            Need(phase=="rollback" && count>0 && PrimaryMailboxDeliveryClient.Read(pending,"direction")=="rollback");
            pendingIndex=count-1;
            Need(PrimaryMailboxDeliveryClient.Read(pending,"name")==PlanStages[pendingIndex] &&
                 Read("pending_position")==positions[pendingIndex]);
        }
        Need((phase!="rolled_back" || (count==0 && pendingIndex<0)) &&
             revision==2*(start-count)+(pendingIndex<0?0:1)+(phase=="rolled_back"?1:0));
        for(int i=0;i<positions.Length;i++)
            if(i!=pendingIndex)Need(positions[i]==(i<count?"after":"before"));
        string[] remaining=PlanStages.Where((_,i)=>positions[i]=="after").Reverse().ToArray();
        var remainingValue=e.GetProperty("remaining_mutations");
        Need(remainingValue.ValueKind==JsonValueKind.Array &&
             remainingValue.EnumerateArray().Select(x=>x.GetString()).SequenceEqual(remaining));
        string pendingText=pendingIndex<0?"none":PlanStages[pendingIndex]+" ("+positions[pendingIndex]+")";
        string report=string.Join(Environment.NewLine,new[]{
            phase=="rolled_back"?"Completed interrupted recovery independently verified.":
                "Interrupted recovery progress independently reviewed; no changes requested.",
            "Current boot: "+boot,"Journal revision: "+revision,"Journal SHA-256: "+journal,
            "Progress review SHA-256: "+review,"Initial stages: "+start,"Recorded remaining: "+count,
            "Pending: "+pendingText,"Actual remaining reverse operations: "+(remaining.Length==0?"none":string.Join(", ",remaining)),
            "Observed stages: "+string.Join(", ",PlanStages.Zip(positions,(name,position)=>name+"="+position)),
            canResume?"Separate explicit Resume approval required; already restored stages are not repeated.":
                "Terminal journal; no Resume is available.",
            "No physical TPM or cloud delivery acceptance. Further boot or unknown stage requires investigation."});
        return new(manifest,Read("proposal_sha256"),journal,review,e.GetRawText(),boot,phase,revision,remaining,report);
    }

    internal static PrimaryTpmBrokerInterruptedProgress ParseInterruptedProgressReview(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string[] flags=["journal_written","changes_applied","automatic_retry","production_ready",
            "physical_tpm_verified","cloud_delivery_verified"];
        PrimaryMailboxDeliveryClient.Exact(root,["schema","nonce","state","evidence","review_sha256","resume_supported",..flags]);
        InterruptedFlags(root,[],flags);
        Need(root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxOfflineClient.IsSha(nonce) &&
             PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
             PrimaryMailboxDeliveryClient.Read(root,"state")=="interrupted_recovery_progress_reviewed");
        var supported=root.GetProperty("resume_supported");
        Need(supported.ValueKind is JsonValueKind.True or JsonValueKind.False);
        return ReadInterruptedProgressEvidence(root.GetProperty("evidence"),expected.ManifestSha,
            PrimaryMailboxDeliveryClient.Read(root,"review_sha256"),supported.GetBoolean());
    }

    private static void ValidateInterruptedProgress(PrimaryTpmBrokerInterruptedProgress reviewed)
    {
        Need(new[]{reviewed.Manifest,reviewed.ProposalSha,reviewed.JournalSha,reviewed.ReviewSha}
            .All(PrimaryMailboxOfflineClient.IsSha));
        using var doc=PrimaryMailboxDeliveryClient.Document(reviewed.EvidenceJson);
        Need(ReadInterruptedProgressEvidence(doc.RootElement,reviewed.Manifest,reviewed.ReviewSha,reviewed.CanResume)
            .SameReview(reviewed));
    }

    internal static PrimaryTpmBrokerPackageCheck BuildInterruptedResume(string nonce,PrimaryTpmBrokerInterruptedProgress reviewed)
    {
        ValidateInterruptedProgress(reviewed);
        Need(reviewed.CanResume);
        return InterruptedCommand(nonce,reviewed.Manifest," --resume-interrupted-recovery --interrupted-proposal-sha="+reviewed.ProposalSha+
            " --interrupted-journal-sha="+reviewed.JournalSha+" --interrupted-progress-review-sha="+reviewed.ReviewSha+
            " --confirm="+InterruptedResumePhrase+" --maintenance-confirmation="+PrimaryTpmBrokerManagedRequest.MaintenancePhrase+
            " --retirement-exclusion="+InterruptedExclusion);
    }

    internal static string ParseInterruptedResume(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        PrimaryTpmBrokerInterruptedProgress reviewed)
    {
        ValidateInterruptedProgress(reviewed);
        Need(reviewed.CanResume && reviewed.Manifest==expected.ManifestSha);
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256","state","execution",
            "journal_written","changes_applied","production_ready");
        InterruptedFlags(root,["journal_written"],["production_ready"]);
        Need(root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxOfflineClient.IsSha(nonce) &&
             PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
             PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha &&
             PrimaryMailboxDeliveryClient.Read(root,"state")=="candidate_interrupted_recovery_resumed" &&
             root.GetProperty("changes_applied").ValueKind==(reviewed.Remaining.Length>0?JsonValueKind.True:JsonValueKind.False));
        var e=root.GetProperty("execution");
        string[] falseFlags=["automatic_retry","production_ready","future_device_dac_verified",
            "physical_tpm_verified","cloud_delivery_verified"];
        PrimaryMailboxDeliveryClient.Exact(e,["state","review_sha256","proposal_sha256","previous_journal_sha256",
            "journal_sha256","restored_order","original_journal_unchanged",..falseFlags]);
        InterruptedFlags(e,["original_journal_unchanged"],falseFlags);
        InterruptedHashes(e,"review_sha256","proposal_sha256","previous_journal_sha256","journal_sha256");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(e,key);
        var order=e.GetProperty("restored_order");
        Need(Read("state")=="interrupted_recovery_resumed_verified_current_boot" && Read("review_sha256")==reviewed.ReviewSha &&
             Read("proposal_sha256")==reviewed.ProposalSha && Read("previous_journal_sha256")==reviewed.JournalSha &&
             Read("journal_sha256")!=reviewed.JournalSha && order.ValueKind==JsonValueKind.Array &&
             order.EnumerateArray().Select(x=>x.GetString()).SequenceEqual(reviewed.Remaining));
        return Read("journal_sha256");
    }

    internal static PrimaryTpmBrokerPackageCheck BuildRebootReview(string nonce,bool prepared=false)
    {
        var verified=Build(nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        return verified with {Script=verified.Script.Replace(anchor,
            (prepared?" --review-prepared-recovery":" --review-reboot-candidate")+anchor,StringComparison.Ordinal)};
    }

    internal static string DescribeRebootReview(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected) =>
        ParseRebootReview(raw,nonce,expected).Report;

    internal static PrimaryTpmBrokerRebootPlan ParseRebootReview(string raw,string nonce,
        PrimaryTpmBrokerPackageCheck expected,bool prepared=false)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string field=prepared?"recovery_prepared_review":"reboot_review";
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256",field);
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        var value=root.GetProperty(field);
        string[] hashes=["maintenance","install_approval","install_journal","target_review","proposal",
            "reverse_plan","current_device","target_device"];
        string[] falseFlags=["journal_written","changes_applied","rollback_supported","future_device_dac_verified",
            "udev_rule_semantics_verified","kernel_exclusion_proven","production_ready"];
        PrimaryMailboxDeliveryClient.Exact(value,["version","nonce","state","previous_boot","current_boot",
            "current_gid","current_mode","target_gid","target_mode","rollback_order","operator_exclusion_required",
            ..hashes,..falseFlags,..(prepared?new[]{"recovery_journal","completed","original_journal_unchanged"}:Array.Empty<string>())]);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(value,key);
        string previous=Read("previous_boot"),current=Read("current_boot");
        bool Boot(string boot)=>Guid.TryParseExact(boot,"D",out var id) && id.ToString("D")==boot;
        uint gid=value.GetProperty("current_gid").GetUInt32(),targetGid=value.GetProperty("target_gid").GetUInt32();
        int mode=value.GetProperty("current_mode").GetInt32(),targetMode=value.GetProperty("target_mode").GetInt32();
        Need(value.GetProperty("version").GetInt32()==1 && Read("nonce")==nonce &&
            Read("state")==(prepared?"recovery_prepared_verified":"new_boot_rollback_reviewed") && hashes.All(k=>PrimaryMailboxOfflineClient.IsSha(Read(k))) &&
            new[]{Read("install_approval"),Read("proposal"),Read("reverse_plan")}.Distinct(StringComparer.Ordinal).Count()==3 &&
            Read("current_device")!=Read("target_device") && Boot(previous) && Boot(current) && previous!=current &&
            gid is >=201 and <=999 && targetGid<uint.MaxValue && gid!=targetGid && mode==432 &&
            targetMode is 384 or 432 && value.GetProperty("operator_exclusion_required").ValueKind==JsonValueKind.True);
        foreach(string flag in falseFlags)Need(value.GetProperty(flag).ValueKind==JsonValueKind.False);
        var order=value.GetProperty("rollback_order");
        Need(order.ValueKind==JsonValueKind.Array && order.GetArrayLength()==PlanStages.Length &&
            order.EnumerateArray().Select(x=>x.GetString()).SequenceEqual(PlanStages.Reverse()));
        string? recoveryJournal=prepared?Read("recovery_journal"):null;
        if(prepared)Need(PrimaryMailboxOfflineClient.IsSha(recoveryJournal!) &&
            recoveryJournal!=Read("install_journal") && value.GetProperty("completed").GetInt32()==PlanStages.Length &&
            value.GetProperty("original_journal_unchanged").ValueKind==JsonValueKind.True);
        string report=string.Join(Environment.NewLine,new[]{
            prepared?"Prepared reboot recovery (read-only).":"New-boot rollback review (read-only).",
            "Previous boot: "+previous,"Current boot: "+current,
            "Original install SHA-256: "+Read("install_approval"),"Original journal SHA-256: "+Read("install_journal"),
            "Current maintenance SHA-256: "+Read("maintenance"),"Target review SHA-256: "+Read("target_review"),
            "New proposal SHA-256: "+Read("proposal"),"New reverse plan SHA-256: "+Read("reverse_plan"),
            "Current TPM node SHA-256: "+Read("current_device"),"Proposed node SHA-256: "+Read("target_device"),
            "TPM resource manager: GID "+gid+" -> "+targetGid+"; mode 0"+Convert.ToString(mode,8)+
                " -> 0"+Convert.ToString(targetMode,8),
            "Reverse order: "+string.Join(", ",PlanStages.Reverse()),
            "Future boot DAC and udev semantics are not proven. No journal or service changes.",
            prepared?"Prepared recovery journal SHA-256: "+recoveryJournal:"Recovery journal not yet prepared.",
            "This review is not execution authorization. Separate confirmation and administrator exclusion are required."});
        return new PrimaryTpmBrokerRebootPlan(Read("maintenance"),Read("install_approval"),Read("install_journal"),
            Read("target_review"),Read("proposal"),Read("reverse_plan"),previous,current,
            Read("current_device"),Read("target_device"),gid,mode,targetGid,targetMode,recoveryJournal,report);
    }

    internal const string RecoveryPreparePhrase="PREPARE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK";
    internal const string RecoveryExecutePhrase="EXECUTE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK";

    internal static PrimaryTpmBrokerPackageCheck BuildRecovery(string nonce,PrimaryTpmBrokerRebootPlan plan,bool execute)
    {
        Need(new[]{nonce,plan.Maintenance,plan.InstallApproval,plan.InstallJournal,plan.TargetReview,
            plan.Proposal,plan.ReversePlan}.All(PrimaryMailboxOfflineClient.IsSha) &&
            plan.Proposal!=plan.InstallApproval && (execute?
                plan.RecoveryJournal is { } journal && PrimaryMailboxOfflineClient.IsSha(journal) &&
                journal!=plan.InstallJournal:plan.RecoveryJournal is null));
        var verified=Build(nonce);
        string anchor=" <<'"+Boundary+"'";
        Need(verified.Script.Contains(anchor,StringComparison.Ordinal));
        string args=(execute?" --execute-reboot-candidate":" --prepare-reboot-candidate")+
            " --maintenance-sha="+plan.Maintenance+" --approval-sha="+plan.InstallApproval+
            " --journal-sha="+plan.InstallJournal+" --target-sha="+plan.TargetReview+" --proposal-sha="+plan.Proposal+
            (execute?" --initial-recovery-sha="+plan.RecoveryJournal:"")+
            " --confirm="+(execute?RecoveryExecutePhrase:RecoveryPreparePhrase)+
            " --maintenance-confirmation="+PrimaryTpmBrokerManagedRequest.MaintenancePhrase;
        return verified with {Script=verified.Script.Replace(anchor,args+anchor,StringComparison.Ordinal)};
    }

    internal static string ParseRecovery(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected,
        PrimaryTpmBrokerRebootPlan plan,bool execute)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        string field=execute?"recovery_execute":"recovery_prepare";
        PrimaryMailboxDeliveryClient.Exact(root,"schema","nonce","manifest_sha256",field);
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) && PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            root.GetProperty("schema").GetInt32()==1 && PrimaryMailboxDeliveryClient.Read(root,"nonce")==nonce &&
            PrimaryMailboxDeliveryClient.Read(root,"manifest_sha256")==expected.ManifestSha);
        var value=root.GetProperty(field);
        string[] extra=execute?["initial_recovery_journal","cloud_delivery_verified","physical_tpm_verified"]:["rollback_supported"];
        PrimaryMailboxDeliveryClient.Exact(value,["version","nonce","state","maintenance","install_approval",
            "install_journal","target_review","proposal","reverse_plan","current_boot","recovery_journal",
            "completed","original_journal_unchanged","journal_written","changes_applied","future_device_dac_verified",
            "kernel_exclusion_proven","production_ready","automatic_retry",..extra]);
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(value,key);
        string journal=Read("recovery_journal");
        Need(value.GetProperty("version").GetInt32()==1 && Read("nonce")==nonce &&
            Read("state")==(execute?"recovery_rolled_back":"recovery_prepared") &&
            Read("maintenance")==plan.Maintenance && Read("install_approval")==plan.InstallApproval &&
            Read("install_journal")==plan.InstallJournal && Read("target_review")==plan.TargetReview &&
            Read("proposal")==plan.Proposal && Read("reverse_plan")==plan.ReversePlan && Read("current_boot")==plan.CurrentBoot &&
            PrimaryMailboxOfflineClient.IsSha(journal) && journal!=plan.InstallJournal &&
            value.GetProperty("completed").GetInt32()==(execute?0:PlanStages.Length) &&
            value.GetProperty("original_journal_unchanged").ValueKind==JsonValueKind.True &&
            value.GetProperty("journal_written").ValueKind==JsonValueKind.True &&
            value.GetProperty("changes_applied").ValueKind==(execute?JsonValueKind.True:JsonValueKind.False));
        foreach(string flag in new[]{"future_device_dac_verified","kernel_exclusion_proven","production_ready","automatic_retry"})
            Need(value.GetProperty(flag).ValueKind==JsonValueKind.False);
        if(execute)Need(plan.RecoveryJournal is { } initial && PrimaryMailboxOfflineClient.IsSha(initial) &&
            Read("initial_recovery_journal")==initial && journal!=initial &&
            value.GetProperty("cloud_delivery_verified").ValueKind==JsonValueKind.False &&
            value.GetProperty("physical_tpm_verified").ValueKind==JsonValueKind.False);
        else Need(plan.RecoveryJournal is null && value.GetProperty("rollback_supported").ValueKind==JsonValueKind.False);
        return journal;
    }

    internal static string DescribeStage(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","state","manifest_sha256","files","nonce",
            "package_files_written","services_changed","installer_executed","publisher_verified","production_ready");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        string state=Read("state");
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) &&
            PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
            root.GetProperty("schema").GetInt32()==1 &&
            Read("nonce")==nonce && Read("manifest_sha256")==expected.ManifestSha &&
            root.GetProperty("files").GetInt32()==expected.Files && expected.Files==Assets.Length &&
            (state is "candidate_package_staged" or "candidate_package_already_present") &&
            root.GetProperty("package_files_written").ValueKind==
                (state=="candidate_package_staged"?JsonValueKind.True:JsonValueKind.False));
        foreach(string name in new[]{"services_changed","installer_executed","publisher_verified","production_ready"})
            Need(root.GetProperty(name).ValueKind==JsonValueKind.False);
        return state;
    }

    internal static string Describe(string raw,string nonce,PrimaryTpmBrokerPackageCheck expected)
    {
        using var doc=PrimaryMailboxDeliveryClient.Document(raw);
        var root=doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root,"schema","state","manifest_sha256","files",
            "production_ready","publisher_verified","changes_applied","nonce");
        string Read(string key)=>PrimaryMailboxDeliveryClient.Read(root,key);
        Need(PrimaryMailboxOfflineClient.IsSha(nonce) &&
             PrimaryMailboxOfflineClient.IsSha(expected.ManifestSha) &&
             root.GetProperty("schema").GetInt32()==1 &&
             Read("state")=="candidate_package_verified" &&
             Read("nonce")==nonce && Read("manifest_sha256")==expected.ManifestSha &&
             root.GetProperty("files").GetInt32()==expected.Files && expected.Files==Assets.Length);
        foreach(string name in new[]{"production_ready","publisher_verified","changes_applied"})
            Need(root.GetProperty(name).ValueKind==JsonValueKind.False);
        return "Candidate package matches this application build: "+expected.Files+" files.\n"+
            "Manifest SHA-256: "+expected.ManifestSha+"\n"+
            "Integrity only. Publisher signature and production readiness are not verified. No changes made.";
    }



    private static bool InterruptedProgressSelfTest()
    {
        string nonce=new('a',64),boot="22222222-2222-4222-8222-222222222222";
        var check=BuildInterruptedProgressReview(nonce);
        if(!check.Script.Contains(" --review-interrupted-recovery-progress <<'",StringComparison.Ordinal))return false;
        foreach(int initial in Enumerable.Range(0,PlanStages.Length+1))
        foreach(int count in Enumerable.Range(0,initial+1))
        foreach(string pendingPosition in new[]{"none","before","after"})
        foreach(bool terminal in new[]{false,true})
        {
            bool pending=pendingPosition!="none";
            if(pending && count==0 || terminal && (pending || count!=0))continue;
            int revision=2*(initial-count)+(pending?1:0)+(terminal?1:0);
            if(revision==0)continue;
            string[] positions=PlanStages.Select((_,index)=>pending && index==count-1?
                pendingPosition:index<count?"after":"before").ToArray();
            var rows=PlanStages.Select((name,index)=>new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["name"]=name,["position"]=positions[index],["fingerprint"]=new string(positions[index]=="after"?'b':'c',64)}).ToArray();
            string[] remaining=PlanStages.Where((_,index)=>positions[index]=="after").Reverse().ToArray();
            var evidence=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["manifest_sha256"]=check.ManifestSha,["original_journal_sha256"]=new string('1',64),
                ["proposal_sha256"]=new string('2',64),["proposal_file_sha256"]=new string('3',64),
                ["recovery_journal_sha256"]=new string('4',64),["initial_recovery_journal_sha256"]=new string('5',64),
                ["plan_sha256"]=new string('6',64),["observation_sha256"]=new string('7',64),
                ["target_review_sha256"]=new string('8',64),["identity_sha256"]=new string('9',64),
                ["maintenance_sha256"]=new string('a',64),["recovery_directory"]=InterruptedDirectoryPrefix+new string('b',32),
                ["current_boot"]=boot,["completed"]=count,["rollback_order"]=PlanStages.Take(initial).Reverse().ToArray(),
                ["phase"]=terminal?"rolled_back":"rollback",["revision"]=revision,
                ["pending"]=pending?new SortedDictionary<string,object?>(StringComparer.Ordinal){
                    ["name"]=PlanStages[count-1],["direction"]="rollback"}:null,
                ["pending_position"]=pending?pendingPosition:null,["observations"]=rows,["remaining_mutations"]=remaining};
            string Review(SortedDictionary<string,object?> e)=>JsonSerializer.Serialize(new{
                schema=1,nonce,state="interrupted_recovery_progress_reviewed",evidence=e,
                review_sha256=Sha(JsonSerializer.SerializeToUtf8Bytes(e)),resume_supported=!terminal,
                journal_written=false,changes_applied=false,automatic_retry=false,production_ready=false,
                physical_tpm_verified=false,cloud_delivery_verified=false});
            string raw=Review(evidence);
            var reviewed=ParseInterruptedProgressReview(raw,nonce,check);
            if(reviewed.CanResume==terminal || reviewed.Revision!=revision || !reviewed.Remaining.SequenceEqual(remaining))return false;
            foreach(var changed in new (string Key,object? Value)[]{
                ("revision",revision+1),("remaining_mutations",new[]{"foreign"}),
                ("initial_recovery_journal_sha256",reviewed.JournalSha),("current_boot","invalid")})
            {
                var bad=new SortedDictionary<string,object?>(evidence,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedProgressReview(Review(bad),nonce,check);return false;}catch(InvalidDataException){}
            }
            if(terminal)
            {
                try{BuildInterruptedResume(nonce,reviewed);return false;}catch(InvalidDataException){}
                continue;
            }
            var resume=BuildInterruptedResume(nonce,reviewed);
            if(!resume.Script.Contains(" --resume-interrupted-recovery --interrupted-proposal-sha="+reviewed.ProposalSha+
                " --interrupted-journal-sha="+reviewed.JournalSha+" --interrupted-progress-review-sha="+reviewed.ReviewSha,StringComparison.Ordinal))
                return false;
            var execution=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["state"]="interrupted_recovery_resumed_verified_current_boot",["review_sha256"]=reviewed.ReviewSha,
                ["proposal_sha256"]=reviewed.ProposalSha,["previous_journal_sha256"]=reviewed.JournalSha,
                ["journal_sha256"]=new string('d',64),["restored_order"]=remaining,["original_journal_unchanged"]=true,
                ["automatic_retry"]=false,["production_ready"]=false,["future_device_dac_verified"]=false,
                ["physical_tpm_verified"]=false,["cloud_delivery_verified"]=false};
            string Receipt(SortedDictionary<string,object?> e)=>JsonSerializer.Serialize(new{
                schema=1,nonce,manifest_sha256=check.ManifestSha,state="candidate_interrupted_recovery_resumed",
                execution=e,journal_written=true,changes_applied=remaining.Length>0,production_ready=false});
            if(ParseInterruptedResume(Receipt(execution),nonce,resume,reviewed)!=new string('d',64))return false;
            foreach(var changed in new (string Key,object? Value)[]{
                ("review_sha256",new string('0',64)),("previous_journal_sha256",new string('0',64)),
                ("journal_sha256",reviewed.JournalSha),("restored_order",new[]{"foreign"}),("automatic_retry",true)})
            {
                var bad=new SortedDictionary<string,object?>(execution,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedResume(Receipt(bad),nonce,resume,reviewed);return false;}catch(InvalidDataException){}
            }
        }
        return true;
    }

    private static bool InterruptedReviewSelfTest()
    {
        string nonce=new('a',64), nextNonce=new('b',64);
        string before=new('c',64), after=new('d',64);
        string previous="11111111-1111-4111-8111-111111111111",
            current="22222222-2222-4222-8222-222222222222";
        var check=BuildInterruptedNewBootReview(nonce);
        if(!check.Script.Contains(" --review-interrupted-new-boot <<'",StringComparison.Ordinal))return false;
        for(int completed=0;completed<=PlanStages.Length;completed++)
        {
            var historical=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["boot"]=previous,["fsdev"]=1,["inode"]=2,["rdev"]=253,
                ["sysfs"]="/sys/devices/platform/tpm/tpmrm/tpmrm0",
                ["label"]="system_u:object_r:tpm_device_t:s0",["uid"]=0,["gid"]=816,["mode"]=384};
            var device=new SortedDictionary<string,object?>(historical,StringComparer.Ordinal){
                ["boot"]=current,["inode"]=3,["gid"]=completed>3?813:816,["mode"]=completed>3?432:384};
            var observations=PlanStages.Select((name,index)=>new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["name"]=name,["position"]=index<completed?"after":"before",
                ["fingerprint"]=index<completed?after:before}).ToArray();
            var stage=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["name"]="device",["before"]=before,["after"]=after};
            var evidence=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["manifest_sha256"]=check.ManifestSha,["journal_sha256"]=new string('1',64),
                ["approval"]=new string('2',64),["review_sha256"]=new string('3',64),
                ["identity_sha256"]=new string('4',64),["maintenance_sha256"]=new string('5',64),
                ["historical_maintenance_sha256"]=new string('6',64),["boot"]=current,["previous_boot"]=previous,
                ["transaction_id"]=new string('7',32),["phase"]="install",["revision"]=completed*2,
                ["completed"]=completed,["pending"]=null,["pending_position"]=null,["observations"]=observations,
                ["observed_installed"]=completed,["historical_device"]=historical,["current_device"]=device,
                ["device_position"]=completed>3?"after":"before",["device_cursor_matches"]=true,
                ["current_device_stage"]=stage,["udev_inventory_sha256"]=new string('8',64),
                ["activation_invocation"]=completed==7?new string('9',32):null,["target_dac_independently_verified"]=false};
            string Observation(SortedDictionary<string,object?> e)=>JsonSerializer.Serialize(new {
                schema=1,nonce,state="candidate_interrupted_new_boot_reviewed",evidence=e,
                review_sha256=Sha(JsonSerializer.SerializeToUtf8Bytes(e)),journal_written=false,
                changes_applied=false,rollback_supported=false,resume_supported=false,target_dac_verified=false,
                kernel_exclusion_proven=false,physical_tpm_verified=false,automatic_retry=false,production_ready=false});
            var raw=Observation(evidence);
            var observed=ParseInterruptedNewBootReview(raw,nonce,check);
            if(!observed.Contiguous || observed.ObservedInstalled!=completed)return false;
            var targetCheck=BuildInterruptedNewBootReview(nextNonce,observed.ObservationSha);
            if(!targetCheck.Script.Contains(" --review-interrupted-new-boot-target --interrupted-review-sha="+
                observed.ObservationSha+" <<'",StringComparison.Ordinal))return false;
            var targetDevice=new SortedDictionary<string,object?>(device,StringComparer.Ordinal){
                ["gid"]=historical["gid"],["mode"]=historical["mode"]};
            var target=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["manifest_sha256"]=check.ManifestSha,["observation_sha256"]=observed.ObservationSha,
                ["historical_journal_sha256"]=evidence["journal_sha256"],["historical_approval"]=evidence["approval"],
                ["identity_sha256"]=evidence["identity_sha256"],["current_boot"]=current,
                ["current_maintenance_sha256"]=evidence["maintenance_sha256"],["current_device"]=device,
                ["target_device"]=targetDevice,["current_device_stage"]=stage,["target_group_sha256"]=new string('a',64),
                ["udev_inventory_sha256"]=evidence["udev_inventory_sha256"],["normalized_udev_sha256"]=new string('b',64),
                ["activation_invocation"]=evidence["activation_invocation"],["observations"]=observations,
                ["observed_installed"]=completed,["reviewed_reverse_order"]=PlanStages.Take(completed).Reverse().ToArray()};
            string Target(SortedDictionary<string,object?> e)=>JsonSerializer.Serialize(new {
                schema=1,nonce=nextNonce,state="candidate_interrupted_new_boot_target_reviewed",evidence=e,
                target_review_sha256=Sha(JsonSerializer.SerializeToUtf8Bytes(e)),target_dac_reviewed=true,
                target_group_verified=true,udev_inventory_verified=true,udev_rule_semantics_verified=false,
                future_device_dac_verified=false,journal_written=false,changes_applied=false,rollback_supported=false,
                resume_supported=false,kernel_exclusion_proven=false,physical_tpm_verified=false,automatic_retry=false,production_ready=false});
            string targetRaw=Target(target);
            var reviewed=ParseInterruptedTargetReview(targetRaw,nextNonce,targetCheck,observed);
            if(!reviewed.Report.Contains("No recovery journal created",StringComparison.Ordinal))return false;
            var prepareCheck=BuildInterruptedPrepare(nonce,reviewed);
            if(!prepareCheck.Script.Contains(" --prepare-interrupted-new-boot-recovery --interrupted-review-sha="+
                observed.ObservationSha+" --interrupted-target-review-sha="+reviewed.TargetSha,StringComparison.Ordinal))
                return false;
            string directory=InterruptedDirectoryPrefix+evidence["transaction_id"];
            string proposal=new('a',64),journal=new('b',64),plan=new('c',64),finalJournal=new('d',64);
            var preparedReceipt=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["nonce"]=nonce,["state"]="candidate_interrupted_new_boot_recovery_prepared",
                ["manifest_sha256"]=check.ManifestSha,["observation_sha256"]=observed.ObservationSha,
                ["target_review_sha256"]=reviewed.TargetSha,["original_journal_sha256"]=evidence["journal_sha256"],
                ["recovery_directory"]=directory,["proposal_sha256"]=proposal,["recovery_journal_sha256"]=journal,
                ["plan_sha256"]=plan,["completed"]=completed,["current_boot"]=current,
                ["identity_sha256"]=evidence["identity_sha256"],["original_journal_unchanged"]=true,
                ["recovery_journal_written"]=true,["changes_applied"]=false,["rollback_supported"]=false,
                ["resume_supported"]=false,["kernel_exclusion_proven"]=false,["automatic_retry"]=false,["production_ready"]=false};
            string prepareRaw=JsonSerializer.Serialize(preparedReceipt);
            var saved=ParseInterruptedPrepare(prepareRaw,nonce,prepareCheck,reviewed);
            if(saved.ReviewSha is not null || !saved.Target.SameReview(reviewed) ||
                saved.ProposalSha!=proposal || saved.JournalSha!=journal)return false;
            try{BuildInterruptedExecute(nonce,saved);return false;}catch(InvalidDataException){}
            foreach(var changed in new (string Key,object? Value)[]{
                ("changes_applied",true),("recovery_journal_written",false),("completed",completed==7?6:completed+1),
                ("observation_sha256",new string('0',64)),("recovery_directory",directory+"/other"),
                ("original_journal_sha256",new string('0',64))})
            {
                var bad=new SortedDictionary<string,object?>(preparedReceipt,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedPrepare(JsonSerializer.Serialize(bad),nonce,prepareCheck,reviewed);return false;}
                catch(InvalidDataException){}
            }
            var reviewCheck=BuildInterruptedPreparedReview(nextNonce,saved);
            if(!reviewCheck.Script.Contains(" --review-prepared-interrupted-recovery --interrupted-proposal-sha="+
                proposal+" --interrupted-journal-sha="+journal+" <<'",StringComparison.Ordinal))return false;
            var preparedEvidence=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["manifest_sha256"]=check.ManifestSha,["recovery_directory"]=directory,
                ["original_journal_sha256"]=evidence["journal_sha256"],["proposal_sha256"]=proposal,
                ["proposal_file_sha256"]=new string('e',64),["recovery_journal_sha256"]=journal,
                ["plan_sha256"]=plan,["observation_sha256"]=observed.ObservationSha,
                ["target_review_sha256"]=reviewed.TargetSha,["current_boot"]=current,["identity_sha256"]=evidence["identity_sha256"],
                ["maintenance_sha256"]=evidence["maintenance_sha256"],["completed"]=completed,
                ["rollback_order"]=PlanStages.Take(completed).Reverse().ToArray()};
            string PreparedReview(SortedDictionary<string,object?> e)=>JsonSerializer.Serialize(new{
                schema=1,nonce=nextNonce,state="candidate_interrupted_new_boot_recovery_reviewed",evidence=e,
                review_sha256=Sha(JsonSerializer.SerializeToUtf8Bytes(e)),initial_cursor_verified=true,original_journal_unchanged=true,
                journal_written=false,changes_applied=false,rollback_supported=false,resume_supported=false,
                kernel_exclusion_proven=false,automatic_retry=false,production_ready=false});
            string preparedRaw=PreparedReview(preparedEvidence);
            var approved=ParseInterruptedPreparedReview(preparedRaw,nextNonce,reviewCheck,saved);
            if(!approved.SameReview(saved) || approved.ReviewSha is null ||
                approved.ReviewSha==reviewed.TargetSha)return false;
            var discoveryCheck=BuildInterruptedDiscovery(nextNonce,reviewed);
            if(!discoveryCheck.Script.Contains(" --discover-interrupted-recovery <<'",StringComparison.Ordinal))return false;
            var absent=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["nonce"]=nextNonce,["state"]="candidate_interrupted_recovery_absent",
                ["manifest_sha256"]=check.ManifestSha,["original_journal_sha256"]=evidence["journal_sha256"],
                ["journal_written"]=false,["changes_applied"]=false,["rollback_supported"]=false,
                ["automatic_retry"]=false,["production_ready"]=false};
            if(ParseInterruptedDiscovery(JsonSerializer.Serialize(absent),nextNonce,discoveryCheck,reviewed) is not null)
                return false;
            var rediscovered=ParseInterruptedDiscovery(preparedRaw,nextNonce,discoveryCheck,reviewed);
            if(rediscovered is null || !rediscovered.SameReview(approved) || rediscovered.ReviewSha!=approved.ReviewSha)
                return false;
            foreach(var changed in new (string Key,object? Value)[]{
                ("original_journal_sha256",new string('0',64)),("nonce",nonce),
                ("journal_written",true),("rollback_supported",true),
                ("state","candidate_interrupted_recovery_progressed")})
            {
                var bad=new SortedDictionary<string,object?>(absent,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedDiscovery(JsonSerializer.Serialize(bad),nextNonce,discoveryCheck,reviewed);return false;}
                catch(InvalidDataException){}
            }
            foreach(var changed in new (string Key,object? Value)[]{
                ("recovery_directory",directory+"/foreign"),("original_journal_sha256",new string('0',64)),
                ("proposal_sha256",journal),("recovery_journal_sha256",evidence["journal_sha256"]),
                ("current_boot",previous),("observation_sha256",new string('0',64))})
            {
                var bad=new SortedDictionary<string,object?>(preparedEvidence,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedDiscovery(PreparedReview(bad),nextNonce,discoveryCheck,reviewed);return false;}
                catch(InvalidDataException){}
            }
            foreach(var changed in new (string Key,object? Value)[]{
                ("proposal_sha256",new string('0',64)),("recovery_journal_sha256",new string('0',64)),
                ("current_boot",previous),("maintenance_sha256",new string('0',64)),
                ("rollback_order",new[]{"foreign"}),("completed",completed==7?6:completed+1)})
            {
                var bad=new SortedDictionary<string,object?>(preparedEvidence,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedPreparedReview(PreparedReview(bad),nextNonce,reviewCheck,saved);return false;}
                catch(InvalidDataException){}
            }
            var changedFile=new SortedDictionary<string,object?>(preparedEvidence,StringComparer.Ordinal){
                ["proposal_file_sha256"]=new string('f',64)};
            try{ParseInterruptedPreparedReview(PreparedReview(changedFile),nextNonce,reviewCheck,approved);return false;}
            catch(InvalidDataException){}
            var executeCheck=BuildInterruptedExecute(nonce,approved);
            if(!executeCheck.Script.Contains(" --execute-prepared-interrupted-recovery --interrupted-proposal-sha="+proposal+
                " --interrupted-journal-sha="+journal+" --interrupted-prepared-review-sha="+approved.ReviewSha,StringComparison.Ordinal))
                return false;
            var execution=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["state"]="interrupted_rollback_verified_current_boot",["review_sha256"]=approved.ReviewSha,
                ["proposal_sha256"]=proposal,["initial_journal_sha256"]=journal,["journal_sha256"]=finalJournal,
                ["restored_order"]=PlanStages.Take(completed).Reverse().ToArray(),["original_journal_unchanged"]=true,
                ["resume_supported"]=false,["automatic_retry"]=false,["production_ready"]=false,
                ["future_device_dac_verified"]=false,["physical_tpm_verified"]=false,["cloud_delivery_verified"]=false};
            string ExecuteReceipt(SortedDictionary<string,object?> e,bool changed)=>JsonSerializer.Serialize(new{
                schema=1,nonce,state="candidate_interrupted_new_boot_recovery_executed",manifest_sha256=check.ManifestSha,
                execution=e,journal_written=true,changes_applied=changed,production_ready=false});
            string executionRaw=ExecuteReceipt(execution,completed>0);
            if(ParseInterruptedExecute(executionRaw,nonce,executeCheck,approved)!=finalJournal)return false;
            foreach(var changed in new (string Key,object? Value)[]{
                ("review_sha256",reviewed.TargetSha),("initial_journal_sha256",new string('0',64)),
                ("journal_sha256",journal),("restored_order",new[]{"foreign"}),("automatic_retry",true),
                ("physical_tpm_verified",true),("original_journal_unchanged",false)})
            {
                var bad=new SortedDictionary<string,object?>(execution,StringComparer.Ordinal){[changed.Key]=changed.Value};
                try{ParseInterruptedExecute(ExecuteReceipt(bad,completed>0),nonce,executeCheck,approved);return false;}
                catch(InvalidDataException){}
            }
            try{ParseInterruptedExecute(ExecuteReceipt(execution,completed==0),nonce,executeCheck,approved);return false;}
            catch(InvalidDataException){}
            foreach(string bad in new[]{
                raw.Replace("\"changes_applied\":false","\"changes_applied\":true",StringComparison.Ordinal),
                raw.Replace(observed.ObservationSha,new string('0',64),StringComparison.Ordinal),
                Observation(new SortedDictionary<string,object?>(evidence,StringComparer.Ordinal){["previous_boot"]=current})})
            {
                try{ParseInterruptedNewBootReview(bad,nonce,check);return false;}catch(InvalidDataException){}
            }
            foreach(string bad in new[]{
                targetRaw.Replace("\"rollback_supported\":false","\"rollback_supported\":true",StringComparison.Ordinal),
                Target(new SortedDictionary<string,object?>(target,StringComparer.Ordinal){["observation_sha256"]=new string('0',64)}),
                Target(new SortedDictionary<string,object?>(target,StringComparer.Ordinal){["target_device"]=
                    new SortedDictionary<string,object?>(targetDevice,StringComparer.Ordinal){["gid"]=999}})})
            {
                try{ParseInterruptedTargetReview(bad,nextNonce,targetCheck,observed);return false;}catch(InvalidDataException){}
            }
            if(completed==5)
            {
                // Reboot restored DAC while a later persistent stage is still
                // present: observation is valid, but no prefix rollback is safe.
                var changed=observations.Select(x=>new SortedDictionary<string,object?>(x,StringComparer.Ordinal)).ToArray();
                changed[3]["position"]="before";changed[3]["fingerprint"]=before;
                var gap=new SortedDictionary<string,object?>(evidence,StringComparer.Ordinal){
                    ["observations"]=changed,["observed_installed"]=4,["device_position"]="before",
                    ["device_cursor_matches"]=false,["current_device"]=targetDevice};
                var nonprefix=ParseInterruptedNewBootReview(Observation(gap),nonce,check);
                if(nonprefix.Contiguous)return false;
                try{ParseInterruptedTargetReview(targetRaw,nextNonce,targetCheck,nonprefix);return false;}
                catch(InvalidDataException){}
            }
        }
        try{BuildInterruptedNewBootReview(nonce,"unsafe;echo 1");return false;}catch(InvalidDataException){}
        return true;
    }

    internal static bool SelfTest()
    {
        if(!InterruptedReviewSelfTest() || !InterruptedProgressSelfTest())return false;
        var fixture=new SortedDictionary<string,byte[]>(StringComparer.Ordinal){{"a.py",new byte[]{97,98,99}}};
        string canonical=Encoding.ASCII.GetString(Manifest(fixture));
        if(canonical!="{\"files\":{\"a.py\":{\"bytes\":3,\"sha256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"}},\"kind\":\"primary-tpm-broker-experimental\",\"schema\":1}")
            return false;
        string nonce=new('a',64);
        var expected=Build(nonce);
        if(expected.Files!=41 || !expected.Script.Contains("--expected-manifest-sha="+expected.ManifestSha,StringComparison.Ordinal)
            || !expected.Script.Contains("--nonce="+nonce,StringComparison.Ordinal))return false;
        string good=JsonSerializer.Serialize(new {schema=1,state="candidate_package_verified",
            manifest_sha256=expected.ManifestSha,files=expected.Files,
            production_ready=false,publisher_verified=false,changes_applied=false,nonce});
        if(!Describe(good,nonce,expected).Contains("Integrity only",StringComparison.Ordinal))return false;
        foreach(string bad in new[]{
            good.Replace("\"files\":41","\"files\":40"),
            good.Replace("\"publisher_verified\":false","\"publisher_verified\":true"),
            good.Replace("\"nonce\":\""+nonce+"\"","\"nonce\":\""+new string('b',64)+"\""),
            good.Replace("\"manifest_sha256\":\""+expected.ManifestSha+"\"","\"manifest_sha256\":\""+new string('c',64)+"\""),
            good.Replace("\"schema\":1","\"schema\":1,\"schema\":1")})
        {
            try{Describe(bad,nonce,expected);return false;}catch(InvalidDataException){}
        }
        try{Build("invalid;echo injected");return false;}catch(InvalidDataException){}
        try{BuildStage(nonce,"wrong");return false;}catch(InvalidDataException){}
        var staged=BuildStage(nonce,StageConfirmation);
        if(staged.ManifestSha!=expected.ManifestSha || !staged.Script.Contains("--stage-embedded-candidate",StringComparison.Ordinal) ||
           !staged.Script.Contains("EMBEDDED_PAYLOAD = '",StringComparison.Ordinal))return false;
        string stageReceipt=JsonSerializer.Serialize(new {schema=1,state="candidate_package_staged",
            manifest_sha256=staged.ManifestSha,files=staged.Files,nonce,package_files_written=true,
            services_changed=false,installer_executed=false,publisher_verified=false,production_ready=false});
        if(DescribeStage(stageReceipt,nonce,staged)!="candidate_package_staged")return false;
        foreach(string bad in new[]{stageReceipt.Replace("\"installer_executed\":false","\"installer_executed\":true"),
            stageReceipt.Replace("\"package_files_written\":true","\"package_files_written\":false")})
        {
            try{DescribeStage(bad,nonce,staged);return false;}catch(InvalidDataException){}
        }
        var request=new PrimaryTpmBrokerManagedRequest("review",nonce,null,null,null,null,null,null);
        var review=BuildReview(request);
        if(review.ManifestSha!=expected.ManifestSha || !review.Script.Contains("--review-managed-candidate",StringComparison.Ordinal))return false;
        var managed=new {version=1,nonce,action="review",state="maintenance_reviewed",
            maintenance=new string('b',64),approval=(string?)null,journal=(string?)null,uid=(int?)null,gid=(int?)null,
            journal_written=false,system_state_verified=false,kernel_exclusion_proven=false,
            production_ready=false,cloud_delivery_verified=false,physical_tpm_verified=false,automatic_retry=false};
        string reviewed=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=review.ManifestSha,managed_review=managed});
        if(ParseReview(reviewed,request,review).Maintenance!=new string('b',64))return false;
        try{ParseReview(reviewed.Replace("\"journal_written\":false","\"journal_written\":true"),request,review);return false;}
        catch(InvalidDataException){}
        try{BuildReview(request with {Action="apply"});return false;}catch(InvalidDataException){}
        var prepared=BuildPreparedReview(nonce);
        if(prepared.ManifestSha!=expected.ManifestSha || !prepared.Script.Contains("--inspect-prepared-candidate",StringComparison.Ordinal))return false;
        var plan=new {preview=new string('c',64),stages=PlanStages.Select(name=>
            new {after=new string('e',64),before=new string('d',64),name}).ToArray()};
        var planSha=Sha(JsonSerializer.SerializeToUtf8Bytes(plan));
        string preparedJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=prepared.ManifestSha,
            prepared_review=new {version=1,nonce,state="prepared_plan_verified",
                maintenance=new string('b',64),approval=planSha,plan,uid=850,gid=851,
                baseline_gid=0,baseline_mode=384,target_mode=432,policy_sha=new string('f',64),
                native_baseline_verified=true,operator_exclusion_required=true,
                journal_written=false,changes_applied=false,production_ready=false}});
        if(!DescribePreparedReview(preparedJson,nonce,prepared).Contains(planSha,StringComparison.Ordinal))return false;
        foreach(string bad in new[]{preparedJson.Replace("\"uid\":850","\"uid\":0"),
            preparedJson.Replace("\"journal_written\":false","\"journal_written\":true"),
            preparedJson.Replace("\"approval\":\""+planSha+"\"","\"approval\":\""+new string('a',64)+"\"")})
        {
            try{DescribePreparedReview(bad,nonce,prepared);return false;}catch(InvalidDataException){}
        }
        var idCheck=BuildAccountIds(nonce);
        if(idCheck.ManifestSha!=expected.ManifestSha || !idCheck.Script.Contains("--review-account-ids",StringComparison.Ordinal))return false;
        string idsJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=idCheck.ManifestSha,
            account_ids_review=new {version=1,nonce,state="account_ids_observed",
                maintenance=new string('b',64),candidates=new[]{999,998,997},reserved=false,
                file_ownership_verified=false,external_identity_verified=false,journal_written=false,
                changes_applied=false,production_ready=false,operator_exclusion_required=true}});
        if(!ParseAccountIds(idsJson,nonce,idCheck).Candidates.SequenceEqual(new[]{999,998,997}))return false;
        foreach(string bad in new[]{idsJson.Replace("[999,998,997]","[998,999,997]"),
            idsJson.Replace("\"reserved\":false","\"reserved\":true"),
            idsJson.Replace("[999,998,997]","[1000]")})
        {
            try{ParseAccountIds(bad,nonce,idCheck);return false;}catch(InvalidDataException){}
        }
        var prepareRequest=new PrimaryTpmBrokerManagedRequest("prepare",nonce,new string('b',64),null,
            PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.PreparePhrase,998,998);
        var prepareCheck=BuildPrepare(prepareRequest);
        if(prepareCheck.ManifestSha!=expected.ManifestSha ||
           !prepareCheck.Script.Contains("--prepare-managed-candidate",StringComparison.Ordinal))return false;
        string prepareJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=prepareCheck.ManifestSha,
            managed_prepare=new {version=1,nonce,action="prepare",state="install_review_prepared",
                maintenance=prepareRequest.Maintenance,approval=planSha,journal=(string?)null,uid=998,gid=998,
                journal_written=true,system_state_verified=false,kernel_exclusion_proven=false,
                production_ready=false,cloud_delivery_verified=false,physical_tpm_verified=false,automatic_retry=false}});
        if(ParsePrepare(prepareJson,prepareRequest,prepareCheck).Approval!=planSha)return false;
        try{ParsePrepare(prepareJson.Replace("\"uid\":998","\"uid\":999"),prepareRequest,prepareCheck);return false;}
        catch(InvalidDataException){}
        try{BuildPrepare(request);return false;}catch(InvalidDataException){}
        try{DescribePreparedReview(preparedJson,nonce,prepared,planSha,new string('b',64),998);return false;}
        catch(InvalidDataException){}
        var typed=ParsePreparedReview(preparedJson,nonce,prepared);
        if(typed.Approval!=planSha || typed.Uid!=850 || typed.Gid!=851 ||
           typed.Maintenance!=new string('b',64))return false;
        var applyRequest=new PrimaryTpmBrokerManagedRequest("apply",nonce,typed.Maintenance,typed.Approval,
            PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.ApplyPhrase,null,null);
        var applyCheck=BuildApply(applyRequest);
        if(applyCheck.ManifestSha!=expected.ManifestSha ||
           !applyCheck.Script.Contains("--approval-sha="+typed.Approval,StringComparison.Ordinal))return false;
        string applyJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=applyCheck.ManifestSha,
            managed_apply=new {version=1,nonce,action="apply",state="installed",
                maintenance=typed.Maintenance,approval=typed.Approval,journal=new string('e',64),uid=(int?)null,gid=(int?)null,
                journal_written=true,system_state_verified=true,kernel_exclusion_proven=false,
                production_ready=false,cloud_delivery_verified=false,physical_tpm_verified=false,automatic_retry=false}});
        if(ParseApply(applyJson,applyRequest,applyCheck).Journal!=new string('e',64))return false;
        foreach(string bad in new[]{applyJson.Replace("\"system_state_verified\":true","\"system_state_verified\":false"),
            applyJson.Replace("\"state\":\"installed\"","\"state\":\"rolled_back\""),
            applyJson.Replace("\"approval\":\""+typed.Approval+"\"","\"approval\":\""+new string('0',64)+"\"")})
        {
            try{ParseApply(bad,applyRequest,applyCheck);return false;}catch(InvalidDataException){}
        }
        try{BuildApply(prepareRequest);return false;}catch(InvalidDataException){}
        var installedCheck=BuildInstalledReview(nonce);
        if(installedCheck.ManifestSha!=expected.ManifestSha ||
           !installedCheck.Script.Contains("--inspect-installed-candidate",StringComparison.Ordinal))return false;
        string installedJournal=new string('e',64);
        string installedJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=installedCheck.ManifestSha,
            installed_review=new {version=1,nonce,state="installed_plan_verified",maintenance=typed.Maintenance,
                approval=typed.Approval,plan,uid=850,gid=851,baseline_gid=0,baseline_mode=384,target_mode=432,
                policy_sha=new string('f',64),journal=installedJournal,native_installed_verified=true,
                operator_exclusion_required=true,journal_written=false,changes_applied=false,production_ready=false}});
        var installed=ParseInstalledReview(installedJson,nonce,installedCheck);
        if(installed.Journal!=installedJournal || installed.Approval!=typed.Approval ||
           installed.Maintenance!=typed.Maintenance || installed.Uid!=850 || installed.Gid!=851)return false;
        foreach(string bad in new[]{installedJson.Replace("\"native_installed_verified\":true","\"native_installed_verified\":false"),
            installedJson.Replace("\"installed_plan_verified\"","\"prepared_plan_verified\""),
            installedJson.Replace("\"journal\":\""+installedJournal+"\"","\"journal\":\"invalid\"")})
        {
            try{ParseInstalledReview(bad,nonce,installedCheck);return false;}catch(InvalidDataException){}
        }
        try{ParseInstalledReview(preparedJson,nonce,installedCheck);return false;}catch(InvalidDataException){}
        var rollbackRequest=new PrimaryTpmBrokerManagedRequest("rollback",nonce,installed.Maintenance,installed.Approval,
            PrimaryTpmBrokerManagedRequest.MaintenancePhrase,PrimaryTpmBrokerManagedRequest.RollbackPhrase,null,null);
        var rollbackCheck=BuildRollback(rollbackRequest,installed.Journal);
        if(rollbackCheck.ManifestSha!=expected.ManifestSha ||
           !rollbackCheck.Script.Contains("--journal-sha="+installedJournal,StringComparison.Ordinal))return false;
        string rollbackJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=rollbackCheck.ManifestSha,
            managed_rollback=new {version=1,nonce,action="rollback",state="rolled_back",maintenance=installed.Maintenance,
                approval=installed.Approval,journal=new string('f',64),uid=(int?)null,gid=(int?)null,
                journal_written=true,system_state_verified=true,kernel_exclusion_proven=false,
                production_ready=false,cloud_delivery_verified=false,physical_tpm_verified=false,automatic_retry=false}});
        if(ParseRollback(rollbackJson,rollbackRequest,rollbackCheck,installedJournal).State!="rolled_back")return false;
        foreach(string bad in new[]{rollbackJson.Replace("\"system_state_verified\":true","\"system_state_verified\":false"),
            rollbackJson.Replace("\"state\":\"rolled_back\"","\"state\":\"installed\""),
            rollbackJson.Replace("\"journal\":\""+new string('f',64)+"\"","\"journal\":\""+installedJournal+"\"")})
        {
            try{ParseRollback(bad,rollbackRequest,rollbackCheck,installedJournal);return false;}catch(InvalidDataException){}
        }
        try{BuildRollback(applyRequest,installedJournal);return false;}catch(InvalidDataException){}
        try{BuildRollback(rollbackRequest,"invalid;echo injected");return false;}catch(InvalidDataException){}
        var reboot=BuildRebootReview(nonce);
        if(reboot.ManifestSha!=expected.ManifestSha || !reboot.Script.Contains("--review-reboot-candidate",StringComparison.Ordinal))return false;
        string oldBoot="11111111-1111-4111-8111-111111111111",newBoot="22222222-2222-4222-8222-222222222222";
        string rebootJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=reboot.ManifestSha,
            reboot_review=new {version=1,nonce,state="new_boot_rollback_reviewed",maintenance=new string('a',64),
                install_approval=new string('b',64),install_journal=new string('c',64),target_review=new string('d',64),
                proposal=new string('e',64),reverse_plan=new string('f',64),previous_boot=oldBoot,current_boot=newBoot,
                current_device=new string('1',64),target_device=new string('2',64),current_gid=850,current_mode=432,
                target_gid=0,target_mode=384,rollback_order=PlanStages.Reverse(),operator_exclusion_required=true,
                journal_written=false,changes_applied=false,rollback_supported=false,future_device_dac_verified=false,
                udev_rule_semantics_verified=false,kernel_exclusion_proven=false,production_ready=false}});
        if(!DescribeRebootReview(rebootJson,nonce,reboot).Contains(newBoot,StringComparison.Ordinal))return false;
        foreach(string bad in new[]{rebootJson.Replace(newBoot,oldBoot),
            rebootJson.Replace("\"rollback_supported\":false","\"rollback_supported\":true"),
            rebootJson.Replace("\"future_device_dac_verified\":false","\"future_device_dac_verified\":true"),
            rebootJson.Replace("\"target_gid\":0","\"target_gid\":850")})
        {
            try{DescribeRebootReview(bad,nonce,reboot);return false;}catch(InvalidDataException){}
        }
        var rebootPlan=ParseRebootReview(rebootJson,nonce,reboot);
        if(rebootPlan.RecoveryJournal is not null || rebootPlan.CurrentBoot!=newBoot)return false;
        var recoveryPrepareCheck=BuildRecovery(nonce,rebootPlan,false);
        if(recoveryPrepareCheck.ManifestSha!=expected.ManifestSha ||
            !recoveryPrepareCheck.Script.Contains("--prepare-reboot-candidate",StringComparison.Ordinal) ||
            !recoveryPrepareCheck.Script.Contains("--proposal-sha="+rebootPlan.Proposal,StringComparison.Ordinal))return false;
        string childSha=new('3',64),finalSha=new('4',64);
        using var rebootDoc=JsonDocument.Parse(rebootJson);
        var childReview=JsonSerializer.Deserialize<Dictionary<string,object>>(
            rebootDoc.RootElement.GetProperty("reboot_review").GetRawText())!;
        childReview["state"]="recovery_prepared_verified";
        childReview["recovery_journal"]=childSha;
        childReview["completed"]=7;
        childReview["original_journal_unchanged"]=true;
        var recoveryReviewCheck=BuildRebootReview(nonce,true);
        string recoveryReviewJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=recoveryReviewCheck.ManifestSha,
            recovery_prepared_review=childReview});
        var childPlan=ParseRebootReview(recoveryReviewJson,nonce,recoveryReviewCheck,true);
        if(childPlan.RecoveryJournal!=childSha || !childPlan.SameReview(rebootPlan) ||
            childPlan.SameReview(rebootPlan with {CurrentBoot=oldBoot}) ||
            !recoveryReviewCheck.Script.Contains("--review-prepared-recovery",StringComparison.Ordinal))return false;
        foreach(string bad in new[]{recoveryReviewJson.Replace("\"completed\":7","\"completed\":6"),
            recoveryReviewJson.Replace("\"original_journal_unchanged\":true","\"original_journal_unchanged\":false"),
            recoveryReviewJson.Replace("\"recovery_journal\":\""+childSha+"\"","\"recovery_journal\":\""+rebootPlan.InstallJournal+"\"")})
        {
            try{ParseRebootReview(bad,nonce,recoveryReviewCheck,true);return false;}catch(InvalidDataException){}
        }
        var recoveryReceipt=new Dictionary<string,object>{
            ["version"]=1,["nonce"]=nonce,["state"]="recovery_prepared",["maintenance"]=rebootPlan.Maintenance,
            ["install_approval"]=rebootPlan.InstallApproval,["install_journal"]=rebootPlan.InstallJournal,
            ["target_review"]=rebootPlan.TargetReview,["proposal"]=rebootPlan.Proposal,["reverse_plan"]=rebootPlan.ReversePlan,
            ["current_boot"]=rebootPlan.CurrentBoot,["recovery_journal"]=childSha,["completed"]=7,
            ["original_journal_unchanged"]=true,["journal_written"]=true,["changes_applied"]=false,
            ["future_device_dac_verified"]=false,["kernel_exclusion_proven"]=false,["production_ready"]=false,
            ["automatic_retry"]=false,["rollback_supported"]=false};
        string prepareRecoveryJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=recoveryPrepareCheck.ManifestSha,
            recovery_prepare=recoveryReceipt});
        if(ParseRecovery(prepareRecoveryJson,nonce,recoveryPrepareCheck,rebootPlan,false)!=childSha)return false;
        var recoveryExecuteCheck=BuildRecovery(nonce,childPlan,true);
        if(!recoveryExecuteCheck.Script.Contains("--execute-reboot-candidate",StringComparison.Ordinal) ||
            !recoveryExecuteCheck.Script.Contains("--initial-recovery-sha="+childSha,StringComparison.Ordinal))return false;
        recoveryReceipt.Remove("rollback_supported");
        recoveryReceipt["state"]="recovery_rolled_back";
        recoveryReceipt["initial_recovery_journal"]=childSha;
        recoveryReceipt["recovery_journal"]=finalSha;
        recoveryReceipt["completed"]=0;
        recoveryReceipt["changes_applied"]=true;
        recoveryReceipt["cloud_delivery_verified"]=false;
        recoveryReceipt["physical_tpm_verified"]=false;
        string executeRecoveryJson=JsonSerializer.Serialize(new {schema=1,nonce,manifest_sha256=recoveryExecuteCheck.ManifestSha,
            recovery_execute=recoveryReceipt});
        if(ParseRecovery(executeRecoveryJson,nonce,recoveryExecuteCheck,childPlan,true)!=finalSha)return false;
        foreach(string bad in new[]{executeRecoveryJson.Replace("\"completed\":0","\"completed\":1"),
            executeRecoveryJson.Replace("\"automatic_retry\":false","\"automatic_retry\":true"),
            executeRecoveryJson.Replace("\"initial_recovery_journal\":\""+childSha+"\"","\"initial_recovery_journal\":\""+finalSha+"\""),
            executeRecoveryJson.Replace("\"recovery_journal\":\""+finalSha+"\"","\"recovery_journal\":\""+childSha+"\"")})
        {
            try{ParseRecovery(bad,nonce,recoveryExecuteCheck,childPlan,true);return false;}catch(InvalidDataException){}
        }
        try{BuildRecovery(nonce,rebootPlan,true);return false;}catch(InvalidDataException){}
        try{BuildRecovery(nonce,childPlan,false);return false;}catch(InvalidDataException){}
        try{BuildRecovery(nonce,childPlan with {Proposal="invalid;echo injected"},true);return false;}catch(InvalidDataException){}
        string updateLocal=EmbeddedManifestSha(),updateOld=new('7',64);
        var updateStage=BuildUpdateStage(nonce,updateOld);
        if(updateStage.ManifestSha!=updateLocal ||
            !updateStage.Script.Contains("--stage-update-candidate --previous-manifest-sha="+updateOld,StringComparison.Ordinal))return false;
        string StageReceipt(bool written)=>JsonSerializer.Serialize(new {
            schema=1,nonce,state=written?"candidate_update_staged":"candidate_update_already_present",
            manifest_sha256=updateLocal,previous_manifest_sha256=updateOld,files=updateStage.Files,
            package_files_written=written,active_package_changed=false,journals_changed=false,
            services_changed=false,installer_executed=false,activation_supported=false,publisher_verified=false,production_ready=false});
        if(ParseUpdateStage(StageReceipt(true),nonce,updateStage,updateOld)!="candidate_update_staged" ||
            ParseUpdateStage(StageReceipt(false),nonce,updateStage,updateOld)!="candidate_update_already_present")return false;
        try{ParseUpdateStage(StageReceipt(true).Replace("\"journals_changed\":false","\"journals_changed\":true"),nonce,updateStage,updateOld);return false;}catch(InvalidDataException){}
        try{BuildUpdateStage(nonce,"unsafe;echo 1");return false;}catch(InvalidDataException){}
        var updateHistory=new SortedDictionary<string,object?>(StringComparer.Ordinal){
            ["state"]="absent",["digest"]=null,["source_bindings_match"]=null};
        string UpdateReviewReceipt(bool reverse,string file=Verifier,bool compatible=true)
        {
            var ev=new SortedDictionary<string,object?>(StringComparer.Ordinal){
                ["schema"]=1,["previous_manifest_sha256"]=reverse?updateLocal:updateOld,
                ["manifest_sha256"]=reverse?updateOld:updateLocal,["changed_files"]=new[]{file},
                ["history"]=updateHistory,["verifier_only_compatible"]=compatible,
                ["direction"]=reverse?"reverse":"forward",["exchange_slot"]=UpdateSlotPrefix+updateLocal};
            byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(ev);
            return JsonSerializer.Serialize(new {schema=1,nonce,state="candidate_update_compatibility_reviewed",
                evidence=ev,review_sha256=Sha(bytes),activation_supported=false,native_host_verified=false,
                publisher_verified=false,changes_applied=false,production_ready=false});
        }
        foreach(bool reverse in new[]{false,true})
        {
            var reviewCheck=BuildUpdateReview(nonce,updateOld,reverse);
            string reviewRaw=UpdateReviewReceipt(reverse);
            var updatePlan=ParseUpdateReview(reviewRaw,nonce,reviewCheck,updateOld,reverse);
            if(!updatePlan.CanSwitch || updatePlan.Reverse!=reverse || updatePlan.Target!=reviewCheck.ManifestSha)return false;
            var switchCheck=BuildUpdateSwitch(nonce,updateOld,updatePlan);
            if(!switchCheck.Script.Contains(reverse?"--restore-update-candidate":"--switch-update-candidate",StringComparison.Ordinal) ||
                !switchCheck.Script.Contains("--update-review-sha="+updatePlan.ReviewSha,StringComparison.Ordinal))return false;
            string switchRaw=JsonSerializer.Serialize(new {schema=1,nonce,
                state=reverse?"candidate_package_restored":"candidate_package_switched",
                previous_manifest_sha256=updatePlan.Previous,manifest_sha256=updatePlan.Target,review_sha256=updatePlan.ReviewSha,
                exchange_slot=updatePlan.Slot,history=updateHistory,active_package_changed=true,previous_package_retained=true,
                journals_changed=false,services_changed=false,installer_executed=false,native_host_verified=false,
                kernel_exclusion_proven=false,automatic_retry=false,production_ready=false});
            if(ParseUpdateSwitch(switchRaw,nonce,switchCheck,updatePlan)!=(reverse?"candidate_package_restored":"candidate_package_switched"))return false;
            foreach(string bad in new[]{switchRaw.Replace("\"automatic_retry\":false","\"automatic_retry\":true"),
                switchRaw.Replace("\"previous_package_retained\":true","\"previous_package_retained\":false"),
                switchRaw.Replace(updatePlan.ReviewSha,new string('0',64))})
            {
                try{ParseUpdateSwitch(bad,nonce,switchCheck,updatePlan);return false;}catch(InvalidDataException){}
            }
            var incompatible=ParseUpdateReview(UpdateReviewReceipt(reverse,"m365_tpm_broker_transaction.py",false),
                nonce,reviewCheck,updateOld,reverse);
            if(incompatible.CanSwitch)return false;
            try{BuildUpdateSwitch(nonce,updateOld,incompatible);return false;}catch(InvalidDataException){}
            try{ParseUpdateReview(UpdateReviewReceipt(reverse,"m365_tpm_broker_transaction.py",true),
                nonce,reviewCheck,updateOld,reverse);return false;}catch(InvalidDataException){}
            try{ParseUpdateReview(reviewRaw.Replace(updatePlan.ReviewSha,new string('0',64)),nonce,reviewCheck,updateOld,reverse);return false;}catch(InvalidDataException){}
        }
        return true;
    }
}
