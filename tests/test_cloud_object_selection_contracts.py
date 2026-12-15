"""Cloud object read-only inventory must bind the original UI selection.

The actual 365 request requires interactive authentication; these are source
contract checks, NOT a live tenant test. Do not claim Cloud acceptance from CI.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
FORM = ROOT / "src" / "LinuxMailRelay365" / "MainForm.CloudObjects.cs"
SHELL = ROOT / "windows" / "Inspect-LinuxMailRelay365Objects.ps1"


class CloudObjectsIdentityContracts(unittest.TestCase):
    def test_configuration_doctor_is_exact_and_read_only(self):
        src=FORM.parent
        ui=(src/"MainForm.ConfigurationDoctor.cs").read_text(encoding="utf-8")
        model=(src/"ConfigurationDoctor.cs").read_text(encoding="utf-8")
        graph=(ROOT/"src/Microsoft365Auth/EntraGraphInventoryClient.cs").read_text(encoding="utf-8")
        main=(src/"MainForm.cs").read_text(encoding="utf-8")
        for marker in ("CurrentChosenConfiguredOAuth()", "RequireSameArchiveConnection(endpoint)",
                       "inspectSmtpGrant:true", "BuildActiveOAuthCertificateBundle", "Guard()",
                       "observed.Sha256!=chosen.Certificate.Sha256", "ConfigurationDoctor.Build"):
            self.assertIn(marker,ui)
        for forbidden in ("SetupM365Async(", "PrepareAsync(", "ApplyAsync(", "BuildLinuxBundle(", "SendTestAsync("):
            self.assertNotIn(forbidden,ui)
        self.assertIn("OpenConfigurationDoctorAsync, false",main)
        self.assertIn("appRoleAssignments?$select=principalId,principalType,resourceId,appRoleId",graph)
        self.assertIn("ExchangeResourceAppId",graph)
        self.assertIn('root.TryGetProperty("@odata.nextLink",out _)',graph)
        self.assertIn("SmtpGrantSelfTest()",graph)
        self.assertIn("Direct Entra grant",model)
        self.assertIn("not proof of a mailbox restriction",model)
        self.assertIn("ConfigurationDoctor.SelfTest",(src/"Program.cs").read_text(encoding="utf-8"))

    def test_repair_plan_only_executes_fresh_mailbox_policy_change(self):
        src=FORM.parent
        ui=(src/"MainForm.ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        model=(src/"ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        doctor=(src/"MainForm.ConfigurationDoctor.cs").read_text(encoding="utf-8")
        program=(src/"Program.cs").read_text(encoding="utf-8")
        self.assertIn("OpenConfigurationRepairPlan",doctor)
        self.assertIn("ClearExistingOAuthReviewEvidence();cloudSnapshotSelection=null;",doctor)
        self.assertIn("await RefreshSnapshotAsync(afterRepair:true)",doctor)
        self.assertIn("return attempted || invalid;",ui)
        self.assertIn("ConfigurationRepairPlan.SelfTest",program)
        for marker in ("ConfigurationRepairPlan.Build", "ConfigurationDoctor.IsCurrent(observedAt,now)",
                       "RunPrimaryCloudMailboxAsync(chosen.Tenant,chosen.Certificate.Mailbox,displayName,\"Inspect\")",
                       "plan.AcceptsPreview(preview)", "ConfirmDestructive(", "attempted=true",
                       '"EnableSmtp",preview', "No automatic retry", "Guard();"):
            self.assertIn(marker,ui)
        self.assertLess(ui.index(',"Inspect")'),ui.index("ConfirmDestructive("))
        self.assertLess(ui.index("ConfirmDestructive("),ui.index("attempted=true"))
        self.assertLess(ui.index("attempted=true"),ui.index('"EnableSmtp",preview'))
        self.assertEqual(ui.count('"EnableSmtp",preview'),1)
        for marker in ("preview.CanReviewWrite", "preview.MailboxPolicy==MailboxPolicy",
                       "preview.OrganizationPolicy==OrganizationPolicy", "preview.EffectivePolicy==\"disabled\"",
                       "preview.Address==Mailbox","preview.MailboxGuid",
                       "audit.MailboxIdentity==\"verified\"", "audit.EffectivePolicy==\"disabled\""):
            self.assertIn(marker,model)
        for forbidden in ("New-Mailbox", "Set-TransportConfig", "New-ServicePrincipal",
                          "New-ManagementRoleAssignment", "SetupM365Async(", "PrepareAsync(",
                          "BuildLinuxBundle(", "SendTestAsync(", '"Create",'):
            self.assertNotIn(forbidden,ui)

    def test_repair_scope_reuses_guarded_single_mailbox_manager(self):
        src=FORM.parent
        ui=(src/"MainForm.ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        model=(src/"ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        block=ui.split("scope.Click+=async",1)[1].split("void Wrap()",1)[0]
        self.assertLess(block.index("RunMailboxSmtpScopeAsync(req,null"),block.index("ConfirmDestructive("))
        self.assertLess(block.index("ConfirmDestructive("),block.index("attempted=true"))
        self.assertLess(block.index("attempted=true"),block.index("RunMailboxSmtpScopeAsync(req,preview"))
        self.assertEqual(block.count("RunMailboxSmtpScopeAsync(req,preview"),1)
        self.assertGreaterEqual(block.count("await CheckGraph()"),2)
        self.assertGreaterEqual(block.count("await CheckLinux()"),4)
        self.assertIn("inspectSmtpGrant:true",block)
        self.assertIn("plan.AcceptsScopePreview(req,preview)",block)
        self.assertIn("SMTP AUTH policy unchanged",block)
        self.assertIn('inventory.SmtpAppGrant=="not_granted"',model)
        self.assertIn('graph.SmtpAppGrant=="not_granted"',model)
        self.assertIn('!req.EnableMailboxSmtp',model)
        self.assertIn('!preview.EnableMailboxSmtp',model)
        self.assertIn('preview.Principal=="create" && preview.ExistingRoles==0',model)
        self.assertIn('preview.Principal=="reuse"',model)
        self.assertIn("preview.ExistingInScope==0",model)
        self.assertIn("preview.ScopeName==req.ScopeName(preview.MailboxGuid)",model)
        self.assertIn("preview.MailboxPolicy==MailboxPolicy",model)
        self.assertIn("No automatic retry",block)

    def test_doctor_refresh_clears_stale_findings_and_never_retries_writes(self):
        src=FORM.parent
        ui=(src/"MainForm.ConfigurationDoctor.cs").read_text(encoding="utf-8")
        repair=(src/"MainForm.ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        refresh=ui.split("async Task RefreshSnapshotAsync(bool afterRepair)",1)[1].split("DoctorSnapshot RequireSnapshot()",1)[0]
        self.assertLess(refresh.index("Invalidate();"),refresh.index("await ReadLinux(refreshOnly:true)"))
        self.assertLess(refresh.index("await ReadLinux(refreshOnly:true)"),refresh.index("QueryCloudObjectsAsync("))
        self.assertEqual(refresh.count("await ReadLinux(refreshOnly:true)"),2)
        self.assertIn("signInOwner:modal",refresh)
        self.assertIn("first.Identity.Certificate.Route!=observed.Route",refresh)
        self.assertIn("snapshot=lastSuccessful=current",refresh)
        self.assertIn("catch(Exception)\n            {\n                Invalidate();",refresh)
        for forbidden in ("RunPrimaryCloudMailboxAsync", "RunMailboxSmtpScopeAsync", "OpenConfigurationRepairPlan",
                          "BuildLinuxBundle", "SendTestAsync", "ConfirmDestructive"):
            self.assertNotIn(forbidden,refresh)
        self.assertIn("repair.Enabled=copy.Enabled=!busy && snapshot is not null",ui)
        self.assertIn("ConfigurationDoctor.IsCurrent(current.ObservedAt,now)",ui)
        self.assertIn("if(needsRefresh)\n                    await RefreshSnapshotAsync(afterRepair:true)",ui)
        self.assertIn("return attempted || invalid;",repair)
        self.assertIn("chosenConfiguredOAuth=fresh;chosen=fresh;",ui)
        self.assertIn("fresh.Certificate.Sha256!=chosen.Certificate.Sha256",ui)

    def test_doctor_expiration_allows_only_fresh_read_recovery(self):
        src=FORM.parent
        flow=(src/"MainForm.MailFlow.cs").read_text(encoding="utf-8")
        ui=(src/"MainForm.ConfigurationDoctor.cs").read_text(encoding="utf-8")
        repair=(src/"MainForm.ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        model=(src/"ConfigurationDoctor.cs").read_text(encoding="utf-8")
        strict=flow.split("private ConfiguredOAuthIdentity? CurrentChosenConfiguredOAuth()",1)[1].split("private ConfiguredOAuthIdentity? SelectedConfiguredOAuthIdentity()",1)[0]
        self.assertIn("SelectedConfiguredOAuthIdentity()",strict)
        self.assertIn("TimeSpan.FromMinutes(10)",strict)
        self.assertIn("? chosen : null",strict)
        selection=flow.split("private ConfiguredOAuthIdentity? SelectedConfiguredOAuthIdentity()",1)[1].split("private bool ExistingOAuthReuseRequested()",1)[0]
        for marker in ("ConfiguredOAuthTarget()", "TryCurrentIdentity()", "Endpoint().HostKeySha256",
                       "t != chosen.Tenant", "c != chosen.Client", "chosen.Certificate.Mailbox", "tenantSelector.SelectedItem"):
            self.assertIn(marker,selection)
        self.assertEqual(ui.count("ReadLinux(refreshOnly:true)"),2)
        self.assertEqual(ui.count("Identity,refreshOnly:true)"),2)
        read=ui.split("async Task<(string Raw,ConfiguredOAuthIdentity Identity)> ReadLinux(",1)[1].split("async Task RefreshSnapshotAsync",1)[0]
        self.assertIn("if(refreshOnly)GuardSelection();else Guard();",read)
        self.assertIn("ConfigurationDoctor.IsCurrent(fresh.Certificate.ObservedAt,DateTimeOffset.UtcNow)",read)
        self.assertLess(read.index("fresh.Certificate.Sha256!=chosen.Certificate.Sha256"),
                        read.index("chosenConfiguredOAuth=fresh;chosen=fresh;"))
        self.assertIn("TimeSpan.FromMinutes(5)",model)
        for source in (ui,repair):
            timer=source.split("expiryTimer.Tick+=",1)[1].split("FormClosing+=",1)[0]
            self.assertIn("Color.DarkOrange",timer)
            for forbidden in ("await ", "RunPrimaryCloudMailboxAsync", "RunMailboxSmtpScopeAsync", "TestChosen", "RefreshSnapshotAsync"):
                self.assertNotIn(forbidden,timer)
            self.assertIn("expiryTimer.Stop()",source)
        self.assertIn("if(busy || snapshot is null)return",ui)
        self.assertIn("if(running || attempted || invalid)return",repair)
        self.assertIn("busy=true;Update();\n                try\n                {\n                    needsRefresh=",ui)

    def test_doctor_auth_is_separate_explicit_and_invalidated_on_refresh(self):
        src=FORM.parent
        ui=(src/"MainForm.ConfigurationDoctor.cs").read_text(encoding="utf-8")
        flow=(src/"MainForm.MailFlow.cs").read_text(encoding="utf-8")
        auth=ui.split("async Task TestAuthAsync()",1)[1].split("authButton.Click+=",1)[0]
        for marker in ("RequireSnapshot()", "TestChosenPrimaryOAuthAsync(showResult:false,owner:modal)",
                       "TestChosenSidecarOAuthAsync(showResult:false,owner:modal)", "ReferenceEquals(evidence.Selection,chosen)",
                       "await ReadLinux()", "after.Identity.Certificate.Route!=current.Comparison.Route",
                       "authObservation=evidence", "Invalidate();", "No automatic retry"):
            self.assertIn(marker,auth)
        self.assertLess(auth.index("await ReadLinux()"),auth.index("authObservation=evidence"))
        self.assertIn("snapshot=null;authObservation=null;",ui)
        self.assertIn("existingOAuthAuthReview=null",auth)
        self.assertIn("PrimaryMailboxOfflineClient.AuthOnly,owner",flow)
        self.assertIn("PrimaryMailboxOfflineClient.SidecarAuthOnly,owner",flow)
        self.assertIn("Postfix pipe and inbox delivery not tested",ui)
        for forbidden in ("RunMailboxSmtpScopeAsync", "RunPrimaryCloudMailboxAsync", "SendTestAsync", "BuildLinuxBundle"):
            self.assertNotIn(forbidden,auth)

    def test_doctor_delivery_handoff_only_opens_existing_review(self):
        src=FORM.parent
        ui=(src/"MainForm.ConfigurationDoctor.cs").read_text(encoding="utf-8")
        block=ui.split("async Task OpenDeliveryReviewAsync()",1)[1].split("deliveryButton.Click+=",1)[0]
        for marker in ("RequireSnapshot()", "await ReadLinux()", "fresh.Identity.Certificate.Route!=current.Comparison.Route",
                       "AcceptFreshIdentity(fresh.Identity)", "deliveryTarget=chosen.Certificate.Target", "Invalidate();",
                       "if(deliveryTarget is not null)modal.Close()"):
            self.assertIn(marker,block)
        self.assertLess(block.index("await ReadLinux()"),block.index("deliveryTarget=chosen.Certificate.Target"))
        self.assertLess(block.index("finally{busy=false;Update();}"),block.index("modal.Close()"))
        handoff=ui.split("modal.ShowDialog(this);",1)[1]
        for marker in ("Guard();", "chosen.Certificate.Target!=deliveryTarget",
                       'deliveryTarget=="primary")await OpenPrimaryMailboxDeliveryAsync()',
                       'deliveryTarget=="sidecar")await OpenSidecarMailboxDeliveryAsync()'):
            self.assertIn(marker,handoff)
        for forbidden in ("SendTestAsync", "BuildPrimaryMailboxDeliveryProbe", "BuildSidecarMailboxDeliveryProbe",
                          "ConfirmDestructive", "Remote(\"submit\"", "RunPrimaryCloudMailboxAsync", "RunMailboxSmtpScopeAsync"):
            self.assertNotIn(forbidden,block+handoff)
        self.assertIn("authButton.Enabled=deliveryButton.Enabled=repair.Enabled",ui)

    def test_certificate_recovery_exports_only_verified_public_der(self):
        src=FORM.parent
        ui=(src/"MainForm.CertificateRegistrationRecovery.cs").read_text(encoding="utf-8")
        model=(src/"EntraCertificateRecovery.cs").read_text(encoding="utf-8")
        repair=(src/"MainForm.ConfigurationRepairPlan.cs").read_text(encoding="utf-8")
        self.assertIn("OpenCertificateRegistrationRecoveryAsync",repair)
        self.assertIn("EntraCertificateRecovery.SelfTest",(src/"Program.cs").read_text(encoding="utf-8"))
        for marker in ("BuildActiveOAuthCertificateBundle", "EntraCertificateRecovery.ReadPublicDer",
                       "EntraGraphInventoryClient.InspectAsync", "GraphState", "PreservesPriorKeys",
                       "FileMode.CreateNew", "https://entra.microsoft.com/", "RequireSameArchiveConnection(endpoint)",
                       "await ReadLinux()", "await ReadGraph()"):
            self.assertIn(marker,ui)
        for forbidden in ("AcquireGraphWriteTokenAsync", "AddAsync(", "HttpMethod.Patch", "SetupM365Async(",
                          "PrepareAsync(", "BuildLinuxBundle(", "SendTestAsync(", "ExportPkcs12"):
            self.assertNotIn(forbidden,ui)
        for marker in ("ActiveOAuthCertificateAudit.Discover", "cert.HasPrivateKey", "SequenceEqual(cert.RawData)",
                       'Status:"not_found"', "graph.AppObjectId!=appObject", "CertificateSha256",
                       "current.Certificate.Sha256!=selected.Certificate.Sha256"):
            self.assertIn(marker,model)

    def test_ssh_and_m365_identity_do_not_cross_tenants_or_apps(self):
        source = FORM.read_text(encoding="utf-8")
        self.assertIn("string requestedClientField = existingAppId.Text.Trim();", source)
        self.assertIn("string requestedConnectorName = outboundConnectorName.Text.Trim();", source)
        self.assertEqual(source.count("ValidateCloudInventorySelection("), 4)
        self.assertIn("Guid? expectedClient", source)
        self.assertIn("chosenClient != expectedClient.Value", source)
        self.assertIn("option.Id != expectedTenant", source)
        self.assertIn("selectedTenant != expectedTenant", source)
        self.assertIn("discoveredTenants.Count > 1", source)
        self.assertIn("existingAppId.Text.Trim(), requestedClientField", source)
        self.assertIn("outboundConnectorName.Text.Trim(), requestedConnectorName", source)
        self.assertIn("psi.ArgumentList.Add(requestedConnectorName);", source)
        self.assertNotIn("Guid nowClient", source)

    def test_cached_inventory_is_exact_context_and_display_only(self):
        source = FORM.read_text(encoding="utf-8")
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        capture = source.split("private CloudSnapshotSelection? CurrentCloudSnapshotSelection()", 1)[1].split("private bool TryGetCloudSnapshot", 1)[0]
        for guard in ("HasMailDiscovery()", "TryCurrentIdentity()", "tenantSelector.SelectedItem",
                      "existingAppId.Text.Trim()", "File.Exists(StatePath(id))",
                      "outboundConnectorName.Text.Trim()", "entraSignInClientId.Text.Trim()",
                      "mailbox.Text.Trim().ToLowerInvariant()", "mailTransport.SelectedIndex", "selectedMailScenario"):
            self.assertIn(guard, capture)
        for guard in ("now < cloudSnapshotTime", "TimeSpan.FromMinutes(10)",
                      "CurrentCloudSnapshotSelection() != selection", "cached.Client != selection.Client",
                      "requestedLinuxIdentity != TryCurrentIdentity()",
                      "snapshotSelection == CurrentCloudSnapshotSelection()", "output.Client == snapshotSelection.Client",
                      "cloudSnapshotSelection = null;", "if (snapshotOnly || tree.SelectedNode",
                      "if (snapshotOnly || !compare.Enabled", "if (!snapshotOnly)"):
            self.assertIn(guard, source)
        opener = source.split("private Task OpenCloudSnapshotAsync()", 1)[1].split("private async Task InspectCloudObjectsAsync()", 1)[0]
        self.assertIn("TryGetCloudSnapshot(out var cached)", opener)
        self.assertIn("ShowCloudObjectInventory(cached, cloudSnapshotTime)", opener)
        self.assertNotIn("QueryCloudObjectsAsync(", opener)
        self.assertIn("bool hasSnapshot = TryGetCloudSnapshot(out var cloud)", flow)
        self.assertIn("OpenCloudSnapshotAsync, false", flow)
        self.assertIn("Refresh Microsoft 365 objects (admin sign-in)", flow)

    def test_linux_identity_reuse_is_explicit_and_never_provisions(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        model = (FORM.parent / "ActiveOAuthCertificateAudit.cs").read_text(encoding="utf-8")
        action = flow.split("private async Task ReadConfiguredOAuthIdentityAsync()", 1)[1].split("private async Task TestChosenPrimaryOAuthAsync()", 1)[0]
        for marker in ("BuildActiveOAuthCertificateBundle(target)", "RequireSameArchiveConnection(endpoint",
                       "ActiveOAuthCertificateAudit.Discover", "oldTenantSelection", "choices.Length != 1",
                       "oldClient.Length > 0", "oldMailbox.Length > 0", "MessageBoxDefaultButton.Button2",
                       "tenant.Text = found.Tenant", "existingAppId.Text = found.Client", "mailbox.Text = certificate.Mailbox"):
            self.assertIn(marker, action)
        self.assertEqual(action.count("if (!SameSelection())"), 2)
        self.assertLess(action.index("DialogResult.Yes"), action.index("tenant.Text = found.Tenant"))
        for forbidden in ("SetupM365Async(", "PrepareAsync(", "Apply", "mailTransport.SelectedIndex =", "File.Write"):
            self.assertNotIn(forbidden, action)
        self.assertIn("ReadConfiguredOAuthIdentityAsync, false", main)
        self.assertIn("Array.Empty<CloudCredentialObject>(), now", model)
        self.assertIn("var discovered = Discover(receipt", model)

    def test_reuse_existing_certificate_does_not_provision(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        check = flow.split("private ConfiguredOAuthIdentity? CurrentChosenConfiguredOAuth()", 1)[1].split("private Task ChooseNewOAuthCertificateAsync()", 1)[0]
        for guard in ("ConfiguredOAuthTarget()", "TryCurrentIdentity()", "Endpoint().HostKeySha256",
                      "t != chosen.Tenant", "c != chosen.Client", "chosen.Certificate.Mailbox",
                      "tenantSelector.SelectedItem", "TimeSpan.FromMinutes(10)"):
            self.assertIn(guard, check)
        self.assertIn("chosenConfiguredOAuth = found;", flow)
        self.assertIn("!ExistingOAuthReuseRequested() &&", main)
        certificate = main.split("if (CurrentChosenConfiguredOAuth() is { } existingOAuth)", 1)[1].split("ShowCertificateProtection(page);", 1)[0]
        self.assertIn("ChooseNewOAuthCertificateAsync", certificate)
        self.assertNotIn("PrepareAsync,", certificate)
        cloud = main.split("if (CurrentChosenConfiguredOAuth() is { } existingIdentity)", 1)[1].split("AddAction(page, T(\"2. ", 1)[0]
        self.assertIn("InspectCloudObjectsAsync", cloud)
        self.assertNotIn("SetupM365Async", cloud)
        self.assertNotIn("VerifyM365Async", cloud)

    def test_existing_identity_review_compares_and_tests_without_provisioning(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        cloud = FORM.read_text(encoding="utf-8")
        for guard in ("CurrentChosenConfiguredOAuth() != reuse", "output.Client != reuse.Client",
                      "observed.Sha256 != reuse.Certificate.Sha256",
                      "readOnlyReview: reuseReview", "snapshotTime.HasValue || readOnlyReview"):
            self.assertIn(guard, cloud)
        auth = flow.split("private async Task TestChosenPrimaryOAuthAsync()", 1)[1].split("private async Task TestChosenSidecarOAuthAsync()", 1)[0]
        for guard in ('chosen.Certificate.Target != "primary"', "ConfirmDestructive(",
                      "current.Certificate.Sha256 != chosen.Certificate.Sha256",
                      "BuildPrimaryMailboxAuthOnly(", "PrimaryMailboxOfflineClient.ParseAuthOnly(result.StdOut, nonce)",
                      "RequireSameArchiveConnection(endpoint)"):
            self.assertIn(guard, auth)
        self.assertLess(auth.index("ConfirmDestructive("), auth.index("BuildPrimaryMailboxAuthOnly("))
        for forbidden in ("SetupM365Async(", "PrepareAsync(", "BuildLinuxBundle(", "ReadyStateAsync("):
            self.assertNotIn(forbidden, auth)
        self.assertEqual(main.count("ShowExpiredOAuthReuse(page);"), 2)
        self.assertIn("TestChosenPrimaryOAuthAsync, false", main)

    def test_sidecar_auth_binds_expected_certificate_and_separate_receipt(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        client = (FORM.parent / "PrimaryMailboxOfflineClient.cs").read_text(encoding="utf-8")
        section = flow.split("private async Task TestChosenSidecarOAuthAsync()", 1)[1].split("private void ShowExistingOAuthReview", 1)[0]
        for marker in ('chosen.Certificate.Target != "sidecar"', "ConfirmDestructive(",
                       "BuildSidecarOAuthAuthOnly", "chosen.Certificate.Sha256", "ParseSidecarAuthOnly",
                       "RequireSameArchiveConnection(endpoint)", "SidecarAuthOnly"):
            self.assertIn(marker, section)
        self.assertLess(section.index("ConfirmDestructive("), section.index("BuildSidecarOAuthAuthOnly"))
        self.assertIn("TestChosenSidecarOAuthAsync, false", main)
        for guard in ('"SIDECAR_OAUTH_"', 'fields.Count != 9',
                      'Read("CERT_SHA256") != certificateSha', 'Read("NONCE") != nonce',
                      'Read("MAIL_SUBMITTED") != "no"'):
            self.assertIn(guard, client)

    def test_existing_oauth_review_remains_observation_not_apply_authority(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        cloud = FORM.read_text(encoding="utf-8")
        review = flow.split("private void ShowExistingOAuthReview(", 1)[1].split("private void ShowMailPlanProgress", 1)[0]
        for guard in ("CurrentChosenConfiguredOAuth()", "ReferenceEquals(candidate.Selection, chosen)",
                      "TryGetCloudSnapshot(out var cached)", "ReferenceEquals(candidate.Inventory, cached)",
                      "comparison.Sha256 == chosen.Certificate.Sha256", "TimeSpan.FromMinutes(10)",
                      "ReferenceEquals(auth.Selection, chosen)", "mailboxAudit.EnterpriseObjectId",
                      "mailboxAudit!.ScopedConfigurationObserved", "Inbox delivery"):
            self.assertIn(guard, review)
        self.assertIn("Results are not persisted.", review)
        self.assertNotIn("ReadyStateAsync(", review)
        self.assertNotIn("SetupM365Async(", review)
        self.assertNotIn("ApplyAsync(", review)
        self.assertIn("existingOAuthAuthReview = null;", flow)
        self.assertLess(flow.index("PrimaryMailboxOfflineClient.ParseAuthOnly(result.StdOut, nonce)"),
                        flow.index("existingOAuthAuthReview = new(chosen"))
        self.assertIn("existingOAuthCloudReview = null;", cloud)
        self.assertIn("ReferenceEquals(observedInventory, output)", cloud)
        self.assertIn("existingOAuthCloudReview = new(reuse, output, automaticComparison)", cloud)
        self.assertEqual(main.count("ShowExistingOAuthReview(page);"), 2)
        self.assertIn('category is not ("cloud-objects" or "primary-mailbox-auth-only" or "mail-flow-cloud-cached")', main)

    def test_combined_existing_oauth_check_reuses_only_exact_selection_and_explicit_auth(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        cloud = FORM.read_text(encoding="utf-8")
        combined = flow.split("private async Task RunExistingOAuthChecksAsync()", 1)[1]
        for guard in ("CurrentChosenConfiguredOAuth()", "step != 2 || deliveryPhase != 3",
                      "RequireSameArchiveConnection(endpoint)", "ClearExistingOAuthReviewEvidence()",
                      "BuildActiveOAuthCertificateBundle(chosen.Certificate.Target)",
                      "fresh.Tenant != chosen.Tenant", "fresh.Client != chosen.Client",
                      "fresh.Certificate.Target != chosen.Certificate.Target",
                      "fresh.Certificate.Mailbox != chosen.Certificate.Mailbox",
                      "fresh.Certificate.Sha256 != chosen.Certificate.Sha256",
                      "chosenConfiguredOAuth = fresh", "ReferenceEquals(review.Selection, fresh)",
                      "TryGetCloudSnapshot(out var inventory)", "ReferenceEquals(review.Inventory, inventory)",
                      "InspectCloudObjectsCoreAsync(showReport: false)",
                      "TestChosenPrimaryOAuthAsync(showResult: false)",
                      "TestChosenSidecarOAuthAsync(showResult: false)",
                      "ReferenceEquals(auth.Selection, fresh)"):
            self.assertIn(guard, combined)
        self.assertGreaterEqual(combined.count("Guard(fresh);"), 3)
        self.assertLess(combined.index("fresh.Certificate.Sha256 != chosen.Certificate.Sha256"),
                        combined.index("chosenConfiguredOAuth = fresh"))
        self.assertLess(combined.index("InspectCloudObjectsCoreAsync(showReport: false)"),
                        combined.index("TestChosenPrimaryOAuthAsync(showResult: false)"))
        for forbidden in ("tenant.Text =", "existingAppId.Text =", "mailbox.Text =",
                          "SetupM365Async(", "PrepareAsync(", "ReadyStateAsync(", "ApplyAsync("):
            self.assertNotIn(forbidden, combined)
        self.assertIn("RunExistingOAuthChecksAsync, true", main)
        self.assertIn("if (!showReport && (!reuseReview || reuse is null))", cloud)
        self.assertIn("if (showReport)", cloud)
        self.assertEqual(flow.count("if (showResult)"), 2)
        self.assertIn('throw new OperationCanceledException("SMTP AUTH was not approved.");', flow)
        self.assertIn('throw new OperationCanceledException("Sidecar SMTP AUTH was not approved.");', flow)

    def test_sidecar_delivery_route_is_bound_and_read_only(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        section = flow.split("private async Task InspectChosenSidecarDeliveryRouteAsync()", 1)[1]
        for marker in ('chosen.Certificate.Target != "sidecar"', "RequireSameArchiveConnection(endpoint)",
                       "ReferenceEquals(CurrentChosenConfiguredOAuth(), chosen)", "BuildSidecarDeliveryRouteReview",
                       'Read("nonce") != nonce', 'Read("certificate_sha256") != chosen.Certificate.Sha256',
                       "SmtpIngressPort.Supported(port)", 'Read("queue") != "/var/spool/linuxmailrelay365-sidecar"',
                       'root.GetProperty("client_auth_tested").GetBoolean()', 'root.GetProperty("mail_sent").GetBoolean()'):
            self.assertIn(marker, section)
        self.assertIn("InspectChosenSidecarDeliveryRouteAsync, false", main)
        self.assertNotIn("SendTestAsync(", section)
        self.assertNotIn("SetupM365Async(", section)

    def test_initial_linux_scan_observes_only_fixed_oauth_sources(self):
        flow = (FORM.parent / "MainForm.MailFlow.cs").read_text(encoding="utf-8")
        main = (FORM.parent / "MainForm.cs").read_text(encoding="utf-8")
        assets = (FORM.parent / "EmbeddedAssets.cs").read_text(encoding="utf-8")
        scan = flow.split("private async Task DiscoverConfiguredOAuthIdentitiesAsync()", 1)[1].split("private void ShowDetectedOAuthIdentities", 1)[0]
        for guard in ("ClearDetectedOAuthIdentities()", 'inspectedMail?.Mta != "postfix"',
                      "endpoint.HostKeySha256.Length == 0", "discoveredIsolatedRelay == true",
                      "BuildActiveOAuthCertificateBundle(target, discovery: true)",
                      "RequireSameArchiveConnection(endpoint)", "TryCurrentIdentity() != identity",
                      "ACTIVE_OAUTH_DISCOVERY=unobserved", "ActiveOAuthCertificateAudit.Discover"):
            self.assertIn(guard, scan)
        for forbidden in ("tenant.Text =", "existingAppId.Text =", "mailbox.Text =", "SetupM365Async(", "Apply", "PrepareAsync("):
            self.assertNotIn(forbidden, scan)
        self.assertIn("await DiscoverConfiguredOAuthIdentitiesAsync()", main)
        self.assertIn("ShowDetectedOAuthIdentities(page, contentWidth)", main)
        self.assertIn("Use detected Linux OAuth identity...", main)
        self.assertIn("prior.Certificate.Sha256 != found.Certificate.Sha256", flow)
        self.assertIn("TimeSpan.FromMinutes(10)", flow)
        self.assertIn("Endpoint().HostKeySha256 == detectedOAuthHostKey", flow)
        self.assertIn("/etc/postfix/m365-oauth/app.json", assets)
        self.assertIn("/etc/linuxmailrelay365/sidecar-identity/app.json", assets)
        self.assertIn("ACTIVE_OAUTH_DISCOVERY=unobserved", assets)

    def test_smtp_mailbox_audit_exact_identity_and_no_mutation(self):
        source = FORM.read_text(encoding="utf-8")
        shell = SHELL.read_text(encoding="utf-8")
        model = (ROOT / "src/LinuxMailRelay365/CloudObjectsInventory.cs").read_text(encoding="utf-8")
        for marker in ("requestedTransport == 0", "EnterpriseObjectId: Guid enterprise",
                       'psi.ArgumentList.Add("-EnterpriseObjectId")',
                       'psi.ArgumentList.Add("-Mailbox")',
                       "tenantId, clientId, auditMailbox, auditEnterprise",
                       "ValidateMailboxSelection();", "Live authentication not tested"):
            self.assertIn(marker, source)
        for marker in ("Get-TransportConfig -ErrorAction Stop", "Get-Mailbox -Identity $exactMailbox",
                       "Get-CASMailbox -Identity $exactMailbox",
                       "Get-ServicePrincipal -Identity $exactEnterprise.ToString('D')",
                       "Test-ServicePrincipalAuthorization -Identity $exactEnterprise.ToString('D') -Resource $exactMailbox",
                       "([guid]$principal[0].AppId) -eq $exactClient",
                       "([guid]$principal[0].ObjectId) -eq $exactEnterprise",
                       "M365_SMTP_MAILBOX_POLICY_SELF_TEST=pass"):
            self.assertIn(marker, shell)
        self.assertIn("Inconsistent SMTP mailbox audit evidence", model)
        self.assertIn("Missing or unexpected SMTP mailbox audit", model)
        for forbidden in ("Set-CASMailbox ", "Set-TransportConfig ", "New-ServicePrincipal ",
                          "New-ManagementRoleAssignment ", "Remove-ManagementRoleAssignment "):
            self.assertNotIn(forbidden, shell)

    def test_live_cloud_inventory_is_read_only_and_exact_tenant_bound(self):
        source = SHELL.read_text(encoding="utf-8")
        for required in ("Get-InboundConnector", "TenantID",
                         "Connect-ExchangeOnline", "CHANGES_APPLIED=no"):
            self.assertIn(required, source)
        self.assertNotIn("Connect-MgGraph", source)
        self.assertNotIn("Microsoft.Graph.Authentication", source)
        native = (ROOT / "src" / "Microsoft365Auth" / "EntraGraphInventoryClient.cs").read_text(encoding="utf-8")
        self.assertIn("https://graph.microsoft.com/Application.Read.All", (ROOT / "src" / "Microsoft365Auth" / "EntraTenantDiscoveryClient.cs").read_text(encoding="utf-8"))
        self.assertIn("EntraTenantDiscoveryClient.AcquireGraphReadTokenAsync(", native)
        self.assertIn("GuidProperty(root, \"appId\") != appId", native)
        self.assertIn("new CloudCredentialObject(", FORM.read_text(encoding="utf-8"))
        for forbidden in ("New-MgApplication ", "Remove-MgApplication ",
                          "Remove-InboundConnector ", "Set-InboundConnector "):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
