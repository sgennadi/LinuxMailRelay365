using System.Drawing;
using System.Windows.Forms;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private string selectedMailSource = MailFlowIntent.Unknown;
    private string selectedMailScenario = MailScenarioPlanner.Choose;
    private string selectedMailTarget = MailFlowIntent.TargetM365;
    private readonly TextBox alternateUpstreamHost = Field("");
    private readonly TextBox alternateUpstreamPort = Field("587");
    private MailSubmissionEvidence? mailSubmissionEvidence;
    private string? mailSubmissionIdentity;

    private bool HasMailDiscovery()
    {
        string? identity = TryCurrentIdentity();
        return identity is not null &&
            discoveredMailIdentity == identity &&
            inspectedServerIdentity == identity &&
            existingSmtpAuditIdentity == identity &&
            inspectedHostIdentity == identity &&
            inspectedMail is not null &&
            existingSmtpAudit is not null &&
            inspectedHost is not null;
    }

    private static string TranslateMailFlow(int language, string ru, string en, string he) =>
        language == 0 ? ru : language == 2 ? he : en;

    private Label MailFlowText(string text, int width, bool bold = false, bool warning = false)
    {
        return new Label
        {
            AutoSize = true,
            MaximumSize = new Size(Math.Max(240, width), 0),
            Padding = new Padding(10, 8, 10, 8),
            Margin = new Padding(0, 5, 0, 7),
            BackColor = SystemInformation.HighContrast ? SystemColors.Window :
                warning ? UiTheme.WarningSurface : bold ? UiTheme.InfoSurface : Color.White,
            ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText :
                warning ? UiTheme.WarningInk : UiTheme.Navy,
            Font = new Font("Segoe UI", bold ? 11.5f : 10.5f,
                bold ? FontStyle.Bold : FontStyle.Regular),
            Text = text
        };
    }

    // These are actual selectable WinForms cards. There are no generated
    // pictures and no artificial Microsoft 365 "available" statuses.
    private TableLayoutPanel BuildMailFlowCards(
        IReadOnlyList<(string Code, string Title, string Description, string Status,
            bool Preferred, bool Enabled)> options,
        string selected, Action<string> choose)
    {
        int available = Math.Max(340, pageHost.ClientSize.Width - 90);
        int scale = Math.Clamp((int)Math.Round(DeviceDpi / 96.0 * 100), 100, 250);
        bool wide = available >= 940 * scale / 100;
        int columns = wide ? 2 : 1;
        int width = Math.Max(260, (available - (columns - 1) * 14 - 12) / columns);
        int height = (int)Math.Round(132 * scale / 100.0);
        var grid = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = columns, RowCount = 0,
            Width = available, Padding = new Padding(0, 6, 0, 8),
            BackColor = UiTheme.Canvas
        };
        for (int i = 0; i < columns; i++)
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / columns));

        for (int i = 0; i < options.Count; i++)
        {
            var option = options[i];
            bool picked = selected == option.Code;
            var card = new Button
            {
                Width = width, Height = height,
                MinimumSize = new Size(240, height),
                AutoSize = false, Enabled = !busy && option.Enabled,
                TextAlign = ContentAlignment.MiddleLeft,
                FlatStyle = FlatStyle.Flat,
                UseVisualStyleBackColor = false,
                Font = new Font("Segoe UI", 10.5f,
                    picked ? FontStyle.Bold : FontStyle.Regular),
                ForeColor = picked ? Color.White : UiTheme.Navy,
                BackColor = picked ? UiTheme.Accent :
                    option.Enabled ? Color.White : Color.FromArgb(234, 237, 242),
                Margin = new Padding(4, 4, 10, 10),
                Cursor = option.Enabled ? Cursors.Hand : Cursors.Default,
                AccessibleName = option.Title,
                AccessibleDescription = option.Description + ". " + option.Status,
                Text = (picked ? "●  " : option.Preferred ? "★  " : "○  ") +
                    option.Title + Environment.NewLine +
                    option.Status + Environment.NewLine +
                    option.Description
            };
            card.FlatAppearance.BorderColor = picked
                ? UiTheme.Accent : option.Preferred
                    ? Color.FromArgb(51, 140, 99) : Color.FromArgb(205, 215, 230);
            card.FlatAppearance.BorderSize = picked || option.Preferred ? 2 : 1;
            string code = option.Code;
            card.Click += (_, _) => choose(code);
            int row = i / columns;
            if (row >= grid.RowCount)
            {
                grid.RowCount++;
                grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            }
            grid.Controls.Add(card, i % columns, row);
        }
        return grid;
    }

    private Control BuildLiveMailFlowDiagram(bool planOnly = false)
    {
        string mailSource = selectedMailSource;
        string configuredPorts = inspectedHost?.ConfiguredSmtpPortState ?? "";
        if (configuredPorts is "unverified" or "none_configured" or "dynamic_or_unverified")
            configuredPorts = "";
        string? isolatedPort = selectedMailScenario == MailScenarioPlanner.Isolated && !planOnly
            ? isolatedSmtpPort.Text.Trim() : null;
        string mode = selectedMailTarget switch
        {
            MailFlowIntent.TargetCustom => "custom",
            MailFlowIntent.TargetGmail => "google-gmail",
            MailFlowIntent.TargetWorkspace => "google-workspace",
            _ when planOnly => "m365-pending",
            _ => mailTransport.SelectedIndex switch
            {
                1 => "connector", 2 => "direct-send", _ => "oauth2"
            }
        };
        string? customEndpoint = mode is "google-gmail" or "google-workspace"
            ? googleOutboundPort.Text.Trim()
            : selectedMailTarget == MailFlowIntent.TargetCustom &&
              !string.IsNullOrWhiteSpace(alternateUpstreamHost.Text)
                ? alternateUpstreamHost.Text.Trim() + ":" + alternateUpstreamPort.Text.Trim()
                : null;
        bool transportVerified = selectedMailTarget == MailFlowIntent.TargetCustom &&
            customSmtpAuditContext == CurrentCustomSmtpContext() &&
            customSmtpAudit is { Tls: "verified", Tcp: "reachable" };
        var topology = MailScenarioPlanner.Flow(selectedMailScenario,
            inspectedMail?.CurrentRelay, configuredPorts, isolatedPort, mode,
            language.SelectedIndex, mailSource, customEndpoint,
            inspectedMail?.Mta ?? "unknown", transportVerified);

        int maxWidth = Math.Max(320, pageHost.ClientSize.Width - 90);
        int scale = Math.Clamp((int)Math.Round(DeviceDpi / 96.0 * 100), 100, 250);
        bool horizontal = maxWidth > 1020 * scale / 100 && topology.Nodes.Count < 5;
        var flow = new FlowLayoutPanel
        {
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Width = maxWidth, WrapContents = true,
            FlowDirection = horizontal ? FlowDirection.LeftToRight : FlowDirection.TopDown,
            BackColor = Color.FromArgb(238, 246, 253),
            Padding = new Padding(10, 12, 10, 12),
            Margin = new Padding(0, 5, 0, 10)
        };
        int nodeWidth = horizontal
            ? Math.Max(135, (maxWidth - 38 - 37 * (topology.Nodes.Count - 1)) / topology.Nodes.Count)
            : Math.Max(240, maxWidth - 25);
        for (int n = 0; n < topology.Nodes.Count; n++)
        {
            if (n > 0)
            {
                flow.Controls.Add(new Label
                {
                    Text = horizontal ? "→" : "↓",
                    ForeColor = UiTheme.Accent,
                    Font = new Font("Segoe UI", 18f, FontStyle.Bold),
                    Width = horizontal ? 30 : nodeWidth,
                    Height = horizontal ? 70 : 31,
                    TextAlign = ContentAlignment.MiddleCenter,
                    Margin = new Padding(0)
                });
            }
            flow.Controls.Add(new Label
            {
                Text = topology.Nodes[n], Width = nodeWidth,
                Height = (int)Math.Round(80 * scale / 100.0),
                Font = new Font("Segoe UI", 11f, FontStyle.Bold),
                BackColor = Color.White, ForeColor = UiTheme.Navy,
                BorderStyle = BorderStyle.FixedSingle,
                TextAlign = ContentAlignment.MiddleCenter,
                Margin = new Padding(0, 2, 0, 2),
                Padding = new Padding(7),
                AccessibleName = topology.Nodes[n]
            });
        }
        return new TableLayoutPanel
        {
            ColumnCount = 1, AutoSize = true,
            Width = maxWidth,
            Controls = { flow, MailFlowText(topology.Caption, maxWidth,
                warning: selectedMailScenario is MailScenarioPlanner.Rebuild) }
        };
    }

    private bool MailPlanScenarioAvailable()
    {
        if (!HasMailDiscovery() || selectedMailSource == MailFlowIntent.Unknown ||
            !MailFlowIntent.SupportedTarget(selectedMailTarget)) return false;
        string recipients = recipientScope.SelectedIndex switch
        {
            1 => "internal-only", 2 => "external-needed", _ => "unknown"
        };
        return MailFlowIntent.Suggestions(inspectedMail!, existingSmtpAudit!, inspectedHost!,
            discoveredIsolatedRelay, selectedMailSource, recipients, language.SelectedIndex,
            selectedMailTarget).Any(option => option.Code == selectedMailScenario && option.Enabled);
    }

    private MailQuickPlan? CurrentQuickMailPlan()
    {
        if(!HasMailDiscovery() || !mailPlanProviderConfirmed) return null;
        string scope=recipientScope.SelectedIndex switch
        {
            1=>"internal-only",2=>"external-needed",_=>"unknown"
        };
        var decision=MailServerDiscoveryDecision.Assess(inspectedMail,existingSmtpAudit,discoveredIsolatedRelay);
        var options=MailFlowIntent.Suggestions(inspectedMail!,existingSmtpAudit!,inspectedHost!,
            discoveredIsolatedRelay,selectedMailSource,scope,language.SelectedIndex,selectedMailTarget);
        if(inspectedHost!.MtaState!="active" || inspectedHost.Mta!="postfix")return null;
        return MailQuickPlan.Recommend(decision,discoveredIsolatedRelay,selectedMailSource,scope,
            selectedMailTarget,oauthSenderMode.SelectedIndex==1,options);
    }

    private void AddQuickMailPlan(TableLayoutPanel page)
    {
        var recommendation=CurrentQuickMailPlan();
        if(recommendation is null)return;
        var options=MailFlowIntent.Suggestions(inspectedMail!,existingSmtpAudit!,inspectedHost!,
            discoveredIsolatedRelay,selectedMailSource,
            recipientScope.SelectedIndex==1?"internal-only":"external-needed",language.SelectedIndex,selectedMailTarget);
        string topology=options.Single(x=>x.Code==recommendation.Scenario).Name;
        var mode=DeliveryModeOverview.Describe(recommendation.Mode,language.SelectedIndex,oauthSenderMode.SelectedIndex==1);
        int width=Math.Max(260,pageHost.ClientSize.Width-90);
        AddLine(page,UiTheme.Emphasis(T("Рекомендованный план","Recommended configuration","תצורה מומלצת"),width));
        AddLine(page,MailFlowText(topology+Environment.NewLine+mode.Name+" · "+mode.Target+
            Environment.NewLine+mode.Requirements+Environment.NewLine+
            T("Это предварительный вариант. Права tenant, порты, авторизация и доставка ещё не проверены. Ничего не устанавливается.",
              "Planning candidate only. Tenant rights, connectivity, authentication and delivery remain unverified. No installation.",
              "המלצה לתכנון בלבד; הרשאות, חיבור ומסירה טרם אומתו."),width));
        var use=UiTheme.Action(T("Использовать рекомендованный план → итог","Use recommended plan → review","השתמש בתוכנית המומלצת לסיכום"),glyph:"check");
        use.Enabled=!busy;
        string? context=TryCurrentIdentity();
        string source=selectedMailSource,target=selectedMailTarget;
        int audience=recipientScope.SelectedIndex,sender=oauthSenderMode.SelectedIndex;
        use.Click+=(_,_)=>{
            if(busy||step!=1||mailPlanPhase!=4||context is null||TryCurrentIdentity()!=context||
                source!=selectedMailSource||target!=selectedMailTarget||audience!=recipientScope.SelectedIndex||
                sender!=oauthSenderMode.SelectedIndex||CurrentQuickMailPlan()!=recommendation)return;
            // The operator explicitly chose the complete candidate. Preserve
            // ports, passwords, certificates and the selected sender model.
            // Existing transport change handlers invalidate approvals.
            selectedMailScenario=recommendation.Scenario;
            mailTransport.SelectedIndex=recommendation.Mode;
            acceptedDomainApproved.Checked=false;
            connectorApproved.Checked=false;
            previewedTenantConnectorSha=previewedTenantConnectorContext=null;
            SaveRoutingChoices();
            mailPlanPhase=MailPlanReviewPhase;
            RenderPage();
        };
        AddLine(page,use);
    }

    // Only public metadata and a host-key binding are kept in memory.
    // These discovery samples are hints; choosing one always re-reads Linux.
    private readonly Dictionary<string, ConfiguredOAuthIdentity> detectedOAuthIdentities = new(StringComparer.Ordinal);
    private string? detectedOAuthLinuxIdentity;
    private string? detectedOAuthHostKey;
    private DateTimeOffset detectedOAuthAt;
    // Explicitly accepted existing identity; UI convenience only, not a
    // readiness receipt, provisioning approval, or substitute for live AUTH.
    private ConfiguredOAuthIdentity? chosenConfiguredOAuth;
    private string? chosenConfiguredOAuthLinux;
    private string? chosenConfiguredOAuthHostKey;
    // Historical, session-only observations. Never consulted by Apply,
    // ReadyState, the provisioning path, or any delivery authorization.
    private sealed record ExistingOAuthCloudReview(ConfiguredOAuthIdentity Selection,
        CloudObjectsInventory Inventory, ActiveOAuthCertificateAudit? Comparison);
    private sealed record ExistingOAuthAuthReview(ConfiguredOAuthIdentity Selection,
        DateTimeOffset ObservedAt, string RuntimeSha);
    private ExistingOAuthCloudReview? existingOAuthCloudReview;
    private ExistingOAuthAuthReview? existingOAuthAuthReview;

    private void ClearExistingOAuthReviewEvidence()
    {
        existingOAuthCloudReview = null;
        existingOAuthAuthReview = null;
    }

    private void ClearChosenConfiguredOAuth()
    {
        ClearExistingOAuthReviewEvidence();
        chosenConfiguredOAuth = null;
        chosenConfiguredOAuthLinux = chosenConfiguredOAuthHostKey = null;
    }

    private ConfiguredOAuthIdentity? CurrentChosenConfiguredOAuth()
    {
        var chosen = SelectedConfiguredOAuthIdentity();
        if (chosen is null) return null;
        var now = DateTimeOffset.UtcNow;
        return now >= chosen.Certificate.ObservedAt && now - chosen.Certificate.ObservedAt <= TimeSpan.FromMinutes(10)
            ? chosen : null;
    }

    // Exact UI/SSH binding only. A stale selection is NOT current AUTH or
    // Apply evidence. Doctor may use it only to initiate a new read-only
    // Linux observation, then renew CurrentChosenConfiguredOAuth on success.
    private ConfiguredOAuthIdentity? SelectedConfiguredOAuthIdentity()
    {
        var chosen = chosenConfiguredOAuth;
        if (chosen is null || ConfiguredOAuthTarget() != chosen.Certificate.Target ||
            chosenConfiguredOAuthLinux is null || chosenConfiguredOAuthLinux != TryCurrentIdentity() ||
            string.IsNullOrEmpty(chosenConfiguredOAuthHostKey) ||
            Endpoint().HostKeySha256 != chosenConfiguredOAuthHostKey ||
            !Guid.TryParse(tenant.Text.Trim(), out var t) || t != chosen.Tenant ||
            !Guid.TryParse(existingAppId.Text.Trim(), out var c) || c != chosen.Client ||
            !string.Equals(mailbox.Text.Trim(), chosen.Certificate.Mailbox, StringComparison.OrdinalIgnoreCase) ||
            (tenantSelector.SelectedItem is TenantOption selected && selected.Id != chosen.Tenant) ||
            (discoveredTenants.Count > 0 && tenantSelector.SelectedItem is not TenantOption))
            return null;
        return chosen;
    }

    private bool ExistingOAuthReuseRequested() =>
        chosenConfiguredOAuth is not null && ConfiguredOAuthTarget() is not null;

    private void ShowExpiredOAuthReuse(TableLayoutPanel page)
    {
        int width = Math.Max(260, pageHost.ClientSize.Width - 90);
        AddLine(page, MailFlowText(T(
            "Выбран существующий OAuth, но данные устарели или изменились. Повторите чтение Linux. Новый сертификат автоматически не предлагается.",
            "Existing OAuth reuse was selected, but the observation expired or changed. Read Linux again. New certificate provisioning is not selected automatically.",
            "נבחר שימוש חוזר אך התצפית השתנתה או פגה. קראו שוב מלינוקס."), width, warning: true));
        AddAction(page, T("Обновить существующий OAuth...", "Refresh existing OAuth identity...", "רענן זהות OAuth קיימת"),
            ReadConfiguredOAuthIdentityAsync, true, "refresh", "linux-oauth-identity");
        AddAction(page, T("Перейти к созданию нового сертификата...", "Switch to new certificate setup...", "מעבר להגדרת אישור חדש"),
            async () =>
            {
                ClearChosenConfiguredOAuth();
                deliveryPhase = 2;
                RenderPage();
                await AutoProbeCertificateHardwareAsync();
            }, false, "shield", "certificate-new");
    }

    private Task ChooseNewOAuthCertificateAsync()
    {
        ClearChosenConfiguredOAuth();
        RenderPage();
        return AutoProbeCertificateHardwareAsync();
    }

    private void ClearDetectedOAuthIdentities()
    {
        ClearChosenConfiguredOAuth();
        detectedOAuthIdentities.Clear();
        detectedOAuthLinuxIdentity = detectedOAuthHostKey = null;
        detectedOAuthAt = default;
    }

    private bool HasCurrentOAuthDiscovery()
    {
        if (!HasMailDiscovery() || detectedOAuthLinuxIdentity is null ||
            detectedOAuthLinuxIdentity != TryCurrentIdentity() ||
            string.IsNullOrEmpty(detectedOAuthHostKey)) return false;
        var now = DateTimeOffset.UtcNow;
        return now >= detectedOAuthAt && now - detectedOAuthAt <= TimeSpan.FromMinutes(10) &&
            Endpoint().HostKeySha256 == detectedOAuthHostKey;
    }

    private async Task DiscoverConfiguredOAuthIdentitiesAsync()
    {
        ClearDetectedOAuthIdentities();
        if (!HasMailDiscovery() || inspectedMail?.Mta != "postfix") return;
        string? identity = TryCurrentIdentity();
        var endpoint = Endpoint();
        if (identity is null || endpoint.HostKeySha256.Length == 0) return;
        var observations = new Dictionary<string, ConfiguredOAuthIdentity>(StringComparer.Ordinal);
        string[] targets = discoveredIsolatedRelay == true ? ["primary", "sidecar"] : ["primary"];
        foreach (string target in targets)
        {
            try
            {
                var result = await SshRemote.RunRootScriptAsync(endpoint,
                    EmbeddedAssets.BuildActiveOAuthCertificateBundle(target, discovery: true), TimeSpan.FromSeconds(90));
                result.EnsureSuccess();
                RequireSameArchiveConnection(endpoint);
                if (!HasMailDiscovery() || TryCurrentIdentity() != identity) return;
                if (result.StdOut.Trim() == "ACTIVE_OAUTH_DISCOVERY=unobserved") continue;
                observations.Add(target, ActiveOAuthCertificateAudit.Discover(
                    result.StdOut, target, DateTimeOffset.UtcNow));
            }
            catch (Exception ex)
            {
                // No raw receipt or credentials in logs. A failed observation
                // neither proves absence nor invalidates the other MTA facts.
                WriteLine("Configured OAuth discovery (" + target + ") unverified: " + ex.GetType().Name + ".");
            }
        }
        RequireSameArchiveConnection(endpoint);
        if (!HasMailDiscovery() || TryCurrentIdentity() != identity) return;
        foreach (var pair in observations) detectedOAuthIdentities.Add(pair.Key, pair.Value);
        detectedOAuthLinuxIdentity = identity;
        detectedOAuthHostKey = endpoint.HostKeySha256;
        detectedOAuthAt = DateTimeOffset.UtcNow;
        WriteLine("Supported configured OAuth identities observed: " + observations.Count +
            ". Read-only hints; no SMTP AUTH or delivery verified.");
    }

    private void ShowDetectedOAuthIdentities(TableLayoutPanel page, int width)
    {
        if (!HasCurrentOAuthDiscovery() || detectedOAuthIdentities.Count == 0) return;
        AddLine(page, UiTheme.Text(T("Существующий OAuth на Linux", "Existing OAuth on Linux",
            "OAuth קיים בלינוקס"), true));
        foreach (var pair in detectedOAuthIdentities)
        {
            var cert = pair.Value.Certificate;
            AddLine(page, MailFlowText(pair.Key + " · " + cert.Mailbox + Environment.NewLine +
                "Tenant ID: " + pair.Value.Tenant + Environment.NewLine +
                "Client ID: " + pair.Value.Client + Environment.NewLine +
                "Certificate until (UTC): " + cert.ValidUntil.ToString("u"), width));
        }
        AddLine(page, MailFlowText(T(
            "Найденные значения доступны в мастере XOAUTH2. Перед подстановкой программа повторно проверит Linux. Это не проверка Microsoft 365 или доставки.",
            "Detected values are available in the XOAUTH2 wizard. Linux is re-read before filling any fields. This is not Microsoft 365 or delivery verification.",
            "הערכים זמינים באשף XOAUTH2 לאחר בדיקה חוזרת בלינוקס; מסירה טרם אומתה."), width, warning: true));
    }

    private string? ConfiguredOAuthTarget()
    {
        if (!HasMailDiscovery() || inspectedMail?.Mta != "postfix" ||
            selectedMailTarget != MailFlowIntent.TargetM365 || mailTransport.SelectedIndex != 0 ||
            oauthSenderMode.SelectedIndex != 0) return null;
        return selectedMailScenario switch
        {
            MailScenarioPlanner.ReplaceRelay => "primary",
            MailScenarioPlanner.Isolated when discoveredIsolatedRelay == true => "sidecar",
            _ => null
        };
    }

    private async Task ReadConfiguredOAuthIdentityAsync()
    {
        string target = ConfiguredOAuthTarget() ??
            throw new InvalidOperationException("Select a discovered existing Postfix single-mailbox XOAUTH2 route first.");
        string context = TryCurrentIdentity() ?? throw new InvalidOperationException("Discover Linux first.");
        string oldTenant = tenant.Text.Trim(), oldClient = existingAppId.Text.Trim(), oldMailbox = mailbox.Text.Trim();
        object? oldTenantSelection = tenantSelector.SelectedItem;
        bool SameSelection() => TryCurrentIdentity() == context && ConfiguredOAuthTarget() == target &&
            tenant.Text.Trim() == oldTenant && existingAppId.Text.Trim() == oldClient &&
            mailbox.Text.Trim() == oldMailbox && Equals(tenantSelector.SelectedItem, oldTenantSelection);
        var endpoint = Endpoint();
        var reply = await SshRemote.RunRootScriptAsync(endpoint,
            EmbeddedAssets.BuildActiveOAuthCertificateBundle(target), TimeSpan.FromSeconds(150));
        reply.EnsureSuccess();
        RequireSameArchiveConnection(endpoint, allowFirstPin: true);
        if (!SameSelection()) throw new InvalidOperationException("Linux or mail selection changed. Read again.");
        var found = ActiveOAuthCertificateAudit.Discover(reply.StdOut, target, DateTimeOffset.UtcNow);
        // If the initial discovery is still displayed, refuse drift rather
        // than silently choosing a different configured identity.
        if (HasCurrentOAuthDiscovery() && detectedOAuthIdentities.TryGetValue(target, out var prior) &&
            (prior.Tenant != found.Tenant || prior.Client != found.Client ||
             prior.Certificate.Mailbox != found.Certificate.Mailbox ||
             prior.Certificate.Sha256 != found.Certificate.Sha256))
        {
            ClearDetectedOAuthIdentities();
            throw new InvalidOperationException("Configured OAuth identity changed after discovery. Refresh Linux discovery before using it.");
        }
        // Never silently replace a manually entered or previously selected identity.
        if ((oldTenant.Length > 0 && (!Guid.TryParse(oldTenant, out var t) || t != found.Tenant)) ||
            (oldClient.Length > 0 && (!Guid.TryParse(oldClient, out var c) || c != found.Client)) ||
            (oldMailbox.Length > 0 && !string.Equals(oldMailbox, found.Certificate.Mailbox, StringComparison.OrdinalIgnoreCase)) ||
            (oldTenantSelection is TenantOption chosen && chosen.Id != found.Tenant))
            throw new InvalidOperationException("Linux identity conflicts with the selected tenant, app or mailbox. Review and clear the conflicting fields explicitly.");
        var choices = discoveredTenants.Where(x => x.Id == found.Tenant).ToArray();
        if (discoveredTenants.Count > 0 && choices.Length != 1)
            throw new InvalidOperationException("The configured Linux tenant is not an exact match in the discovered tenant list.");
        var certificate = found.Certificate;
        string summary = "Source: " + target + " app.json" + Environment.NewLine +
            "Tenant ID: " + found.Tenant + Environment.NewLine +
            "Client ID: " + found.Client + Environment.NewLine +
            "Mailbox: " + certificate.Mailbox + Environment.NewLine +
            "Certificate valid until (UTC): " + certificate.ValidUntil.ToString("u") + Environment.NewLine +
            "Postfix pipe configuration: " + (certificate.Route.ExpectedConfiguration ? "expected" : "review required") +
            Environment.NewLine + Environment.NewLine +
            T("Использовать эти значения только в мастере? Microsoft 365, подпись, SMTP AUTH и доставка ещё не проверены.",
              "Use these values in the wizard only? Microsoft 365 permissions, signing, SMTP AUTH and delivery remain unverified.",
              "להשתמש בערכים באשף בלבד? הרשאות, חתימה, SMTP ומסירה טרם אומתו.");
        if (MessageBox.Show(this, summary, "LinuxMailRelay365 | Linux OAuth identity",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;
        if (!SameSelection()) throw new InvalidOperationException("Selection changed. Read again.");
        cloudSnapshotSelection = null;
        ClearExistingOAuthReviewEvidence();
        if (choices.Length == 1) tenantSelector.SelectedItem = choices[0];
        tenant.Text = found.Tenant.ToString("D");
        existingAppId.Text = found.Client.ToString("D");
        mailbox.Text = certificate.Mailbox;
        chosenConfiguredOAuth = found;
        chosenConfiguredOAuthLinux = context;
        chosenConfiguredOAuthHostKey = Endpoint().HostKeySha256;
        WriteLine("Configured Linux OAuth identity copied to wizard fields. No key export, cloud write, mail or configuration change.");
        RenderPage();
    }

    private async Task TestChosenPrimaryOAuthAsync()
    {
        await TestChosenPrimaryOAuthAsync(showResult: true);
    }

    private async Task TestChosenPrimaryOAuthAsync(bool showResult,Form? owner=null)
    {
        var chosen = CurrentChosenConfiguredOAuth();
        if (chosen is null || chosen.Certificate.Target != "primary" ||
            !PrimaryMailboxRoutePreview.ValidMailbox(chosen.Certificate.Mailbox))
            throw new InvalidOperationException("Refresh the exact primary OAuth identity before testing.");
        var endpoint = Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint);
            if (CurrentChosenConfiguredOAuth() != chosen)
                throw new InvalidOperationException("Selected OAuth identity expired or changed. Reinspect.");
        }
        Guard();
        if (!ConfirmDestructive("Test Microsoft 365 SMTP AUTH (no mail)",
            "Host: " + endpoint.Host + ":" + endpoint.Port + Environment.NewLine +
            "Tenant: " + chosen.Tenant + Environment.NewLine +
            "Application: " + chosen.Client + Environment.NewLine +
            "Mailbox: " + chosen.Certificate.Mailbox + Environment.NewLine +
            "Authenticate as m365mailer with the installed primary identity. No message, route, service or queue changes. Do not rotate credentials concurrently.",
            PrimaryMailboxOfflineClient.AuthOnly,owner))
            throw new OperationCanceledException("SMTP AUTH was not approved.");
        Guard();
        existingOAuthAuthReview = null;
        // Re-read and compare the chosen public certificate before the live
        // request; the native diagnostic independently validates the runtime.
        var observation = await SshRemote.RunRootScriptAsync(endpoint,
            EmbeddedAssets.BuildActiveOAuthCertificateBundle("primary"), TimeSpan.FromSeconds(150));
        Guard();
        if (observation.ExitCode != 0)
            throw new InvalidOperationException("Active OAuth identity could not be re-read.");
        var current = ActiveOAuthCertificateAudit.Discover(observation.StdOut, "primary", DateTimeOffset.UtcNow);
        if (current.Tenant != chosen.Tenant || current.Client != chosen.Client ||
            current.Certificate.Mailbox != chosen.Certificate.Mailbox ||
            current.Certificate.Sha256 != chosen.Certificate.Sha256)
            throw new InvalidOperationException("Active Linux OAuth identity changed. Refresh the selection.");
        string nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string script = EmbeddedAssets.BuildPrimaryMailboxAuthOnly(chosen.Certificate.Mailbox,
            chosen.Tenant, chosen.Client, nonce, PrimaryMailboxOfflineClient.AuthOnly);
        var result = endpoint.Username == "root"
            ? await SshRemote.ExecuteAsync(endpoint, "bash -s", script, TimeSpan.FromMinutes(9))
            : await SshRemote.RunRootScriptAsync(endpoint, script, TimeSpan.FromMinutes(9));
        Guard();
        if (result.ExitCode != 0)
            throw new InvalidOperationException(result.ExitCode == 2
                ? PrimaryMailboxOfflineClient.ReviewFailureGuidance(result.StdOut) ?? "SMTP AUTH not verified."
                : "SMTP AUTH not verified.");
        string runtime = PrimaryMailboxOfflineClient.ParseAuthOnly(result.StdOut, nonce);
        existingOAuthAuthReview = new(chosen, DateTimeOffset.UtcNow, runtime);
        WriteLine("Primary no-mail SMTP AUTH verified. No route or service change requested.");
        if (showResult)
            MessageBox.Show(owner??this, "SMTP AUTH observed; no mail submitted." + Environment.NewLine +
            "Runtime SHA-256: " + runtime + Environment.NewLine +
            "Not a Postfix pipe or recipient delivery test, or an Apply approval.",
            "LinuxMailRelay365 | SMTP AUTH", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private async Task TestChosenSidecarOAuthAsync()
    {
        await TestChosenSidecarOAuthAsync(showResult: true);
    }

    private async Task TestChosenSidecarOAuthAsync(bool showResult,Form? owner=null)
    {
        var chosen = CurrentChosenConfiguredOAuth();
        if (chosen is null || chosen.Certificate.Target != "sidecar" ||
            !PrimaryMailboxRoutePreview.ValidMailbox(chosen.Certificate.Mailbox))
            throw new InvalidOperationException("Refresh the exact sidecar OAuth identity before testing.");
        var endpoint = Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint);
            if (CurrentChosenConfiguredOAuth() != chosen)
                throw new InvalidOperationException("Selected sidecar identity expired or changed. Reinspect.");
        }
        Guard();
        if (!ConfirmDestructive("Test Sidecar Microsoft 365 SMTP AUTH (no mail)",
            "Host: " + endpoint.Host + ":" + endpoint.Port + Environment.NewLine +
            "Mailbox: " + chosen.Certificate.Mailbox + Environment.NewLine +
            "Tenant: " + chosen.Tenant + Environment.NewLine +
            "Application: " + chosen.Client + Environment.NewLine +
            "Authenticate as m365mailer using the exact installed Sidecar PEM or managed persistent TPM2 identity. Other hardware providers are not supported by this diagnostic. No mail, route, service or queue changes. Do not rotate credentials concurrently.",
            PrimaryMailboxOfflineClient.SidecarAuthOnly,owner))
            throw new OperationCanceledException("Sidecar SMTP AUTH was not approved.");
        Guard();
        existingOAuthAuthReview = null;
        string nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string script = EmbeddedAssets.BuildSidecarOAuthAuthOnly(chosen.Certificate.Mailbox, chosen.Tenant,
            chosen.Client, chosen.Certificate.Sha256, nonce, PrimaryMailboxOfflineClient.SidecarAuthOnly);
        var result = endpoint.Username == "root"
            ? await SshRemote.ExecuteAsync(endpoint, "bash -s", script, TimeSpan.FromMinutes(9))
            : await SshRemote.RunRootScriptAsync(endpoint, script, TimeSpan.FromMinutes(9));
        Guard();
        if (result.ExitCode != 0)
            throw new InvalidOperationException("Sidecar SMTP AUTH not verified. Check the installed PEM or managed TPM2 identity, service access, exact runtime version, Exchange permissions and connectivity. Unmanaged TPM2 and PKCS#11 identities are not supported by this diagnostic.");
        string runtime = PrimaryMailboxOfflineClient.ParseSidecarAuthOnly(result.StdOut, nonce, chosen.Certificate.Sha256);
        existingOAuthAuthReview = new(chosen, DateTimeOffset.UtcNow, runtime);
        WriteLine("Sidecar no-mail SMTP AUTH verified. No route or service change requested.");
        if (showResult)
            MessageBox.Show(owner??this, "Sidecar SMTP AUTH observed; no mail submitted." + Environment.NewLine +
            "Runtime SHA-256: " + runtime + Environment.NewLine +
            "Not a Postfix pipe or inbox delivery test.",
            "LinuxMailRelay365 | SMTP AUTH", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void ShowExistingOAuthReview(TableLayoutPanel page)
    {
        if (!ExistingOAuthReuseRequested()) return;
        int width = Math.Max(260, pageHost.ClientSize.Width - 90);
        var chosen = CurrentChosenConfiguredOAuth();
        AddLine(page, UiTheme.Text(T("Проверки существующего OAuth",
            "Existing OAuth verification", "בדיקות OAuth קיים"), true));
        if (chosen is null)
        {
            AddLine(page, MailFlowText(T("Данные устарели или изменились. Вернитесь к проверке Linux.",
                "Observation expired or changed. Return to Linux identity inspection.",
                "התצפית פגה או השתנתה. חזרו לבדיקת Linux."), width, warning: true));
            return;
        }
        var now = DateTimeOffset.UtcNow;
        string unknown = T("Не проверено", "Not verified", "לא אומת");
        void Row(string name, string value, bool observed = false, bool warning = false) =>
            AddLine(page, UiTheme.Emphasis(name + ": " + value, width, warning: warning, success: observed && !warning));

        bool certificateCurrent = chosen.Certificate.ValidFrom <= now && now < chosen.Certificate.ValidUntil;
        Row(T("Сертификат Linux", "Linux certificate", "אישור Linux"),
            chosen.Certificate.ValidUntil.ToString("u"), certificateCurrent, !certificateCurrent);
        ExistingOAuthCloudReview? review = null;
        if (existingOAuthCloudReview is { } candidate && ReferenceEquals(candidate.Selection, chosen) &&
            TryGetCloudSnapshot(out var cached) && ReferenceEquals(candidate.Inventory, cached))
            review = candidate;
        var comparison = review?.Comparison;
        bool comparisonCurrent = comparison is not null && comparison.Sha256 == chosen.Certificate.Sha256 &&
            now >= comparison.ObservedAt && now - comparison.ObservedAt <= TimeSpan.FromMinutes(10) &&
            now < comparison.ValidUntil;
        string certificateMatch = comparisonCurrent ? comparison!.Status : unknown;
        Row("Entra certificate", certificateMatch, comparisonCurrent && certificateMatch == "match_current",
            comparisonCurrent && certificateMatch != "match_current");
        var mailboxAudit = review?.Inventory.MailboxAudit;
        bool exactAudit = mailboxAudit is not null &&
            string.Equals(mailboxAudit.Mailbox, chosen.Certificate.Mailbox, StringComparison.OrdinalIgnoreCase) &&
            review!.Inventory.ServicePrincipalObjectId == mailboxAudit.EnterpriseObjectId;
        Row("Exchange SMTP AUTH policy / RBAC", exactAudit ?
            mailboxAudit!.EffectivePolicy + " / " + mailboxAudit.SmtpRbac : unknown,
            exactAudit && mailboxAudit!.ScopedConfigurationObserved,
            exactAudit && !mailboxAudit!.ScopedConfigurationObserved);
        bool authObserved = existingOAuthAuthReview is { } auth && ReferenceEquals(auth.Selection, chosen) &&
            now >= auth.ObservedAt && now - auth.ObservedAt <= TimeSpan.FromMinutes(10);
        Row("SMTP AUTH (no mail)", authObserved ?
            T("Наблюдалось", "Observed", "נצפה") :
            unknown, authObserved);
        if (comparisonCurrent)
            Row("Postfix pipe configuration", comparison!.Route.ExpectedConfiguration ?
                "expected (configuration only)" : "review required", false, !comparison.Route.ExpectedConfiguration);
        Row(T("Доставка в почтовый ящик", "Inbox delivery", "מסירה לתיבה"), unknown);
        AddLine(page, MailFlowText(T(
            "Это отдельные наблюдения, а не единое разрешение на установку. Проверка SMTP AUTH не подтверждает работу Postfix или доставку в ящик. Данные не сохраняются после выхода.",
            "These are separate historical observations, not a deployment approval. SMTP AUTH does not prove Postfix routing or inbox delivery. Results are not persisted.",
            "אלו תצפיות נפרדות ולא אישור התקנה. אימות SMTP אינו מוכיח ניתוב או מסירה."), width, warning: true));
    }

    private void ShowMailPlanProgress(TableLayoutPanel page)
    {
        string[] names = [
            T("Обнаружение", "Discovery", "גילוי"),
            T("Источник", "Source", "מקור"),
            T("Провайдер", "Provider", "ספק"),
            T("Получатели", "Recipients", "נמענים"),
            T("Сценарий", "Scenario", "תרחיש"),
            T("Итоговая схема", "Review", "סיכום")
        ];
        int width = Math.Max(260, pageHost.ClientSize.Width - 90);
        int phase = Math.Clamp(mailPlanPhase, 0, names.Length - 1);
        AddLine(page, MailFlowText(T("План почты", "Mail plan", "תוכנית דואר") +
            " · " + (phase + 1) + "/" + names.Length + " · " + names[phase], width, bold: true));
        AddLine(page, MailFlowText(string.Join("  →  ", names.Select((name, index) =>
            index == phase ? "[" + name + "]" : name)), width));
    }

    private void ShowMailPlanSummary(TableLayoutPanel page)
    {
        int l = language.SelectedIndex;
        int width = Math.Max(260, pageHost.ClientSize.Width - 90);
        string provider = selectedMailTarget switch
        {
            MailFlowIntent.TargetGmail => "Gmail",
            MailFlowIntent.TargetWorkspace => "Google Workspace",
            MailFlowIntent.TargetCustom => T("Другой SMTP", "Custom SMTP", "SMTP אחר"),
            _ => "Microsoft 365"
        };
        if (selectedMailScenario == MailScenarioPlanner.Keep)
            provider = T("Текущий relay без изменений", "Current relay unchanged", "הממסר הקיים ללא שינוי");
        string recipients = recipientScope.SelectedIndex switch
        {
            1 => T("Только внутренние", "Internal only", "פנימיים בלבד"),
            2 => T("Внутренние и внешние", "Internal and external", "פנימיים וחיצוניים"),
            _ => T("Пока не определены", "Not yet determined", "טרם נקבע")
        };
        string scenario = T("Не выбран", "Not selected", "טרם נבחר");
        if (HasMailDiscovery())
        {
            var options = MailFlowIntent.Suggestions(inspectedMail!, existingSmtpAudit!, inspectedHost!,
                discoveredIsolatedRelay, selectedMailSource,
                recipientScope.SelectedIndex == 1 ? "internal-only" :
                recipientScope.SelectedIndex == 2 ? "external-needed" : "unknown",
                l, selectedMailTarget);
            scenario = options.FirstOrDefault(option => option.Code == selectedMailScenario)?.Name ?? scenario;
        }
        AddLine(page, UiTheme.Text(T("Что выбрано", "Selected mail plan", "התוכנית שנבחרה"), true));
        AddLine(page, MailFlowText(
            T("Источник", "Source", "מקור") + ": " + MailFlowIntent.SourceLabel(selectedMailSource, l) + Environment.NewLine +
            T("Текущий relay", "Current relay", "ממסר נוכחי") + ": " +
                (HasMailDiscovery() ? inspectedMail?.CurrentRelay ?? "unverified" : "unverified") + Environment.NewLine +
            T("Целевой провайдер", "Target provider", "ספק יעד") + ": " + provider + Environment.NewLine +
            T("Получатели", "Recipients", "נמענים") + ": " + recipients + Environment.NewLine +
            T("Сценарий", "Scenario", "תרחיש") + ": " + scenario, width));
        AddLine(page, MailFlowText(T(
            "Это план, а не изменение сервера. Параметры провайдера и проверки выполняются на следующих этапах. Входящие порты не изменяются автоматически.",
            "This is a plan, not a server change. Provider settings and checks follow on the next steps. Inbound ports are not changed automatically.",
            "זו תוכנית בלבד. הגדרות הספק יופיעו בשלבים הבאים; היציאות לא ישתנו אוטומטית."), width, warning: true));
    }

    // -1 is provider/advanced configuration on the delivery step.
    // Mini-wizard pages expose only their own decision and never apply.
    private void ShowMailFlowPlanner(TableLayoutPanel page, int phase = -1,
        bool providerChecksOnly = false, bool advancedOnly = false)
    {
        int languageIndex = language.SelectedIndex;
        int width = Math.Max(300, pageHost.ClientSize.Width - 90);
        if (!HasMailDiscovery())
        {
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Сначала выполните read-only проверку Linux. Пока тип MTA, сокеты и ограничения SMTP не подтверждены, варианты настройки скрыты.",
                "Inspect Linux first (read-only). Mail route choices remain hidden until the current MTA, listeners and SMTP policy have been checked.",
                "יש לבדוק תחילה את Linux; אפשרויות ההגדרה מוסתרות עד השלמת הבדיקה."),
                width, warning: true));
            return;
        }
        var inventory = inspectedMail!;
        var audit = existingSmtpAudit!;
        var host = inspectedHost!;

        if (phase == 1)
        {
            AddLine(page, UiTheme.Text(TranslateMailFlow(languageIndex,
                "Для чего вам нужна исходящая почта?",
                "What will generate outgoing mail?",
                "מהו מקור הדואר היוצא?"), true));
            if (mailSubmissionIdentity == TryCurrentIdentity() && mailSubmissionEvidence is not null)
                AddLine(page, MailFlowText(mailSubmissionEvidence.Brief(languageIndex), width));
            else
                AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                    "Фактические локальные источники не установлены. Выбор ниже описывает вашу цель, а не результаты автоматического обнаружения пользователей.",
                    "Actual message producers are not established. Your selection below is an intended use, not proof that users or jobs are mailing.",
                    "מקורות הדואר בפועל לא אומתו; הבחירה היא כוונה בלבד."),
                    width));

            var sources = new[]
            {
                MailFlowIntent.Local, MailFlowIntent.Jobs,
                MailFlowIntent.Smtp, MailFlowIntent.Mixed
            }.Select(code => (
                Code: code,
                Title: MailFlowIntent.SourceLabel(code, languageIndex),
                Description: TranslateMailFlow(languageIndex,
                    "Сначала только выбор задачи — ничего не изменяется.",
                    "Select the intended workload; nothing changes yet.",
                    "בחרו את סוג העבודה; לא יבוצעו שינויים."),
                Status: selectedMailSource == code
                    ? TranslateMailFlow(languageIndex, "Выбрано", "Selected", "נבחר")
                    : TranslateMailFlow(languageIndex, "Выберите", "Choose", "בחר"),
                Preferred: false,
                Enabled: true
            )).ToArray();
            AddLine(page, BuildMailFlowCards(sources, selectedMailSource, code =>
            {
                if (code == selectedMailSource) return;
                selectedMailSource = code;
                selectedMailScenario = MailScenarioPlanner.Choose;
                SaveRoutingChoices();
                RenderPage();
            }));
        }
        if (phase == 1) return;
        if (selectedMailSource == MailFlowIntent.Unknown)
        {
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Выберите источник почты. Затем мастер предложит варианты на основе обнаруженного MTA и ваших требований.",
                "Choose a mail source. Then the wizard will propose routes based on discovered Linux facts and your requirements.",
                "בחרו מקור דואר ולאחר מכן יוצגו אפשרויות."), width));
            return;
        }

        if (phase == 2)
        {
            AddLine(page, UiTheme.Text(TranslateMailFlow(languageIndex,
                "Куда должна уходить почта?",
                "Where should outbound mail go?",
                "לאן לשלוח דואר יוצא?"), true));
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Текущий обнаруженный relay и выбранный целевой провайдер — разные параметры. Выберите желаемого провайдера. Gmail, Google Workspace и другой SMTP не требуют Microsoft 365 Tenant ID.",
                "The detected current relay and the intended provider are separate. Choose the desired destination. Gmail, Google Workspace and another SMTP server do not require a Microsoft 365 Tenant ID.",
                "הממסר הנוכחי והספק הרצוי הם הגדרות נפרדות. Gmail, Google Workspace ושרת SMTP אחר אינם דורשים Microsoft 365 Tenant ID."), width));
            var targetChoices = new[]
            {
                (Code: MailFlowIntent.TargetM365,
                 Title: "Microsoft 365",
                 Description: TranslateMailFlow(languageIndex,
                     "XOAUTH2, SMTP Connector или Direct Send — после проверки tenant.",
                     "XOAUTH2, SMTP Connector or Direct Send — after tenant verification.",
                     "XOAUTH2, Connector או Direct Send לאחר אימות."),
                 Status: TranslateMailFlow(languageIndex,
                     "Требуется проверка M365", "Requires M365 verification", "נדרשת בדיקת M365"),
                 Preferred: false, Enabled: true),
                (Code: MailFlowIntent.TargetGmail,
                 Title: "Gmail SMTP · smtp.gmail.com",
                 Description: TranslateMailFlow(languageIndex,
                     "Отправка через Google-аккаунт: 587 STARTTLS или 465 TLS, сейчас App Password; OAuth2 ещё не реализован.",
                     "Google account submission: 587 STARTTLS or 465 TLS, App Password currently supported; OAuth2 not yet implemented.",
                     "שליחה דרך חשבון Google עם TLS."),
                 Status: TranslateMailFlow(languageIndex,
                     "Проверить порты и учётные данные", "Check TLS and credentials", "בדיקת TLS והרשאות"),
                 Preferred: false, Enabled: true),
                (Code: MailFlowIntent.TargetWorkspace,
                 Title: "Google Workspace SMTP Relay",
                 Description: TranslateMailFlow(languageIndex,
                     "smtp-relay.gmail.com · 25/465/587. Авторизация по IP или SMTP AUTH после проверки Admin Console.",
                     "smtp-relay.gmail.com · 25/465/587. Authorized IP or SMTP AUTH per Workspace Admin Console.",
                     "ממסר Google Workspace בכפוף למדיניות הארגון."),
                 Status: TranslateMailFlow(languageIndex,
                     "Проверить IP/TLS и правила Google", "Check IP/TLS and Google policy", "בדיקת IP/TLS"),
                 Preferred: false, Enabled: true),
                (Code: MailFlowIntent.TargetCustom,
                 Title: TranslateMailFlow(languageIndex,
                     "Другой SMTP-сервер", "Another SMTP server / smarthost", "שרת SMTP אחר"),
                 Description: TranslateMailFlow(languageIndex,
                     "Укажите сервер и исходящий порт. DNS, TLS и необязательную SMTP AUTH можно проверить без отправки письма.",
                     "Specify an outbound server and port. Read-only DNS/TLS and optional SMTP AUTH checks do not send mail.",
                     "בחרו שרת ויציאה. תכנון בלבד."),
                 Status: TranslateMailFlow(languageIndex,
                     "Нет автоматической установки", "No automatic deployment", "ללא התקנה אוטומטית"),
                 Preferred: false, Enabled: true)
            };
            AddLine(page, BuildMailFlowCards(targetChoices, mailPlanProviderConfirmed ? selectedMailTarget : "", code =>
            {
                mailPlanProviderConfirmed = true;
                selectedMailTarget = code;
                googleAppPassword.Clear(); // Never carry Google credentials between destinations.
                customSmtpPassword.Clear(); // Never retain a custom SMTP secret after a target change.
                customSmtpAudit = null;
                customSmtpAuditContext = null;
                customRoutePreview = null;
                customRoutePreviewContext = null;
                if (code == MailFlowIntent.TargetGmail && googleOutboundPort.Text.Trim() == "25")
                    googleOutboundPort.Text = "587";
                googleSmtpAudit = null;
                googleSmtpAuditIdentity = null;
                selectedMailScenario = MailScenarioPlanner.Choose;
                SaveRoutingChoices();
                RenderPage();
            }));
        }
        if (phase == 2) return;
        if (phase == -1 && IsGoogleTarget && !advancedOnly)
            ShowGoogleSmtpChecks(page);
        if (phase == -1 && selectedMailTarget == MailFlowIntent.TargetCustom && !advancedOnly)
        {
            AddField(page, TranslateMailFlow(languageIndex,
                "Исходящий SMTP-сервер (FQDN / IPv4)",
                "Outbound SMTP server (FQDN / IPv4)", "שרת SMTP יוצא"),
                alternateUpstreamHost);
            AddField(page, TranslateMailFlow(languageIndex,
                "Исходящий TCP-порт (это НЕ входящий порт Linux)",
                "Outbound TCP port (NOT a Linux inbound port)", "יציאה יוצאת TCP"),
                alternateUpstreamPort);
            ShowCustomSmtpChecks(page, width, languageIndex);
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Для активного основного Postfix доступен защищённый Custom SMTP Preview/Apply. Exim/Sendmail и сложные маршруты не меняются автоматически.",
                "Guarded Custom SMTP Preview/Apply is available for an active primary Postfix. Exim/Sendmail and advanced routing remain read-only.",
                "בדיקות זמינות, אך שינוי אוטומטי של Postfix אינו נתמך עדיין."),
                width, warning: true));
        }
        if (providerChecksOnly) return;
        if (phase == 4)
        {
            AddLine(page, UiTheme.Text(TranslateMailFlow(languageIndex,
                "Как поступить с текущей конфигурацией?",
                "What should happen to the current mail configuration?",
                "מה לעשות עם תצורת הדואר הקיימת?"), true));
        }
        string recipients = recipientScope.SelectedIndex switch
        {
            1 => "internal-only", 2 => "external-needed", _ => "unknown"
        };
        var suggestions = MailFlowIntent.Suggestions(inventory, audit, host,
            discoveredIsolatedRelay, selectedMailSource, recipients, languageIndex,
            selectedMailTarget);
        if (phase == 4)
        {
            AddQuickMailPlan(page);
            var choices = suggestions.Select(x => (
                x.Code, x.Name, x.Detail, x.Status, x.Preferred, x.Enabled)).ToArray();
            AddLine(page, BuildMailFlowCards(choices, selectedMailScenario, code =>
            {
                selectedMailScenario = code;
                SaveRoutingChoices();
                RenderPage();
            }));
        }
        if (phase == 4) return;
        if (phase == -1)
        {
            // All existing technical tools remain available here.
            ShowAdvancedConditionalRoutingPlanner(page, width, languageIndex);
            ShowConditionalRecovery(page, width, languageIndex);
            ShowConditionalOfflineActions(page, width, languageIndex);
            ShowMultiTransportActions(page, width, languageIndex);
        }
        if (selectedMailScenario == MailScenarioPlanner.Choose)
        {
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Выберите сценарий, чтобы увидеть схему с вашими реальными параметрами. Ни один сценарий не запускает установку автоматически.",
                "Select a scenario to see a diagram containing real detected values. Choosing a card never installs or changes mail.",
                "בחרו מסלול לצפייה בתרשים לפי הנתונים שהתגלו."), width));
            return;
        }

        var chosen = suggestions.FirstOrDefault(x => x.Code == selectedMailScenario);
        if (chosen is null || !chosen.Enabled)
        {
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Выбранный сценарий больше не подтверждается текущей проверкой. Выполните повторный анализ и выберите другой.",
                "The previously selected scenario is no longer supported by current evidence. Reinspect and select another.",
                "האפשרות שנבחרה אינה נתמכת עוד. יש לבדוק מחדש."), width, warning: true));
            return;
        }
        AddLine(page, UiTheme.Text(TranslateMailFlow(languageIndex,
            "Предпросмотр маршрута (это не установка)",
            "Selected mail flow (preview only)",
            "תצוגה מקדימה של ניתוב הדואר"), true));
        AddLine(page, BuildLiveMailFlowDiagram(planOnly: phase == MailPlanReviewPhase));
        if (chosen.RequiresSeparatePort)
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Только для отдельного SMTP экземпляра понадобится собственный входящий порт. Он выбирается позже после проверки свободных портов.",
                "Only an independent SMTP instance needs a new inbound port. Choose it after a live port conflict check.",
                "רק ממסר עצמאי דורש יציאה נכנסת חדשה."), width));
        if (selectedMailScenario is MailScenarioPlanner.ReplaceRelay or MailScenarioPlanner.Rebuild)
            AddLine(page, MailFlowText(TranslateMailFlow(languageIndex,
                "Важно: замена upstream и полная переустановка — разные операции. Для замены upstream не нужен новый входящий SMTP-порт. Этот выбор пока фиксирует план; запуск изменения требует отдельного проверенного действия.",
                "Changing an upstream route and rebuilding the MTA are different operations. Upstream migration requires NO new inbound port. This is an intent preview; execution needs a separately verified operation.",
                "שינוי ניתוב יוצא אינו דורש יציאה חדשה, ושונה מהתקנה מחדש."), width, warning: true));
    }

    private void AddUnverifiedM365Capabilities(TableLayoutPanel page)
    {
        if (IsGoogleTarget)
        {
            AddLine(page, MailFlowText(TranslateMailFlow(language.SelectedIndex,
                "Google SMTP: проверка портов и App Password не подтверждает право отправлять письма с любого адреса и не меняет Postfix. Сначала подтвердите настройки Google и активный исходящий маршрут.",
                "Google SMTP port and credential checks do not prove permitted sender addresses or modify Postfix. Confirm Google service policy and the active route before applying.",
                "בדיקת יציאות וסיסמה אינה משנה Postfix או מאמתת משלוח."),
                Math.Max(300, pageHost.ClientSize.Width - 90), warning: true));
            return;
        }
        if (selectedMailTarget == MailFlowIntent.TargetCustom)
        {
            AddLine(page, MailFlowText(TranslateMailFlow(language.SelectedIndex,
                "Проверка Custom SMTP не подтверждает права отправителя или реальную доставку. Изменение основного Postfix требует отдельного Preview, backup и подтверждения.",
                "Custom SMTP checks do not prove sender authorization or delivery. Primary Postfix migration requires separate Preview, backup and explicit approval.",
                "ממסר SMTP אחר טרם אומת; יש לבדוק TLS והרשאות."),
                Math.Max(300, pageHost.ClientSize.Width - 90), warning: true));
            return;
        }
        if (!HasMailDiscovery() || selectedMailScenario is MailScenarioPlanner.Choose or MailScenarioPlanner.Keep)
            return;
        int l = language.SelectedIndex;
        int width = Math.Max(300, pageHost.ClientSize.Width - 90);
        AddLine(page, UiTheme.Text(TranslateMailFlow(l,
            "Microsoft 365 — что реально подтверждено?",
            "Microsoft 365 — what has actually been verified?",
            "Microsoft 365 — מה אומת בפועל?"), true));
        bool hasSnapshot = TryGetCloudSnapshot(out var cloud);
        if (hasSnapshot)
        {
            int enabledConnectors = cloud.Connectors.Count(x => x.Enabled);
            int validCertificates = cloud.Certificates.Count(x =>
                x.ValidFrom <= DateTimeOffset.UtcNow && x.ValidUntil > DateTimeOffset.UtcNow);
            AddLine(page, MailFlowText(TranslateMailFlow(l,
                "Сохранённый обзор tenant (только чтение): ",
                "Cached tenant observation (read-only): ",
                "תצפית tenant שמורה לקריאה בלבד: ") +
                cloudSnapshotTime.ToLocalTime().ToString("g") + Environment.NewLine +
                "Entra app: " + cloud.ApplicationStatus +
                " · cert(s): " + validCertificates +
                " · enabled Connector(s): " + enabledConnectors +
                Environment.NewLine + TranslateMailFlow(l,
                    "Обнаруженные объекты — это ещё не доказательство SMTP.SendAsApp, SMTP AUTH, совпадения исходящего IP или доставки.",
                    "Detected objects do not prove SMTP.SendAsApp, SMTP AUTH policy, egress IP matching or message delivery.",
                    "עצמים שנמצאו אינם הוכחה להרשאות או למסירת דואר."),
                width));
        }
        else
            AddLine(page, MailFlowText(TranslateMailFlow(l,
                "Нет актуального обзора Microsoft 365 для выбранной конфигурации.",
                "No reusable Microsoft 365 observation for this exact selection.",
                "אין תצפית עדכנית עבור הבחירה הנוכחית."), width));
        if (hasSnapshot)
            AddAction(page, TranslateMailFlow(l,
                "Открыть сохранённый обзор (без входа)",
                "Open cached inventory (no sign-in)",
                "פתח מלאי שמור ללא כניסה"),
                OpenCloudSnapshotAsync, false, "cloud", "mail-flow-cloud-cached");

        AddLine(page, MailFlowText(TranslateMailFlow(l,
            "XOAUTH2: проверить разрешения приложения и mailbox, SMTP AUTH и TCP 587. Connector: проверить действующий Inbound Connector и IP/TLS, TCP 25. Direct Send: проверить accepted domain, MX и исходящий TCP 25; только внутренние получатели. Ни один режим не считается доступным по одному обнаружению объектов.",
            "XOAUTH2: verify app/mailbox grants, SMTP AUTH and outbound 587. Connector: verify enabled inbound connector, public IP/TLS identity and outbound 25. Direct Send: check accepted domain, MX and outbound 25; internal recipients only. Inventory alone cannot prove route readiness.",
            "יש לאמת הרשאות XOAUTH2, Connector או Direct Send בנפרד מבדיקת Linux."),
            width, warning: true));
        AddAction(page, hasSnapshot ? TranslateMailFlow(l,
            "Обновить объекты Microsoft 365 (вход администратора)",
            "Refresh Microsoft 365 objects (admin sign-in)",
            "רענן אובייקטים של Microsoft 365 עם כניסת מנהל") : TranslateMailFlow(l,
            "Проверить объекты Microsoft 365 (вход администратора)",
            "Inspect Microsoft 365 objects (admin sign-in)",
            "בדיקת Microsoft 365 עם כניסת מנהל"),
            InspectCloudObjectsAsync, false, "cloud", "mail-flow-cloud-check");
    }

    private async Task RunExistingOAuthChecksAsync()
    {
        // A combined check is a sequence of independent observations. It
        // neither grants permissions nor approves a route change or delivery.
        var chosen = CurrentChosenConfiguredOAuth();
        if (step != 2 || deliveryPhase != 3 || chosen is null)
            throw new InvalidOperationException("Select the existing OAuth identity in the delivery wizard first.");
        var endpoint = Endpoint();
        void Guard(ConfiguredOAuthIdentity expected)
        {
            RequireSameArchiveConnection(endpoint);
            if (step != 2 || deliveryPhase != 3 ||
                !ReferenceEquals(CurrentChosenConfiguredOAuth(), expected))
                throw new InvalidOperationException("OAuth selection changed or expired. Refresh it before continuing.");
        }
        Guard(chosen);
        ClearExistingOAuthReviewEvidence();
        cloudSnapshotSelection = null;
        WriteLine("Existing OAuth check 1/3: re-reading the selected Linux identity and public certificate.");
        var reply = await SshRemote.RunRootScriptAsync(endpoint,
            EmbeddedAssets.BuildActiveOAuthCertificateBundle(chosen.Certificate.Target), TimeSpan.FromSeconds(150));
        Guard(chosen);
        if (reply.ExitCode != 0)
            throw new InvalidOperationException("Existing Linux OAuth identity could not be re-read.");
        var fresh = ActiveOAuthCertificateAudit.Discover(reply.StdOut, chosen.Certificate.Target, DateTimeOffset.UtcNow);
        if (fresh.Tenant != chosen.Tenant || fresh.Client != chosen.Client ||
            fresh.Certificate.Target != chosen.Certificate.Target ||
            fresh.Certificate.Mailbox != chosen.Certificate.Mailbox ||
            fresh.Certificate.Sha256 != chosen.Certificate.Sha256)
            throw new InvalidOperationException("Existing Linux identity or certificate changed. Review and select it again.");
        // Refresh the observation clock only for the exact accepted identity;
        // never overwrite tenant, client, mailbox, or route selection fields.
        chosenConfiguredOAuth = fresh;
        Guard(fresh);
        WriteLine("Existing OAuth check 2/3: Microsoft 365 read-only inspection and certificate comparison.");
        await InspectCloudObjectsCoreAsync(showReport: false);
        Guard(fresh);
        if (existingOAuthCloudReview is not { } review || !ReferenceEquals(review.Selection, fresh) ||
            !TryGetCloudSnapshot(out var inventory) || !ReferenceEquals(review.Inventory, inventory))
            throw new InvalidOperationException("Exact Microsoft 365 inventory could not be established. Review the partial results.");
        if (review.Comparison is null || review.Comparison.Status != "match_current" ||
            review.Inventory.MailboxAudit?.ScopedConfigurationObserved != true)
            WriteLine("Cloud certificate or mailbox configuration still requires review. A no-mail AUTH check is independent.");
        WriteLine("Existing OAuth check 3/3: separate approval for the selected no-mail SMTP AUTH diagnostic.");
        if (fresh.Certificate.Target == "primary")
            await TestChosenPrimaryOAuthAsync(showResult: false);
        else if (fresh.Certificate.Target == "sidecar")
            await TestChosenSidecarOAuthAsync(showResult: false);
        else
            throw new InvalidOperationException("Unsupported OAuth target.");
        Guard(fresh);
        if (existingOAuthAuthReview is not { } auth || !ReferenceEquals(auth.Selection, fresh))
            throw new InvalidOperationException("SMTP AUTH remains unverified.");
        WriteLine("Combined observations completed. Review individual results; no mail, provisioning or route change was requested.");
    }


    private async Task InspectChosenSidecarDeliveryRouteAsync()
    {
        var chosen = CurrentChosenConfiguredOAuth();
        if (chosen is null || chosen.Certificate.Target != "sidecar")
            throw new InvalidOperationException("Select the exact installed Sidecar OAuth identity first.");
        var endpoint = Endpoint();
        void Guard()
        {
            RequireSameArchiveConnection(endpoint);
            if (!ReferenceEquals(CurrentChosenConfiguredOAuth(), chosen))
                throw new InvalidOperationException("Sidecar selection changed or expired.");
        }
        Guard();
        string nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string script = EmbeddedAssets.BuildSidecarDeliveryRouteReview(chosen.Certificate.Mailbox,
            chosen.Tenant, chosen.Client, chosen.Certificate.Sha256, nonce);
        var result = endpoint.Username == "root"
            ? await SshRemote.ExecuteAsync(endpoint, "bash -s", script, TimeSpan.FromMinutes(9))
            : await SshRemote.RunRootScriptAsync(endpoint, script, TimeSpan.FromMinutes(9));
        Guard();
        if (result.ExitCode != 0)
            throw new InvalidOperationException("Sidecar route unverified. Check the installed isolated queue, exact listener owner, ingress policy and OAuth runtime. No mail sent.");
        using var doc = PrimaryMailboxDeliveryClient.Document(result.StdOut);
        var root = doc.RootElement;
        PrimaryMailboxDeliveryClient.Exact(root, "status", "nonce", "certificate_sha256", "port",
            "queue", "ingress", "greeting", "route_sha256", "mail_sent", "client_auth_tested", "changes_applied");
        string Read(string field) => PrimaryMailboxDeliveryClient.Read(root, field);
        int port = root.GetProperty("port").GetInt32();
        string ingress = Read("ingress"), greeting = Read("greeting");
        if (Read("status") != "sidecar_route_observed" || Read("nonce") != nonce ||
            Read("certificate_sha256") != chosen.Certificate.Sha256 || !SmtpIngressPort.Supported(port) ||
            Read("queue") != "/var/spool/linuxmailrelay365-sidecar" ||
            ingress is not ("private_no_client_auth" or "client_tls_auth_required") ||
            greeting is not ("starttls_offered" or "plaintext_greeting") ||
            (ingress == "client_tls_auth_required" && greeting != "starttls_offered") ||
            !PrimaryMailboxOfflineClient.IsSha(Read("route_sha256")) || root.GetProperty("mail_sent").GetBoolean() ||
            root.GetProperty("client_auth_tested").GetBoolean() || root.GetProperty("changes_applied").GetBoolean())
            throw new InvalidDataException("Sidecar route observation did not match the selected identity.");
        string policy = ingress == "client_tls_auth_required"
            ? "Mandatory TLS and client AUTH configured; client login / certificate trust NOT tested. Anonymous submission is not allowed."
            : "Private trusted-network ingress without client AUTH; do not expose to the Internet.";
        string summary = "Installed port: " + port + Environment.NewLine +
            "Separate queue: /var/spool/linuxmailrelay365-sidecar" + Environment.NewLine +
            "Loopback listener: matching Sidecar master observed" + Environment.NewLine +
            "Ingress: " + policy + Environment.NewLine + "EHLO: " + greeting + Environment.NewLine +
            "No envelope, message, client AUTH or configuration change. Inbox delivery not verified.";
        WriteLine(summary);
        MessageBox.Show(this, summary, "LinuxMailRelay365 | Sidecar delivery route",
            MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

}
