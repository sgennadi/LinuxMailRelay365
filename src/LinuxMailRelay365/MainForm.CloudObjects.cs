using System.Diagnostics;
using System.Drawing;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft365Auth;

namespace LinuxMailRelay365;

internal sealed partial class MainForm
{
    private CloudObjectsInventory? lastReadOnlyCloudInventory;
    private string? lastReadOnlyCloudLinuxIdentity;
    // Display-only evidence. Never use it to authorize a cloud write or SMTP cutover.
    private sealed record CloudSnapshotSelection(string Linux, Guid Tenant, Guid? Client,
        string Connector, string Bootstrap, string Mailbox, int Transport, string Scenario);
    private CloudSnapshotSelection? cloudSnapshotSelection;
    private DateTimeOffset cloudSnapshotTime;
    private CloudSnapshotSelection? CurrentCloudSnapshotSelection()
    {
        if (!HasMailDiscovery() || selectedMailTarget != MailFlowIntent.TargetM365 ||
            selectedMailScenario is MailScenarioPlanner.Choose or MailScenarioPlanner.Keep ||
            TryCurrentIdentity() is not string linux ||
            !Guid.TryParse(tenant.Text.Trim(), out var id) || id == Guid.Empty ||
            (tenantSelector.SelectedItem is TenantOption option && option.Id != id) ||
            (discoveredTenants.Count > 1 && tenantSelector.SelectedItem is not TenantOption))
            return null;
        Guid? client = null;
        string field = existingAppId.Text.Trim();
        if (field.Length > 0)
        {
            if (!Guid.TryParse(field, out var chosen) || chosen == Guid.Empty) return null;
            client = chosen;
        }
        else if (File.Exists(StatePath(id)))
        {
            // An implicit application hint can change outside this view.
            // Reuse only exact explicit apps or truly connector-only selections.
            return null;
        }
        return new(linux, id, client, outboundConnectorName.Text.Trim(),
            entraSignInClientId.Text.Trim(), mailbox.Text.Trim().ToLowerInvariant(),
            mailTransport.SelectedIndex, selectedMailScenario);
    }
    private bool TryGetCloudSnapshot(out CloudObjectsInventory inventory)
    {
        inventory = null!;
        var now = DateTimeOffset.UtcNow;
        if (lastReadOnlyCloudInventory is not { } cached ||
            cloudSnapshotSelection is not { } selection ||
            now < cloudSnapshotTime || now - cloudSnapshotTime > TimeSpan.FromMinutes(10) ||
            CurrentCloudSnapshotSelection() != selection ||
            cached.Tenant != selection.Tenant || cached.Client != selection.Client)
            return false;
        inventory = cached;
        return true;
    }
    private Task OpenCloudSnapshotAsync()
    {
        if (!TryGetCloudSnapshot(out var cached))
            throw new InvalidOperationException("Cloud observation expired or selection changed. Refresh Microsoft 365 inventory.");
        ShowCloudObjectInventory(cached, cloudSnapshotTime);
        if (!IsDisposed) RenderPage();
        return Task.CompletedTask;
    }
    private async Task InspectCloudObjectsAsync()
    {
        await InspectCloudObjectsCoreAsync(showReport: true);
    }

    private async Task InspectCloudObjectsCoreAsync(bool showReport)
    {
        existingOAuthCloudReview = null;
        cloudSnapshotSelection = null;
        if (selectedMailTarget != MailFlowIntent.TargetM365 ||
            selectedMailScenario is MailScenarioPlanner.Choose or MailScenarioPlanner.Keep)
            throw new InvalidOperationException("Microsoft 365 object inspection is available only for a selected Microsoft 365 route. Gmail and Custom SMTP do not require a Tenant ID.");
        if (!HasMailDiscovery())
            throw new InvalidOperationException("Reinspect the Linux host and select the Microsoft 365 route first.");
        if (!Guid.TryParse(tenant.Text.Trim(), out Guid tenantId) || tenantId == Guid.Empty)
            throw new ArgumentException("Select the intended organization using Sign in to Microsoft Entra, or enter the exact Tenant ID in the tenant section before inspecting Microsoft 365 objects.");
        if (discoveredTenants.Count > 1 && tenantSelector.SelectedItem is not TenantOption)
            throw new InvalidOperationException("Select the intended Entra tenant before inspecting.");
        if (tenantSelector.SelectedItem is TenantOption selected && selected.Id != tenantId)
            throw new InvalidOperationException("The Entra tenant selection changed.");

        var snapshotSelection = CurrentCloudSnapshotSelection();
        var reuse = CurrentChosenConfiguredOAuth();
        bool reuseReview = step == 2 && deliveryPhase == 3 && ExistingOAuthReuseRequested();
        if (!showReport && (!reuseReview || reuse is null))
            throw new InvalidOperationException("Combined verification requires the selected existing OAuth identity.");
        if (reuseReview && reuse is null)
            throw new InvalidOperationException("Refresh the existing Linux OAuth identity before cloud inspection.");
        string? requestedLinuxIdentity = TryCurrentIdentity();
        // An app ID is optional: Exchange Connectors can be inspected on their own.
        // Never find/edit an application based on a display-name collision.
        Guid? clientId = null;
        string value = existingAppId.Text.Trim();
        if (value.Length > 0)
        {
            if (!Guid.TryParse(value, out Guid chosen) || chosen == Guid.Empty)
                throw new ArgumentException("Existing App Client ID must be a valid GUID.");
            clientId = chosen;
        }
        else
        {
            try
            {
                string saved = StatePath(tenantId);
                if (File.Exists(saved))
                {
                    using var json = JsonDocument.Parse(await File.ReadAllTextAsync(saved));
                    var root = json.RootElement;
                    if (root.TryGetProperty("tenantId", out var savedTenant) &&
                        root.TryGetProperty("clientId", out var savedClient) &&
                        Guid.TryParse(savedTenant.GetString(), out Guid knownTenant) &&
                        knownTenant == tenantId &&
                        Guid.TryParse(savedClient.GetString(), out Guid knownClient) &&
                        knownClient != Guid.Empty)
                        clientId = knownClient;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                         JsonException or ArgumentException)
            {
                // Local state is a hint, never authority. Connector-only review is still possible.
            }
        }
        var output = await QueryCloudObjectsAsync(tenantId, clientId);
        if (requestedLinuxIdentity is null || requestedLinuxIdentity != TryCurrentIdentity() || !HasMailDiscovery())
            throw new InvalidOperationException("Linux connection changed during cloud inspection. Inspect again.");
        lastReadOnlyCloudInventory = output;
        lastReadOnlyCloudLinuxIdentity = requestedLinuxIdentity;
        if (snapshotSelection is not null && snapshotSelection == CurrentCloudSnapshotSelection() &&
            output.Tenant == snapshotSelection.Tenant && output.Client == snapshotSelection.Client)
        {
            cloudSnapshotSelection = snapshotSelection;
            cloudSnapshotTime = DateTimeOffset.UtcNow;
        }
        ActiveOAuthCertificateAudit? automaticComparison = null;
        if (reuseReview && reuse is not null)
        {
            // Fresh cloud read, exact app/mailbox and an independent fresh
            // public certificate read. Never turn this into a provisioning receipt.
            try
            {
                if (CurrentChosenConfiguredOAuth() != reuse || output.Tenant != reuse.Tenant ||
                    output.Client != reuse.Client || output.ApplicationStatus != "found")
                    throw new InvalidOperationException("OAuth selection or cloud application changed.");
                var endpoint = Endpoint();
                var result = await SshRemote.RunRootScriptAsync(endpoint,
                    EmbeddedAssets.BuildActiveOAuthCertificateBundle(reuse.Certificate.Target), TimeSpan.FromSeconds(150));
                RequireSameArchiveConnection(endpoint);
                if (result.ExitCode != 0 || CurrentChosenConfiguredOAuth() != reuse)
                    throw new InvalidOperationException("OAuth identity could not be re-read.");
                var observed = ActiveOAuthCertificateAudit.Parse(result.StdOut, reuse.Certificate.Target,
                    reuse.Tenant, reuse.Client, reuse.Certificate.Mailbox, output.Certificates, DateTimeOffset.UtcNow);
                if (observed.Sha256 != reuse.Certificate.Sha256)
                    throw new InvalidOperationException("Active certificate changed; refresh the selected identity.");
                automaticComparison = observed;
                WriteLine("Selected Linux/Entra certificate comparison: " + observed.Status +
                    ". No signing, SMTP AUTH or delivery test.");
            }
            catch (Exception)
            {
                WriteLine("Automatic Linux/Entra certificate comparison unverified. No changes requested.");
            }
        }
        if (reuseReview && reuse is not null && CurrentChosenConfiguredOAuth() == reuse &&
            TryGetCloudSnapshot(out var observedInventory) && ReferenceEquals(observedInventory, output))
            existingOAuthCloudReview = new(reuse, output, automaticComparison);
        if (showReport)
            ShowCloudObjectInventory(output, readOnlyReview: reuseReview, automaticComparison: automaticComparison,
                comparisonTarget: reuseReview ? reuse?.Certificate.Target : null);
        if (!IsDisposed) RenderPage();
    }

    private async Task<CloudObjectsInventory> QueryCloudObjectsAsync(
        Guid tenantId, Guid? clientId, bool connectorOnly = false,bool inspectSmtpGrant=false,Form? signInOwner=null)
    {
        if (connectorOnly && clientId.HasValue)
            throw new ArgumentException("Connector-only inspection does not accept an application ID.");
        // Freeze the exact UI selection before asynchronous admin sign-in.
        // A valid GUID in the field AFTER sign-in is insufficient: it must
        // match the original requested app, not just parse successfully.
        string requestedClientField = existingAppId.Text.Trim();
        string requestedConnectorName = outboundConnectorName.Text.Trim();
        string requestedBootstrap = entraSignInClientId.Text.Trim();
        string requestedMailbox = mailbox.Text.Trim().ToLowerInvariant();
        int requestedTransport = mailTransport.SelectedIndex;
        string? auditMailbox = null;
        Guid? auditEnterprise = null;
        void ValidateMailboxSelection()
        {
            if (mailTransport.SelectedIndex != requestedTransport ||
                !string.Equals(mailbox.Text.Trim().ToLowerInvariant(), requestedMailbox, StringComparison.Ordinal))
                throw new InvalidOperationException("Microsoft 365 mailbox or transport selection changed during inspection.");
        }
        ValidateCloudInventorySelection(
            tenantId, clientId, requestedClientField, requestedConnectorName, connectorOnly);
        // App Registration / Enterprise Application / public credentials are
        // read directly via C# Graph. Exchange cmdlets below remain EXO-only.
        EntraApplicationInventory? nativeGraph = null;
        if (clientId is { } exactApp)
        {
            Guid? bootstrap = null;
            if (requestedBootstrap.Length > 0)
            {
                if (!Guid.TryParse(requestedBootstrap, out var parsed) || parsed == Guid.Empty)
                    throw new ArgumentException("Approved Microsoft Graph public sign-in Client ID must be a GUID.");
                bootstrap = parsed;
            }
            WriteLine("Microsoft Graph App/SP/certificates: native C# MSAL read-only inspection (Application.Read.All).");
            nativeGraph = await WithNativeMicrosoftSignInAsync((show, ct) =>
                EntraGraphInventoryClient.InspectAsync(tenantId, exactApp, bootstrap, show, ct,inspectSmtpGrant),signInOwner:signInOwner);
            ValidateCloudInventorySelection(tenantId, clientId, requestedClientField, requestedConnectorName, connectorOnly);
            if (!string.Equals(requestedBootstrap, entraSignInClientId.Text.Trim(), StringComparison.Ordinal))
                throw new InvalidOperationException("Microsoft sign-in client changed during read-only inspection.");
        }
        ValidateMailboxSelection();
        if (requestedTransport == 0 && SshRemote.IsEmail(requestedMailbox) &&
            nativeGraph is { EnterpriseStatus: "found", EnterpriseObjectId: Guid enterprise } &&
            enterprise != Guid.Empty)
        {
            auditMailbox = requestedMailbox;
            auditEnterprise = enterprise;
        }
        await ExchangePowerShell.EnsureAvailableAsync();
        Directory.CreateDirectory(dataDirectory);
        string script = Path.Combine(dataDirectory, "Inspect-LinuxMailRelay365Objects.ps1");
        string report = Path.Combine(dataDirectory,
            "objects-inventory-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(script, EmbeddedAssets.CloudObjectsInspector, new UTF8Encoding(false));
        var psi = new ProcessStartInfo("pwsh.exe")
        {
            UseShellExecute = true, WorkingDirectory = dataDirectory
        };
        foreach (string item in new[] {
            "-NoLogo", "-NoProfile", "-File", script,
            "-TenantId", tenantId.ToString("D"),
            "-ResultPath", report
        })
            psi.ArgumentList.Add(item);
        if (clientId.HasValue)
        {
            psi.ArgumentList.Add("-ClientId");
            psi.ArgumentList.Add(clientId.Value.ToString("D"));
        }
        if (requestedConnectorName.Length > 0)
        {
            psi.ArgumentList.Add("-ConnectorName");
            psi.ArgumentList.Add(requestedConnectorName);
        }
        if (auditMailbox is not null && auditEnterprise is Guid exactEnterprise)
        {
            psi.ArgumentList.Add("-Mailbox");
            psi.ArgumentList.Add(auditMailbox);
            psi.ArgumentList.Add("-EnterpriseObjectId");
            psi.ArgumentList.Add(exactEnterprise.ToString("D"));
            WriteLine("Exchange Online: live read-only SMTP AUTH mailbox policy and application RBAC check.");
        }
        WriteLine("Microsoft 365 object audit: interactive admin sign-in; exact tenant-bound and read-only.");
        try
        {
            using var process = ExchangePowerShell.Start(psi);
            await process.WaitForExitAsync();
            if (process.ExitCode != 0)
                throw new InvalidOperationException(
                    "Cloud inventory could not be read. Check the PowerShell console and tenant permissions.");
            if (!File.Exists(report))
                throw new InvalidDataException("Microsoft 365 cloud inventory report is missing.");
            var inventory = CloudObjectsInventory.Parse(
                await File.ReadAllTextAsync(report), tenantId, clientId, auditMailbox, auditEnterprise);
            if (nativeGraph is not null)
            {
                inventory = inventory with
                {
                    ApplicationStatus = "found",
                    ApplicationObjectId = nativeGraph.AppObjectId,
                    ApplicationName = nativeGraph.DisplayName,
                    ServicePrincipalStatus = nativeGraph.EnterpriseStatus,
                    ServicePrincipalObjectId = nativeGraph.EnterpriseObjectId,
                    EnterpriseEnabled = nativeGraph.EnterpriseEnabled,
                    SmtpAppGrant = nativeGraph.SmtpAppGrant,
                    Certificates = nativeGraph.Certificates.Select(c =>
                        new CloudCredentialObject(c.KeyId, c.Label, c.Type,
                            c.Usage, c.ValidFrom, c.ValidUntil, c.CertificateSha256)).ToArray()
                };
            }
            ValidateCloudInventorySelection(
                tenantId, clientId, requestedClientField, requestedConnectorName, connectorOnly);
            ValidateMailboxSelection();
            if (!string.Equals(requestedBootstrap, entraSignInClientId.Text.Trim(), StringComparison.Ordinal))
                throw new InvalidOperationException("Microsoft sign-in client changed during inspection.");
            if (inventory.MailboxAudit is { } check)
                WriteLine("Exchange SMTP configuration: policy=" + check.EffectivePolicy +
                    "; application RBAC=" + check.SmtpRbac + ". Live authentication not tested.");
            WriteLine("Native C# Graph + Exchange-only PowerShell object inspection: " +
                inventory.Connectors.Count + " candidate connectors, " +
                inventory.Certificates.Count + " public credential records, " +
                inventory.Scopes.Count + " candidate scopes. No tenant objects changed.");
            return inventory;
        }
        finally
        {
            if (File.Exists(report)) File.Delete(report);
        }
    }

    private void ValidateCloudInventorySelection(
        Guid expectedTenant, Guid? expectedClient,
        string requestedClientField, string requestedConnectorName, bool connectorOnly = false)
    {
        if (!Guid.TryParse(tenant.Text.Trim(), out Guid selectedTenant) ||
            selectedTenant != expectedTenant ||
            (tenantSelector.SelectedItem is TenantOption option &&
             option.Id != expectedTenant) ||
            (discoveredTenants.Count > 1 &&
             tenantSelector.SelectedItem is not TenantOption) ||
            !string.Equals(existingAppId.Text.Trim(), requestedClientField,
                           StringComparison.Ordinal) ||
            !string.Equals(outboundConnectorName.Text.Trim(), requestedConnectorName,
                           StringComparison.Ordinal))
            throw new InvalidOperationException(
                "Microsoft 365 tenant, app or Connector selection changed. Inspect again.");

        if (!connectorOnly && requestedClientField.Length > 0 &&
            (!Guid.TryParse(requestedClientField, out Guid chosenClient) ||
             !expectedClient.HasValue || chosenClient != expectedClient.Value))
            throw new InvalidOperationException(
                "Microsoft 365 application ID changed. Inspect again.");

        if (requestedConnectorName.Length > 0 &&
            !System.Text.RegularExpressions.Regex.IsMatch(requestedConnectorName,
                @"\A[A-Za-z0-9][A-Za-z0-9._ -]{2,69}\z"))
            throw new InvalidOperationException(
                "Connector name is not a safe exact-match selection.");
    }

    private void ShowCloudObjectInventory(CloudObjectsInventory inventory, DateTimeOffset? snapshotTime = null,
        bool readOnlyReview = false, ActiveOAuthCertificateAudit? automaticComparison = null, string? comparisonTarget = null)
    {
        bool snapshotOnly = snapshotTime.HasValue || readOnlyReview;
        var screen = Screen.FromControl(this).WorkingArea.Size;
        using var modal = new Form
        {
            Text = T("LinuxMailRelay365 | Объекты Microsoft 365",
                "LinuxMailRelay365 | Microsoft 365 objects",
                "LinuxMailRelay365 | אובייקטים של Microsoft 365"),
            StartPosition = FormStartPosition.CenterParent,
            ClientSize = PreferredDialogSize(screen, DeviceDpi, 1130, 740),
            MinimumSize = PreferredDialogSize(screen, DeviceDpi, 660, 440),
            Font = new Font("Segoe UI", 10f),
            AutoScaleMode = AutoScaleMode.Dpi, FormBorderStyle = FormBorderStyle.Sizable,
            BackColor = UiTheme.Canvas, MaximizeBox = true
        };
        var main = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3,
            Padding = new Padding(14, 12, 14, 12)
        };
        main.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        main.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        main.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        main.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var heading = new Label
        {
            AutoSize = true, Dock = DockStyle.Fill,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            ForeColor = UiTheme.Navy,
            Text = T("Только чтение: найденные объекты (имя не доказывает принадлежность)",
                "Read-only: candidate cloud objects (names do not prove ownership)",
                "לקריאה בלבד: שמות אינם מוכיחים בעלות"),
            Margin = new Padding(0, 0, 0, 8)
        };
        if (snapshotTime is { } observed)
            heading.Text = T("Сохранённый обзор (только чтение). Для изменений обновите аудит.",
                "Cached observation (read-only). Refresh before changes.",
                "תצפית שמורה לקריאה בלבד. יש לרענן לפני שינויים.") +
                " | " + observed.ToLocalTime().ToString("g");
        main.Controls.Add(heading, 0, 0);
        var content = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2 };
        content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 38));
        content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 62));
        content.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        var tree = new TreeView
        {
            Dock = DockStyle.Fill, HideSelection = false,
            Font = new Font("Segoe UI", 10f),
            Margin = new Padding(0, 0, 8, 0),
            BorderStyle = BorderStyle.FixedSingle
        };
        var details = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true,
            ReadOnly = true, ScrollBars = ScrollBars.Vertical,
            Font = new Font("Consolas", 9.5f),
            BackColor = Color.White, BorderStyle = BorderStyle.FixedSingle
        };
        void AddChild(TreeNode parent, string label, object value) =>
            parent.Nodes.Add(new TreeNode(label) { Tag = value });
        var app = tree.Nodes.Add("App Registration — " + inventory.ApplicationStatus);
        app.Tag = inventory;
        var enterprise = tree.Nodes.Add("Enterprise Application — " + inventory.ServicePrincipalStatus);
        enterprise.Tag = inventory;
        var readiness = tree.Nodes.Add(T("SMTP AUTH / права ящика", "SMTP AUTH / mailbox RBAC", "SMTP AUTH / הרשאות תיבה"));
        if (inventory.MailboxAudit is { } mailboxAudit)
        {
            readiness.Tag = mailboxAudit;
            readiness.Text += mailboxAudit.ScopedConfigurationObserved ? " | CONFIG OK" : " | REVIEW";
            if (!SystemInformation.HighContrast)
                readiness.ForeColor = mailboxAudit.ScopedConfigurationObserved ? Color.DarkGreen : UiTheme.WarningInk;
        }
        else readiness.Text += " | NOT VERIFIED";
        var activeIdentities = tree.Nodes.Add(T("Сертификат Linux / Entra", "Linux / Entra certificate match", "התאמת תעודת Linux / Entra"));
        var primaryIdentity = activeIdentities.Nodes.Add("Primary Postfix");
        var sidecarIdentity = activeIdentities.Nodes.Add("Isolated Postfix / Sidecar");
        primaryIdentity.Tag = "primary";
        sidecarIdentity.Tag = "sidecar";
        TreeNode? autoNode = comparisonTarget == "primary" ? primaryIdentity :
            comparisonTarget == "sidecar" ? sidecarIdentity : null;
        if (autoNode is not null)
        {
            autoNode.Tag = automaticComparison;
            autoNode.Text += automaticComparison is null ? " | UNVERIFIED" :
                " | " + automaticComparison.Status + " | " +
                (automaticComparison.Route.ExpectedConfiguration ? "PIPE CONFIG OK" : "ROUTE REVIEW");
            if (!SystemInformation.HighContrast)
                autoNode.ForeColor = automaticComparison is { Status: "match_current" } &&
                    automaticComparison.Route.ExpectedConfiguration ? Color.DarkGreen : UiTheme.WarningInk;
        }
        var certificates = tree.Nodes.Add("OAuth certificates (" + inventory.Certificates.Count + ")");
        foreach (var certificate in inventory.Certificates)
            AddChild(certificates, certificate.Name + " | " + certificate.ValidUntil.ToString("yyyy-MM-dd"), certificate);
        var connectors = tree.Nodes.Add("Inbound Connectors (" + inventory.Connectors.Count + ")");
        foreach (var connector in inventory.Connectors)
            AddChild(connectors, connector.Name, connector);
        var scopes = tree.Nodes.Add("Management Scopes (" + inventory.Scopes.Count + ")");
        foreach (var scope in inventory.Scopes)
            AddChild(scopes, scope.Name, scope);
        var assignments = tree.Nodes.Add("Exchange role assignments (" + inventory.RoleAssignments.Count + ")");
        foreach (var assignment in inventory.RoleAssignments)
            AddChild(assignments, assignment.Name, assignment);
        tree.AfterSelect += (_, _) =>
        {
            details.Text = tree.SelectedNode?.Tag switch
            {
                CloudObjectsInventory full => full.Summary() + Environment.NewLine +
                    "Only exact Client IDs and selected Connector candidates are shown." + Environment.NewLine +
                    "Existing OAuth users may share one app and its union of mailbox scopes.",
                CloudSmtpMailboxAudit a => "Mailbox: " + a.Mailbox +
                    Environment.NewLine + "Exact primary mailbox: " + a.MailboxIdentity +
                    Environment.NewLine + "Organization SMTP AUTH: " + a.OrganizationPolicy +
                    Environment.NewLine + "Mailbox SMTP AUTH: " + a.MailboxPolicy +
                    Environment.NewLine + "Effective configuration: " + a.EffectivePolicy +
                    Environment.NewLine + "Exchange service principal: " + a.ExchangePrincipal +
                    Environment.NewLine + "Application SMTP.SendAsApp RBAC: " + a.SmtpRbac +
                    Environment.NewLine + Environment.NewLine +
                    T("Проверка конфигурации, не SMTP-входа. Права Entra, Conditional Access и доставка не проверены.",
                      "Exchange configuration only, not SMTP login. Separate Entra grants, Conditional Access and delivery are not verified.",
                      "בדיקת תצורה בלבד, לא כניסת SMTP. הרשאות Entra נפרדות, גישה מותנית ומסירה לא אומתו."),
                ActiveOAuthCertificateAudit a => a.Describe(),
                _ when tree.SelectedNode == autoNode => "Automatic comparison unverified. Refresh the exact Linux identity and cloud inventory. No SMTP or signing test.",
                string target when target is "primary" or "sidecar" => T(
                    "Выбран источник app.json. Нажмите Compare active certificate. Только чтение; SMTP и подпись не проверяются.",
                    "Selected app.json source. Choose Compare active certificate. Read-only; SMTP and signing are not tested.",
                    "נבחר מקור app.json. בדקו התאמת תעודה; ללא שליחה או חתימה."),
                CloudCredentialObject c => "Certificate credential: " + c.Name +
                    Environment.NewLine + "Key ID: " + c.KeyId +
                    Environment.NewLine + "Type: " + c.Type +
                    Environment.NewLine + "Usage: " + c.Usage +
                    Environment.NewLine + "Valid: " + c.ValidFrom.ToString("u") +
                    " to " + c.ValidUntil.ToString("u") +
                    Environment.NewLine + "Public certificate SHA-256: " + (c.CertificateSha256 ?? "not returned / unverified") +
                    Environment.NewLine + "Private key: NOT exposed",
                CloudConnectorObject c => "Connector: " + c.Name +
                    Environment.NewLine + "Identity: " + c.Identity +
                    Environment.NewLine + "Type: " + c.Type +
                    Environment.NewLine + "Enabled: " + c.Enabled +
                    Environment.NewLine + "Sender domains: " + string.Join(", ", c.SenderDomains) +
                    Environment.NewLine + "Public source IPs: " + string.Join(", ", c.SenderIps) +
                    Environment.NewLine + "TLS identity: " + c.TlsCertificateName +
                    Environment.NewLine + "Ownership: " +
                    (c.Ownership == "verified" ?
                        "verified tenant marker; edits require reviewed SHA + typed approval" :
                        "UNVERIFIED; edits/deletion blocked"),
                CloudScopeObject c => "Management scope: " + c.Name +
                    Environment.NewLine + "Recipient filter: " + c.Filter +
                    Environment.NewLine + "Do not change without checking affected mailbox permissions.",
                CloudAssignmentObject c => "Role assignment: " + c.Name +
                    Environment.NewLine + "Role: " + c.Role +
                    Environment.NewLine + "Scope: " + c.Scope +
                    Environment.NewLine + "Do not remove while SMTP apps depend on this role.",
                _ when tree.SelectedNode == readiness => T(
                    "Выберите XOAUTH2, точный почтовый ящик и Client ID с найденным Enterprise Application.",
                    "Select XOAUTH2, an exact mailbox and Client ID with a verified Enterprise Application.",
                    "בחרו XOAUTH2, תיבה מדויקת ו-Client ID עם Enterprise Application מזוהה."),
                _ => inventory.Summary()
            };
        };
        tree.ExpandAll();
        tree.SelectedNode = autoNode ?? app;
        content.Controls.Add(tree, 0, 0);
        content.Controls.Add(details, 1, 0);
        main.Controls.Add(content, 0, 1);
        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true,
            WrapContents = true, FlowDirection = FlowDirection.RightToLeft,
            Margin = new Padding(0, 10, 0, 0)
        };
        var close = UiTheme.Action(T("Закрыть", "Close", "סגור"), false, "check");
        close.Click += (_, _) => modal.Close();
        var copy = UiTheme.Action(T("Копировать сведения", "Copy details", "העתק פרטים"), false, "check");
        copy.Click += (_, _) => { if (details.Text.Length > 0) Clipboard.SetText(details.Text); };
        var operation = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList, Width = 132,
            Font = new Font("Segoe UI", 9.5f),
            Margin = new Padding(5, 4, 5, 4)
        };
        operation.Items.AddRange(new object[] { "Disable", "Enable", "Rename", "Delete" });
        operation.SelectedIndex = 0;
        var newName = new TextBox
        {
            Width = 230, Visible = false,
            PlaceholderText = "LinuxMailRelay365 New Name",
            Margin = new Padding(5, 5, 5, 5)
        };
        operation.SelectedIndexChanged += (_, _) =>
            newName.Visible = operation.Enabled && operation.SelectedIndex == 2;
        var change = UiTheme.Action(T("Проверить и применить...", "Review & apply...",
            "בדוק והחל שינוי"), false, "shield");
        operation.Enabled = false;
        change.Enabled = false;
        tree.AfterSelect += (_, _) =>
        {
            bool managed = !snapshotOnly && tree.SelectedNode?.Tag is CloudConnectorObject connector &&
                connector.Ownership == "verified";
            operation.Enabled = managed;
            change.Enabled = managed;
            newName.Visible = managed && operation.SelectedIndex == 2;
        };
        change.Click += async (_, _) =>
        {
            if (snapshotOnly || tree.SelectedNode?.Tag is not CloudConnectorObject connector ||
                connector.Ownership != "verified" || operation.SelectedIndex < 0)
                return;
            string selectedOperation = operation.SelectedItem?.ToString() ?? "";
            change.Enabled = false;
            try
            {
                cloudSnapshotSelection = null;
                bool applied = await ExecuteCloudConnectorOperationAsync(
                    modal, inventory, connector, selectedOperation, newName.Text.Trim());
                if (applied) modal.Close();
            }
            catch (Exception)
            {
                MessageBox.Show(modal, T(
                    "Операция не подтверждена. Проверьте PowerShell/Exchange и повторите инвентаризацию.",
                    "Operation not verified. Inspect PowerShell/Exchange and refresh inventory.",
                    "הפעולה לא אומתה. יש לבדוק את Exchange ולרענן מלאי."),
                    "LinuxMailRelay365", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            finally
            {
                change.Enabled = !snapshotOnly && tree.SelectedNode?.Tag is CloudConnectorObject c &&
                                 c.Ownership == "verified";
            }
        };
        var compare = UiTheme.Action(T("Сравнить сертификат...", "Compare active certificate...", "השוואת תעודה פעילה..."), false, "check");
        bool comparing = false;
        string? SelectedIdentity() => tree.SelectedNode == primaryIdentity ? "primary" :
            tree.SelectedNode == sidecarIdentity ? "sidecar" : null;
        void UpdateCompare() => compare.Enabled = !snapshotOnly && !comparing && SelectedIdentity() is not null &&
            inventory.MailboxAudit is not null && inventory.Client.HasValue &&
            inventory.ApplicationStatus == "found";
        tree.AfterSelect += (_, _) => UpdateCompare();
        compare.Click += async (_, _) =>
        {
            if (snapshotOnly || !compare.Enabled || SelectedIdentity() is not string target ||
                tree.SelectedNode is not TreeNode node || inventory.Client is not Guid exactClient ||
                inventory.MailboxAudit is not { } selectedMailboxAudit) return;
            comparing = true;
            compare.Enabled = close.Enabled = copy.Enabled = tree.Enabled = change.Enabled = operation.Enabled = false;
            modal.UseWaitCursor = true;
            modal.FormClosing += DuringComparison;
            void DuringComparison(object? sender, FormClosingEventArgs e)
            {
                if (comparing) e.Cancel = true;
            }
            try
            {
                if (!HasMailDiscovery() || lastReadOnlyCloudLinuxIdentity is null ||
                    lastReadOnlyCloudLinuxIdentity != TryCurrentIdentity() ||
                    !Guid.TryParse(tenant.Text.Trim(), out Guid chosenTenant) || chosenTenant != inventory.Tenant ||
                    !string.Equals(mailbox.Text.Trim(), selectedMailboxAudit.Mailbox, StringComparison.OrdinalIgnoreCase) ||
                    mailTransport.SelectedIndex != 0 ||
                    (existingAppId.Text.Trim().Length > 0 &&
                      (!Guid.TryParse(existingAppId.Text.Trim(), out Guid chosenClient) || chosenClient != exactClient)))
                    throw new InvalidOperationException("Cloud or Linux selection changed.");
                var endpoint = Endpoint();
                var reply = await SshRemote.RunRootScriptAsync(endpoint,
                    EmbeddedAssets.BuildActiveOAuthCertificateBundle(target), TimeSpan.FromSeconds(150));
                reply.EnsureSuccess();
                RequireSameArchiveConnection(endpoint, allowFirstPin: true);
                if (lastReadOnlyCloudLinuxIdentity != TryCurrentIdentity())
                    throw new InvalidOperationException("Linux connection changed.");
                var result = ActiveOAuthCertificateAudit.Parse(reply.StdOut, target, inventory.Tenant,
                    exactClient, selectedMailboxAudit.Mailbox, inventory.Certificates, DateTimeOffset.UtcNow);
                node.Tag = result;
                node.Text = (target == "primary" ? "Primary Postfix" : "Isolated Postfix / Sidecar") +
                    " | " + result.Status + " | " + (result.Route.ExpectedConfiguration ? "PIPE CONFIG OK" : "ROUTE REVIEW");
                if (!SystemInformation.HighContrast)
                    node.ForeColor = result.Status == "match_current" && result.Route.ExpectedConfiguration ?
                        Color.DarkGreen : UiTheme.WarningInk;
                details.Text = result.Describe();
                WriteLine("Linux/Entra certificate comparison: " + result.Status +
                    "; Postfix pipe configuration: " + (result.Route.ExpectedConfiguration ? "expected" : "review") +
                    ". Configuration only; no SMTP or signing test.");
            }
            catch (Exception)
            {
                node.Tag = target;
                node.Text = (target == "primary" ? "Primary Postfix" : "Isolated Postfix / Sidecar") + " | UNVERIFIED";
                details.Text = T("Не удалось подтвердить точный источник или сертификат. Проверьте соединение и обновите Microsoft 365 Objects.",
                    "Exact identity or certificate could not be verified. Check connection and refresh Microsoft 365 Objects.",
                    "לא ניתן לאמת את הזהות או התעודה. בדקו חיבור ורעננו מלאי.");
                WriteLine("Linux/Entra certificate comparison unverified. No changes requested.");
            }
            finally
            {
                comparing = false;
                modal.FormClosing -= DuringComparison;
                modal.UseWaitCursor = false;
                close.Enabled = copy.Enabled = tree.Enabled = true;
                UpdateCompare();
            }
        };
        UpdateCompare();
        footer.Controls.Add(close);
        footer.Controls.Add(copy);
        if (!snapshotOnly)
        {
            footer.Controls.Add(compare);
            footer.Controls.Add(change);
            footer.Controls.Add(operation);
            footer.Controls.Add(newName);
        }
        main.Controls.Add(footer, 0, 2);
        modal.Controls.Add(main);
        modal.AcceptButton = close;
        modal.CancelButton = close;
        modal.ShowDialog(this);
    }
}
