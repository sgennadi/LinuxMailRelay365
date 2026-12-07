using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Identity.Client;

namespace Microsoft365Auth;

/// <summary>Read-only Graph inventory: no directory write scopes; public X.509 digests only.</summary>
public static class EntraGraphInventoryClient
{
    private const int MaxBytes = 256_000;
    private static readonly Guid ExchangeResourceAppId = Guid.Parse("00000002-0000-0ff1-ce00-000000000000");

    public static async Task<EntraApplicationInventory> InspectAsync(
        Guid tenantId, Guid appId, Guid? bootstrapPublicClientId,
        Func<DeviceCodeResult, Task> showDeviceCode, CancellationToken ct, bool inspectSmtpGrant = false)
    {
        if (tenantId == Guid.Empty || appId == Guid.Empty)
            throw new EntraDiscoveryException("invalid_graph_selection");
        Guid signInApp = bootstrapPublicClientId is { } supplied && supplied != Guid.Empty
            ? supplied : EntraTenantDiscoveryClient.DefaultGraphClientId;
        string token = await EntraTenantDiscoveryClient.AcquireGraphReadTokenAsync(
            tenantId, signInApp, showDeviceCode, ct).ConfigureAwait(false);
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(25),
            MaxResponseContentBufferSize = MaxBytes
        };

        var url = "https://graph.microsoft.com/v1.0/applications(appId='" +
                  appId.ToString("D") + "')?$select=id,appId,displayName,keyCredentials";
        using var app = await GetJsonAsync(http, url, token, false, ct).ConfigureAwait(false)
            ?? throw new EntraDiscoveryException("application_not_found");
        var root = app.RootElement;
        if (GuidProperty(root, "appId") != appId)
            throw new EntraDiscoveryException("application_id_mismatch");
        Guid objectId = GuidProperty(root, "id");
        string name = LimitedString(root, "displayName", 128);
        var certificates = new List<EntraCertificateMetadata>();
        if (!root.TryGetProperty("keyCredentials", out var keys) ||
            keys.ValueKind != JsonValueKind.Array || keys.GetArrayLength() > 64)
            throw new EntraDiscoveryException("application_credentials_not_verified");
        foreach (var cert in keys.EnumerateArray())
        {
            if (cert.ValueKind != JsonValueKind.Object)
                throw new EntraDiscoveryException("invalid_certificate_metadata");
            Guid keyId = GuidProperty(cert, "keyId");
            string label = LimitedString(cert, "displayName", 128);
            string type = LimitedString(cert, "type", 32);
            string usage = LimitedString(cert, "usage", 32);
            if (!DateTimeOffset.TryParse(LimitedString(cert, "startDateTime", 64), out var from) ||
                !DateTimeOffset.TryParse(LimitedString(cert, "endDateTime", 64), out var until) ||
                until <= from)
                throw new EntraDiscoveryException("invalid_certificate_dates");
            certificates.Add(new(keyId, label, type, usage, from.ToUniversalTime(), until.ToUniversalTime(),
                PublicCertificateSha256(cert, type, usage)));
        }

        Guid? enterpriseId = null;
        string enterpriseStatus = "unverified";
        string enterpriseEnabled = "unverified";
        var spUrl = "https://graph.microsoft.com/v1.0/servicePrincipals(appId='" +
                    appId.ToString("D") + "')?$select=id,appId" + (inspectSmtpGrant ? ",accountEnabled" : "");
        using (var sp = await GetJsonAsync(http, spUrl, token, true, ct).ConfigureAwait(false))
        {
            if (sp is not null)
            {
                if (GuidProperty(sp.RootElement, "appId") != appId)
                    throw new EntraDiscoveryException("enterprise_application_mismatch");
                enterpriseId = GuidProperty(sp.RootElement, "id");
                enterpriseStatus = "found";
                if(inspectSmtpGrant && sp.RootElement.TryGetProperty("accountEnabled",out var enabled))
                    enterpriseEnabled = enabled.ValueKind switch { JsonValueKind.True=>"enabled", JsonValueKind.False=>"disabled", _=>"unverified" };
            }
        }
        string grant = "not_checked";
        if(inspectSmtpGrant)
        {
            grant = "unverified";
            if(enterpriseId is Guid exactEnterprise)
            {
                try { grant = await InspectSmtpGrantAsync(http,token,exactEnterprise,ct).ConfigureAwait(false); }
                catch(OperationCanceledException) when(!ct.IsCancellationRequested) { }
                catch(EntraDiscoveryException) { }
                catch(HttpRequestException) { }
                catch(IOException) { }
                catch(JsonException) { }
            }
        }
        return new EntraApplicationInventory(appId, objectId, name,
            enterpriseStatus, enterpriseId, certificates,enterpriseEnabled,grant);
    }

    private static async Task<string> InspectSmtpGrantAsync(HttpClient http,string token,Guid enterprise,CancellationToken ct)
    {
        // Resolve the well-known Exchange resource and the current role ID in
        // this tenant; do not trust display names, requested API permissions or
        // app registration IDs as evidence of an actual consented app role.
        string resourceUrl="https://graph.microsoft.com/v1.0/servicePrincipals(appId='"+
            ExchangeResourceAppId.ToString("D")+"')?$select=id,appId,appRoles";
        using var resource=await GetJsonAsync(http,resourceUrl,token,true,ct).ConfigureAwait(false);
        if(resource is null)return "unverified";
        var (resourceId,roleId)=ReadSmtpRole(resource.RootElement);
        string assignmentUrl="https://graph.microsoft.com/v1.0/servicePrincipals/"+
            enterprise.ToString("D")+"/appRoleAssignments?$select=principalId,principalType,resourceId,appRoleId";
        using var assignments=await GetJsonAsync(http,assignmentUrl,token,false,ct).ConfigureAwait(false);
        return assignments is null?"unverified":ReadSmtpGrant(assignments.RootElement,enterprise,resourceId,roleId);
    }

    private static (Guid Resource,Guid Role) ReadSmtpRole(JsonElement resource)
    {
        if(GuidProperty(resource,"appId")!=ExchangeResourceAppId ||
            !resource.TryGetProperty("appRoles",out var roles) || roles.ValueKind!=JsonValueKind.Array ||
            roles.GetArrayLength()>256)
            throw new EntraDiscoveryException("exchange_resource_not_verified");
        Guid resourceId=GuidProperty(resource,"id");
        var matches=roles.EnumerateArray().Where(x=>LimitedString(x,"value",128)=="SMTP.SendAsApp").ToArray();
        if(matches.Length!=1 || !matches[0].TryGetProperty("isEnabled",out var enabled) ||
            enabled.ValueKind!=JsonValueKind.True || !matches[0].TryGetProperty("allowedMemberTypes",out var types) ||
            types.ValueKind!=JsonValueKind.Array || !types.EnumerateArray().Any(x=>x.ValueKind==JsonValueKind.String && x.GetString()=="Application"))
            throw new EntraDiscoveryException("exchange_smtp_role_not_verified");
        return (resourceId,GuidProperty(matches[0],"id"));
    }

    private static string ReadSmtpGrant(JsonElement root,Guid enterprise,Guid resource,Guid role)
    {
        if(root.ValueKind!=JsonValueKind.Object || !root.TryGetProperty("value",out var rows) ||
            rows.ValueKind!=JsonValueKind.Array || rows.GetArrayLength()>512)
            return "unverified";
        bool granted=false;
        foreach(var row in rows.EnumerateArray())
        {
            if(GuidProperty(row,"principalId")!=enterprise ||
                LimitedString(row,"principalType",32)!="ServicePrincipal")
                return "unverified";
            // A default zero role is valid on other resources, but not a
            // match for this application permission.
            if(!row.TryGetProperty("appRoleId",out var roleValue) || roleValue.ValueKind!=JsonValueKind.String ||
                !Guid.TryParse(roleValue.GetString(),out Guid assignmentRole))
                return "unverified";
            if(GuidProperty(row,"resourceId")==resource && assignmentRole==role)granted=true;
        }
        if(granted)return "granted";
        // No negative inference from a partial page. Never follow a server
        // supplied link with our bearer token.
        return root.TryGetProperty("@odata.nextLink",out _)?"unverified":"not_granted";
    }

    private static bool SmtpGrantSelfTest()
    {
        Guid principal=Guid.NewGuid(),resource=Guid.NewGuid(),role=Guid.NewGuid();
        using var definition=JsonDocument.Parse(JsonSerializer.Serialize(new {
            appId=ExchangeResourceAppId,id=resource,appRoles=new[]{new {id=role,value="SMTP.SendAsApp",isEnabled=true,allowedMemberTypes=new[]{"Application"}}}}));
        if(ReadSmtpRole(definition.RootElement)!=(resource,role))return false;
        string raw=JsonSerializer.Serialize(new {value=new[]{new {principalId=principal,principalType="ServicePrincipal",resourceId=resource,appRoleId=role}}});
        string Read(string json){using var doc=JsonDocument.Parse(json);return ReadSmtpGrant(doc.RootElement,principal,resource,role);}
        return Read(raw)=="granted" && Read(raw.Replace(role.ToString(),Guid.NewGuid().ToString()))=="not_granted" &&
            Read(raw.Replace(principal.ToString(),Guid.NewGuid().ToString()))=="unverified" &&
            Read(raw.Replace("ServicePrincipal","User"))=="unverified" &&
            Read("{\"value\":[]}")=="not_granted" &&
            Read("{\"value\":[],\"@odata.nextLink\":\"https://example.invalid\"}")=="unverified";
    }

    private static async Task<JsonDocument?> GetJsonAsync(
        HttpClient http, string url, string token, bool allowNotFound, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await http.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (allowNotFound && response.StatusCode == HttpStatusCode.NotFound)
            return null;
        if (response.StatusCode == HttpStatusCode.Unauthorized ||
            response.StatusCode == HttpStatusCode.Forbidden)
            throw new EntraDiscoveryException("graph_application_read_denied");
        if (response.StatusCode == HttpStatusCode.NotFound)
            throw new EntraDiscoveryException("application_not_found");
        if (!response.IsSuccessStatusCode)
            throw new EntraDiscoveryException("graph_application_http_failed");
        if (response.Content.Headers.ContentLength > MaxBytes)
            throw new EntraDiscoveryException("graph_result_too_large");
        try
        {
            await response.Content.LoadIntoBufferAsync(MaxBytes, ct).ConfigureAwait(false);
            return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false),
                new JsonDocumentOptions { MaxDepth = 16 });
        }
        catch (JsonException) { throw new EntraDiscoveryException("invalid_graph_json"); }
        catch (HttpRequestException) { throw new EntraDiscoveryException("graph_connection_failed"); }
    }

    // A single application GET with $select=keyCredentials may expose public
    // certificate bytes. Null/omitted/malformed values remain unavailable;
    // customKeyIdentifier and the display name are NOT certificate proof.
    private static string? PublicCertificateSha256(JsonElement item, string type, string usage)
    {
        if (type != "AsymmetricX509Cert" || usage != "Verify" ||
            !item.TryGetProperty("key", out var value) || value.ValueKind != JsonValueKind.String)
            return null;
        string? encoded = value.GetString();
        if (encoded is null || encoded.Length > 32768) return null;
        try
        {
            byte[] raw = Convert.FromBase64String(encoded);
            if (raw.Length is < 250 or > 24576) return null;
            using var cert = X509CertificateLoader.LoadCertificate(raw);
            if (!raw.AsSpan().SequenceEqual(cert.RawData)) return null;
            return Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return null;
        }
    }

    private static Guid GuidProperty(JsonElement root, string key)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty(key, out var value) ||
            value.ValueKind != JsonValueKind.String ||
            !Guid.TryParse(value.GetString(), out Guid parsed) || parsed == Guid.Empty)
            throw new EntraDiscoveryException("invalid_graph_object_id");
        return parsed;
    }

    private static string LimitedString(JsonElement root, string key, int max)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty(key, out var value) || value.ValueKind != JsonValueKind.String)
            return "";
        var text = value.GetString() ?? "";
        if (text.Length > max || text.Any(char.IsControl))
            throw new EntraDiscoveryException("invalid_graph_metadata");
        return text;
    }

    public static bool SelfTest()
    {
        using var document = JsonDocument.Parse("{\"id\":\"11111111-1111-4111-8111-111111111111\"}");
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Graph public fixture", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        string sha = Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();
        using var key = JsonDocument.Parse(JsonSerializer.Serialize(new
            { key = Convert.ToBase64String(cert.RawData) }));
        using var malformed = JsonDocument.Parse("{\"key\":\"not base64\"}");
        using var missing = JsonDocument.Parse("{\"key\":null}");
        using var trailing = JsonDocument.Parse(JsonSerializer.Serialize(new
            { key = Convert.ToBase64String(cert.RawData.Concat(new byte[] { 0 }).ToArray()) }));
        return SmtpGrantSelfTest() && EntraTenantDiscoveryClient.DefaultGraphClientId != Guid.Empty &&
            GuidProperty(document.RootElement, "id") != Guid.Empty &&
            PublicCertificateSha256(key.RootElement, "AsymmetricX509Cert", "Verify") == sha &&
            PublicCertificateSha256(key.RootElement, "AsymmetricX509Cert", "Sign") is null &&
            PublicCertificateSha256(document.RootElement, "AsymmetricX509Cert", "Verify") is null &&
            PublicCertificateSha256(missing.RootElement, "AsymmetricX509Cert", "Verify") is null &&
            PublicCertificateSha256(malformed.RootElement, "AsymmetricX509Cert", "Verify") is null &&
            PublicCertificateSha256(trailing.RootElement, "AsymmetricX509Cert", "Verify") is null;
    }
}

public sealed record EntraCertificateMetadata(
    Guid KeyId, string Label, string Type, string Usage,
    DateTimeOffset ValidFrom, DateTimeOffset ValidUntil, string? CertificateSha256 = null);

public sealed record EntraApplicationInventory(
    Guid ClientId, Guid AppObjectId, string DisplayName,
    string EnterpriseStatus, Guid? EnterpriseObjectId,
    IReadOnlyList<EntraCertificateMetadata> Certificates,string EnterpriseEnabled="unverified",string SmtpAppGrant="not_checked");
