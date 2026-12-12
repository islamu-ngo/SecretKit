using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Audit;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Explicit native audience choice for share creation.</summary>
public enum ShareAudience { /** <summary>Selects organization-scoped sharing.</summary> */ Organization, /** <summary>Selects the native anyone audience; recipient policy still belongs to the provider and host.</summary> */ Anyone }

/// <summary>Constructs disposable sharing requests; view-consuming access requires mutation receipts.</summary>
public static class SharingOperations
{
    /// <summary>Builds count-validated share inventory within the native offset limit.</summary>
    public static ManagementRequest<ManagementPage<SharedSecretMetadata>> ListShares(
        string organizationId, int offset = 0, int limit = 100)
    {
        if (offset > 100) throw new ArgumentException("The native sharing offset exceeds its published maximum.");
        var page = new ManagementPageWindow(offset, limit);
        var target = ProjectWire.Intent(organizationId, projectId: null, resourceId: null, writer => writer.WriteStringValue(page.Query));
        return ManagementRequest<ManagementPage<SharedSecretMetadata>>.Create<ListSharedSecretsEvidence>(ManagementDescriptors.SharingOperations.ListShares,
            _ => ManagementWire.ListSharedSecrets(offset: page.OffsetText, limit: page.LimitText),
            "/api/v1/shared-secrets?" + page.Query, target, null,
            (wire, _) => wire.Body.Page(target, page));
    }

    /// <summary>Builds independent approval intent for the selected sharing inventory page.</summary>
    public static ManagementTarget ListSharesTarget(string organizationId, int offset = 0, int limit = 100)
    {
        using var request = ListShares(organizationId, offset, limit);
        return request.Target;
    }

    /// <summary>Builds share metadata inspection without retrieving the shared value.</summary>
    public static ManagementRequest<SharedSecretMetadata> GetShare(string organizationId, string shareId)
    {
        string path = "/api/v1/shared-secrets/" + ManagementJson.Escape(shareId);
        var target = new ManagementTarget(organizationId, resourceId: shareId);
        return ManagementRequest<SharedSecretMetadata>.Create<GetSharedSecretByIdEvidence>(ManagementDescriptors.SharingOperations.GetShare,
            _ => ManagementWire.GetSharedSecretById(shareId),
            path, target, null, (wire, _) => wire.Body.Metadata(ShareProjection.Inspection(target)));
    }

    /// <summary>Builds deletion of the exact share; uncertain execution is retained in the caller receipt.</summary>
    public static ManagementRequest<SharedSecretMetadata> DeleteShare(string organizationId, string shareId)
    {
        string path = "/api/v1/shared-secrets/" + ManagementJson.Escape(shareId);
        var target = new ManagementTarget(organizationId, resourceId: shareId);
        return ManagementRequest<SharedSecretMetadata>.Create<DeleteSharedSecretEvidence>(ManagementDescriptors.SharingOperations.DeleteShare,
            _ => ManagementWire.DeleteSharedSecret(shareId),
            path, target, null, (wire, _) => wire.Body.Metadata(ShareProjection.Exact(target)));
    }

    /// <summary>Builds sharing with a 5-to-43200-minute lifetime; copies material into the owned request body and leaves originals caller-owned.</summary>
    public static ManagementRequest<CreatedShare> CreateShare(string organizationId, string name,
        SecretMaterial material, int lifetimeMinutes, ShareAudience audience,
        int? maximumViews = null, SecretMaterial? password = null,
        bool? allowExternalEmails = null, IReadOnlyList<string>? authorizedEmails = null)
    {
        ManagementJson.Text(name, 50);
        ArgumentNullException.ThrowIfNull(material);
        ValidateBounds(audience, lifetimeMinutes, maximumViews);
        string[]? emails = CopyEmails(authorizedEmails);
        using SecretMaterial ownedValue = material.Copy();
        using SecretMaterial? ownedProof = password?.Copy();
        ValidateMaterial(value: ownedValue, proof: ownedProof);
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "name", value: name);
            ownedValue.Use(writer, static (characters, w) => w.WriteString("secretValue", characters));
            ownedProof?.Use(writer, static (characters, w) => w.WriteString("password", characters));
            writer.WriteString(propertyName: "expiresIn", value: lifetimeMinutes.ToString(CultureInfo.InvariantCulture) + "m");
            writer.WriteString(propertyName: "accessType", value: audience == ShareAudience.Organization ? "organization" : "anyone");
            if (maximumViews is { } count) writer.WriteNumber("maxViews", count);
            if (allowExternalEmails is { } external) writer.WriteBoolean("allowExternalEmails", external);
            if (emails is not null)
            {
                writer.WriteStartArray("authorizedEmails");
                foreach (string email in emails) writer.WriteStringValue(email);
                writer.WriteEndArray();
            }
            writer.WriteEndObject();
        }
        var target = ProjectWire.Intent(organizationId, null, resourceId: name, Write);
        return ManagementRequest<CreatedShare>.Create<CreateSharedSecretEvidence>(ManagementDescriptors.SharingOperations.CreateShare,
            static body => ManagementWire.CreateSharedSecret(body!), "/api/v1/shared-secrets",
            target, Write, (wire, custody) => wire.Body.Created(target, custody));
    }

    private static void ValidateBounds(ShareAudience audience, int lifetimeMinutes, int? maximumViews)
    {
        if (!Enum.IsDefined(audience) || lifetimeMinutes is < 5 or > 43200 || maximumViews is < 1)
            throw new ArgumentException("Invalid sharing bounds.");
    }

    private static string[]? CopyEmails(IReadOnlyList<string>? authorizedEmails)
    {
        string[]? emails = authorizedEmails?.Take(101).ToArray();
        if (emails is not null && (emails.Length > 100 || emails.Any(email =>
            email is null || email.Length > 1024 || !System.Net.Mail.MailAddress.TryCreate(email, out var address) ||
            address.Address != email)))
            throw new ArgumentException("Invalid sharing email selectors.");
        return emails;
    }

    private static void ValidateMaterial(SecretMaterial value, SecretMaterial? proof)
    {
        value.Use(static characters =>
        {
            if (characters.Length > 10000) throw new ArgumentException("Sharing material exceeds its input budget.");
        });
        proof?.Use(static characters =>
        {
            if (characters.Length > 4096) throw new ArgumentException("Sharing material exceeds its input budget.");
        });
    }

    /// <summary>Independently select every sharing input for the host's exact grant.</summary>
    public static ManagementTarget CreateShareTarget(string organizationId, string name,
        SecretMaterial material, int lifetimeMinutes, ShareAudience audience,
        int? maximumViews = null, SecretMaterial? password = null,
        bool? allowExternalEmails = null, IReadOnlyList<string>? authorizedEmails = null)
    {
        using var request = CreateShare(organizationId, name, material, lifetimeMinutes, audience,
            maximumViews, password, allowExternalEmails, authorizedEmails);
        return request.Target;
    }

    /// <summary>Access may consume a view; it is always a receipt-bearing effect, never a plain read.</summary>
    public static ManagementRequest<SharedValue> AccessShare(string organizationId, string shareId,
        SecretMaterial? password = null)
    {
        using SecretMaterial? ownedProof = password?.Copy();
        ownedProof?.Use(static characters =>
        {
            if (characters.Length > 4096) throw new ArgumentException("Sharing proof exceeds its input budget.");
        });
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            ownedProof?.Use(writer, static (characters, w) => w.WriteString("password", characters));
            writer.WriteEndObject();
        }
        string path = "/api/v1/shared-secrets/" + ManagementJson.Escape(shareId) + "/access";
        var target = ProjectWire.Intent(organizationId, null, resourceId: shareId, Write);
        return ManagementRequest<SharedValue>.Create<AccessSharedSecretEvidence>(ManagementDescriptors.SharingOperations.AccessShare,
            body => ManagementWire.AccessSharedSecret(shareId, body!),
            path, target, Write, (wire, custody) => wire.Body.Accessed(target, custody));
    }

    /// <summary>Builds independent approval intent for exact share access and optional password; construction does not consume a view.</summary>
    public static ManagementTarget AccessShareTarget(string organizationId, string shareId, SecretMaterial? password = null)
    {
        using var request = AccessShare(organizationId, shareId, password);
        return request.Target;
    }
}
