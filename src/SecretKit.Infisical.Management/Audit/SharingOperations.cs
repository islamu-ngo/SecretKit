using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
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
        string query = ManagementJson.Paging(offset, limit);
        return ManagementRequest<ManagementPage<SharedSecretMetadata>>.Create<ListSharedSecretsEvidence>(ManagementDescriptors.SharingOperations.ListShares,
            _ => ManagementWire.ListSharedSecrets(offset.ToString(CultureInfo.InvariantCulture), limit.ToString(CultureInfo.InvariantCulture)),
            "/api/v1/shared-secrets?" + query,
            ProjectWire.Intent(organizationId, null, null, writer => writer.WriteStringValue(query)), null,
            (wire, _) => wire.Body.Page(organizationId, offset, limit));
    }

    /// <summary>Builds independent approval intent for the selected sharing inventory page.</summary>
    public static ManagementTarget ListSharesTarget(string organizationId, int offset = 0, int limit = 100)
    {
        using var request = ListShares(organizationId, offset, limit);
        return request.Target;
    }

    /// <summary>Builds share metadata inspection without retrieving the shared value.</summary>
    public static ManagementRequest<SharedSecretMetadata> GetShare(string organizationId, string shareId) =>
        ManagementRequest<SharedSecretMetadata>.Create<GetSharedSecretByIdEvidence>(ManagementDescriptors.SharingOperations.GetShare,
            _ => ManagementWire.GetSharedSecretById(shareId),
            "/api/v1/shared-secrets/" + ManagementJson.Escape(shareId), new(organizationId, resourceId: shareId),
            null, (wire, _) => wire.Body.Metadata(organizationId, shareId, inspection: true));

    /// <summary>Builds deletion of the exact share; uncertain execution is retained in the caller receipt.</summary>
    public static ManagementRequest<SharedSecretMetadata> DeleteShare(string organizationId, string shareId) =>
        ManagementRequest<SharedSecretMetadata>.Create<DeleteSharedSecretEvidence>(ManagementDescriptors.SharingOperations.DeleteShare,
            _ => ManagementWire.DeleteSharedSecret(shareId),
            "/api/v1/shared-secrets/" + ManagementJson.Escape(shareId), new(organizationId, resourceId: shareId),
            null, (wire, _) => wire.Body.Metadata(organizationId, shareId));

    /// <summary>Builds sharing with a 5-to-43200-minute lifetime; copies material into the owned request body and leaves originals caller-owned.</summary>
    public static ManagementRequest<CreatedShare> CreateShare(string organizationId, string name,
        SecretMaterial material, int lifetimeMinutes, ShareAudience audience,
        int? maximumViews = null, SecretMaterial? password = null,
        bool? allowExternalEmails = null, IReadOnlyList<string>? authorizedEmails = null)
    {
        ManagementJson.Text(name, 50);
        ArgumentNullException.ThrowIfNull(material);
        if (!Enum.IsDefined(audience) || lifetimeMinutes is < 5 or > 43200 || maximumViews is < 1)
        {
            throw new ArgumentException("Invalid sharing bounds.");
        }
        string[]? emails = authorizedEmails?.Take(101).ToArray();
        if (emails is not null && (emails.Length > 100 || emails.Any(email =>
            email is null || email.Length > 1024 || !System.Net.Mail.MailAddress.TryCreate(email, out var address) ||
            address.Address != email)))
            throw new ArgumentException("Invalid sharing email selectors.");
        using SecretMaterial ownedValue = material.Copy();
        using SecretMaterial? ownedProof = password?.Copy();
        ownedValue.Use(static characters =>
        {
            if (characters.Length > 10000) throw new ArgumentException("Sharing material exceeds its input budget.");
        });
        ownedProof?.Use(static characters =>
        {
            if (characters.Length > 4096) throw new ArgumentException("Sharing material exceeds its input budget.");
        });
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            writer.WriteString("name", name);
            ownedValue.Use(writer, static (characters, w) => w.WriteString("secretValue", characters));
            ownedProof?.Use(writer, static (characters, w) => w.WriteString("password", characters));
            writer.WriteString("expiresIn", lifetimeMinutes.ToString(CultureInfo.InvariantCulture) + "m");
            writer.WriteString("accessType", audience == ShareAudience.Organization ? "organization" : "anyone");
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
        return ManagementRequest<CreatedShare>.Create<CreateSharedSecretEvidence>(ManagementDescriptors.SharingOperations.CreateShare,
            static body => ManagementWire.CreateSharedSecret(body!), "/api/v1/shared-secrets",
            ProjectWire.Intent(organizationId, null, name, Write), Write,
            (wire, custody) => wire.Body.Created(organizationId, custody));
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
        return ManagementRequest<SharedValue>.Create<AccessSharedSecretEvidence>(ManagementDescriptors.SharingOperations.AccessShare,
            body => ManagementWire.AccessSharedSecret(shareId, body!),
            "/api/v1/shared-secrets/" + ManagementJson.Escape(shareId) + "/access",
            ProjectWire.Intent(organizationId, null, shareId, Write), Write,
            (wire, custody) => wire.Body.Accessed(organizationId, shareId, custody));
    }

    /// <summary>Builds independent approval intent for exact share access and optional password; construction does not consume a view.</summary>
    public static ManagementTarget AccessShareTarget(string organizationId, string shareId, SecretMaterial? password = null)
    {
        using var request = AccessShare(organizationId, shareId, password);
        return request.Target;
    }
}
