using System.Text.Json.Serialization;
using Azure.ResourceManager.KeyVault.Models;
using SecretKit.AzureKeyVault.Management.Internal;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Secret-only policy; no key, certificate or storage permissions.</summary>
public sealed class SecretAccessPolicy
{
    /// <summary>Copies a distinct, bounded set of secret permissions for explicit native identity coordinates.</summary>
    /// <param name="tenantId">The nonempty tenant identifier.</param>
    /// <param name="objectId">The nonempty principal object identifier.</param>
    /// <param name="permissions">Secret permissions to copy and deduplicate.</param>
    /// <param name="applicationId">An optional nonempty application identifier.</param>
    /// <exception cref="ArgumentException">An identifier or permission selection is invalid.</exception>
    /// <exception cref="ArgumentNullException">The permissions sequence is null.</exception>
    public SecretAccessPolicy(Guid tenantId, Guid objectId, IEnumerable<SecretPermission> permissions,
        Guid? applicationId = null)
    {
        TenantId = ManagementScope.Identifier(tenantId);
        ObjectId = ManagementScope.Identifier(objectId);
        ApplicationId = applicationId is null ? null : ManagementScope.Identifier(applicationId.Value);
        ArgumentNullException.ThrowIfNull(permissions);
        var values = permissions.Distinct().ToArray();
        if (values.Length > 8 || values.Any(p => !Enum.IsDefined(p)))
        {
            throw new ArgumentException("Invalid secret permissions.");
        }

        Permissions = Array.AsReadOnly(values);
    }

    /// <summary>Gets the protected policy tenant identifier.</summary>
    [JsonIgnore]
    public Guid TenantId { get; }
    /// <summary>Gets the protected principal object identifier.</summary>
    [JsonIgnore]
    public Guid ObjectId { get; }
    /// <summary>Gets the optional application constraint, not a selected credential.</summary>
    [JsonIgnore]
    public Guid? ApplicationId { get; }
    /// <summary>Gets the copied secret permission selection; effective permission is not proven.</summary>
    public IReadOnlyList<SecretPermission> Permissions { get; }

    internal static SecretAccessPolicy FromNative(KeyVaultAccessPolicy policy)
    {
        if (!Guid.TryParse(policy.ObjectId, out var principal) || policy.Permissions is null)
            throw new ControlledTransport.BoundaryException();

        var permissions = policy.Permissions.Secrets.Select(v =>
            Enum.TryParse<SecretPermission>(v.ToString(), ignoreCase: true, out var permission) && Enum.IsDefined(permission)
                ? permission : throw new ControlledTransport.BoundaryException());
        return new SecretAccessPolicy(policy.TenantId, objectId: principal, permissions, policy.ApplicationId);
    }

    internal KeyVaultAccessPolicy ToNative()
    {
        var permissions = new IdentityAccessPermissions();
        foreach (var permission in Permissions)
        {
            permissions.Secrets.Add(new IdentityAccessSecretPermission(permission.ToString().ToLowerInvariant()));
        }

        return new KeyVaultAccessPolicy(TenantId, ObjectId.ToString("D"), permissions)
        {
            ApplicationId = ApplicationId
        };
    }

    /// <summary>Returns a marker without identity coordinates.</summary>
    public override string ToString() => "[SecretAccessPolicy]";
}
