using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal;

internal sealed class AzureSecretCoordinates(Uri vault, SecretAuthority authority)
{
    internal Uri Vault { get; } = vault;
    internal SecretAuthority Authority { get; } = authority;

    internal SecretObservation Observe(SecretProperties properties, DateTimeOffset observedAt,
        SecretReference? requestedReference = null) =>
        new(requestedReference ?? new SecretReference(Authority, new AzureSecretAddress(properties.Name, properties.Version)),
            properties.Version, observedAt, Validity(properties, observedAt), properties.ExpiresOn);

    internal static SecretValidity Validity(SecretProperties properties, DateTimeOffset now) =>
        properties.Enabled == false ? SecretValidity.Disabled :
        properties.NotBefore > now ? SecretValidity.NotYetValid :
        properties.ExpiresOn <= now ? SecretValidity.Expired :
        properties.Enabled is null ? SecretValidity.Unknown : SecretValidity.Valid;

    internal bool NativeTarget(SecretReference target, out AzureSecretAddress address)
    {
        address = target.Address as AzureSecretAddress ?? null!;
        return target.BelongsTo(Authority) && address is not null;
    }

    internal void ValidateProperties(SecretProperties properties, AzureSecretAddress? selected, bool requireVersion)
    {
        if (properties.Id is not { IsAbsoluteUri: true } id || !AzureOriginTransport.SameOrigin(Vault, id) ||
            id.Query.Length != 0 || string.IsNullOrEmpty(properties.Name) ||
            properties.Name.Length > 127 || !properties.Name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') ||
            (selected is not null && !string.Equals(properties.Name, selected.Name, StringComparison.OrdinalIgnoreCase)) ||
            (selected?.Version is not null && !string.Equals(properties.Version, selected.Version, StringComparison.OrdinalIgnoreCase)) ||
            (requireVersion && properties.Version is null) ||
            (properties.Version is not null && (properties.Version.Length != 32 || !properties.Version.All(char.IsAsciiHexDigit))) ||
            id.AbsolutePath != (properties.Version is null
                ? $"/secrets/{properties.Name}" : $"/secrets/{properties.Name}/{properties.Version}"))
        {
            throw new NativeCoordinateException();
        }
    }

    internal AzureSecretMetadata Metadata(SecretProperties properties, AzureSecretAddress? selected,
        bool requireVersion)
    {
        ValidateProperties(properties, selected, requireVersion);
        return new AzureSecretMetadata(new SecretReference(Authority,
            new AzureSecretAddress(properties.Name, properties.Version)), properties.Enabled,
            properties.NotBefore, properties.ExpiresOn, properties.CreatedOn, properties.UpdatedOn,
            properties.ContentType, properties.Tags);
    }

    internal AzureSecretMetadata DeletedMetadata(DeletedSecret deleted, AzureSecretAddress? selected)
    {
        ValidateProperties(deleted.Properties, selected, false);
        if (deleted.RecoveryId is not { IsAbsoluteUri: true } recovery ||
            !AzureOriginTransport.SameOrigin(Vault, recovery) || recovery.Query.Length != 0 ||
            recovery.AbsolutePath != $"/deletedsecrets/{deleted.Name}")
        {
            throw new NativeCoordinateException();
        }
        var properties = deleted.Properties;
        return new AzureSecretMetadata(new SecretReference(Authority,
            new AzureSecretAddress(properties.Name, properties.Version)), properties.Enabled,
            properties.NotBefore, properties.ExpiresOn, properties.CreatedOn, properties.UpdatedOn,
            properties.ContentType, properties.Tags, deleted.DeletedOn, deleted.ScheduledPurgeDate);
    }
}

internal sealed class NativeCoordinateException : IOException
{
    public NativeCoordinateException() : base("Provider coordinates did not match the selected operation.") { }
}
