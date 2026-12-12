using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal;

internal sealed class AzureSecretCoordinates(Uri vault, SecretAuthority authority)
{
    internal Uri Vault { get; } = vault;
    internal SecretAuthority Authority { get; } = authority;

    internal SecretObservation Observe(SecretProperties properties, AzureSecretAddress observed, DateTimeOffset observedAt,
        SecretReference? requestedReference = null) =>
        new(requestedReference ?? new SecretReference(Authority, observed),
            observed.Version, observedAt, Validity(properties, observedAt), properties.ExpiresOn);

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

    internal AzureSecretAddress ReadVersion(SecretProperties properties, AzureSecretAddress selected)
    {
        if (properties.Version is null) throw new NativeCoordinateException();
        return ReadAddress(properties, selected);
    }

    internal AzureSecretAddress ReadAddress(SecretProperties properties, AzureSecretAddress? selected = null)
    {
        if (properties.Id is not { IsAbsoluteUri: true } id || !AzureOriginTransport.SameOrigin(Vault, request: id) ||
            id.Query.Length != 0)
            throw new NativeCoordinateException();

        AzureSecretAddress address;
        try { address = new AzureSecretAddress(properties.Name, properties.Version); }
        catch (ArgumentException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new NativeCoordinateException();
        }
        if (id.AbsolutePath != address.Path || (selected is not null && !selected.Matches(address)))
            throw new NativeCoordinateException();
        return address;
    }

    internal AzureSecretMetadata Metadata(SecretProperties properties, AzureSecretAddress selected)
    {
        var observed = ReadVersion(properties, selected);
        return new AzureSecretMetadata(new SecretReference(Authority, observed), properties.Enabled,
            properties.NotBefore, properties.ExpiresOn, properties.CreatedOn, properties.UpdatedOn,
            properties.ContentType, properties.Tags);
    }

    internal AzureSecretMetadata DeletedMetadata(DeletedSecret deleted, AzureSecretAddress? selected)
    {
        var observed = ReadAddress(deleted.Properties, selected);
        if (deleted.RecoveryId is not { IsAbsoluteUri: true } recovery ||
            !AzureOriginTransport.SameOrigin(Vault, request: recovery) || recovery.Query.Length != 0 ||
            recovery.AbsolutePath != $"/deletedsecrets/{observed.Name}")
        {
            throw new NativeCoordinateException();
        }
        var properties = deleted.Properties;
        return new AzureSecretMetadata(new SecretReference(Authority, observed), properties.Enabled,
            properties.NotBefore, properties.ExpiresOn, properties.CreatedOn, properties.UpdatedOn,
            properties.ContentType, properties.Tags, deleted.DeletedOn, scheduledPurgeOn: deleted.ScheduledPurgeDate);
    }
}

internal sealed class NativeCoordinateException : IOException
{
    public NativeCoordinateException() : base("Provider coordinates did not match the selected operation.") { }
}
