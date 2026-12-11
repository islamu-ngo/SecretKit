using System.Globalization;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicProjection(InfisicalDynamicClient facade, DynamicClientState state)
{
    internal InfisicalDynamicDefinition? ProjectDefinition(DynamicDefinitionWireRow row,
        InfisicalDynamicTarget? target = null, Guid? expectedId = null)
    {
        if ((target is null ? !ValidName(row.Name) : row.Name != target.Name) ||
            !Guid.TryParse(row.Id, out Guid id) || id == Guid.Empty || (expectedId is not null && id != expectedId) ||
            !Guid.TryParse(row.FolderId, out Guid folder) || folder != facade.Scope.FolderId ||
            InfisicalDynamicProfile.ProviderFor(row.Type) is not { } provider ||
            InfisicalLeaseDuration.Parse(row.DefaultTtl) is not { } ttl ||
            row.Version < 0 || !DefinitionDate(row.CreatedAt, out _) || !DefinitionDate(row.UpdatedAt, out _))
            return null;

        var max = InfisicalLeaseDuration.Parse(row.MaxTtl);
        if (row.MaxTtl is not null && max is null || max?.Duration < ttl.Duration)
            return null;

        return state.ObserveDefinition(target ?? facade.Definition(row.Name), id, provider, ttl, max, row.Version, row.Status);
    }

    internal SecretOutcome<InfisicalDynamicDefinition> DefinitionResult<T>(SecretOutcome<T> response,
        Func<T, DynamicDefinitionWireRow?> evidence,
        InfisicalDynamicTarget target, Guid? expectedId, InfisicalDynamicMutationReceipt? receipt,
        InfisicalDynamicProvider? expectedProvider = null) where T : notnull
    {
        if (!response.IsSuccess)
        {
            return response.ConvertFailure<InfisicalDynamicDefinition>();
        }
        if (evidence(response.Value) is not { } returned ||
            ProjectDefinition(returned, target, expectedId) is not { } definition ||
            (expectedProvider is not null && definition.Provider != expectedProvider))
        {
            return SecretOutcome<InfisicalDynamicDefinition>.Failure(new SecretError(receipt is null
                ? SecretErrorCode.InvalidResponse : SecretErrorCode.UncertainResponse));
        }
        receipt?.Record(DispatchEvidence.Applied);
        return SecretOutcome<InfisicalDynamicDefinition>.Success(definition);
    }

    internal bool TryLease(DynamicLeaseWireRow row, InfisicalDynamicDefinition definition,
        InfisicalLeaseReference? expected, out InfisicalLeaseObservation? observation)
    {
        observation = null;
        if (!Guid.TryParse(row.Id, out Guid id) || id == Guid.Empty || (expected is not null && expected.Id != id) ||
            !Guid.TryParse(row.DynamicSecretId, out Guid definitionId) || definitionId != definition.Id ||
            !DefinitionDate(row.CreatedAt, out DateTimeOffset created) ||
            !DefinitionDate(row.ExpireAt, out DateTimeOffset expires) || expires <= created ||
            !DefinitionDate(row.UpdatedAt, out _) || row.Version < 0 ||
            (definition.MaximumTtl is { } max && expires - created > max.Duration))
        {
            return false;
        }
        string? status = row.Status;
        decimal version = row.Version;
        InfisicalLeaseReference reference = expected ?? state.ObserveLease(definition, id, created, expires, version, status);
        observation = new(reference, created, expires, version, status);
        return true;
    }

    private static bool DefinitionDate(string? text, out DateTimeOffset value) =>
        DateTimeOffset.TryParseExact(text,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd'T'HH:mm:ssK"],
            CultureInfo.InvariantCulture, DateTimeStyles.None, out value);
    private static bool ValidName(string? name) => !string.IsNullOrWhiteSpace(name) &&
        name.Length <= 64 && name is not ("." or "..") && !name.Any(char.IsControl);
}
