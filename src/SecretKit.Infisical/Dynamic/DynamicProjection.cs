using System.Globalization;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicProjection(InfisicalDynamicClient facade, DynamicClientState state)
{
    internal InfisicalDynamicDefinition? ProjectDefinition(DynamicDefinitionWireRow row,
        InfisicalDynamicTarget? target = null, DynamicDefinitionId? expectedId = null)
    {
        if (MatchDefinition(row, expectedId) is not { } id ||
            MatchTarget(row, target) is not { } matchedTarget ||
            InfisicalDynamicProfile.ProviderFor(row.Type) is not { } provider ||
            InfisicalLeaseDuration.Parse(row.DefaultTtl) is not { } ttl ||
            !ValidRevision(row))
            return null;

        var max = InfisicalLeaseDuration.Parse(row.MaxTtl);
        if (row.MaxTtl is not null && max is null || max?.Duration < ttl.Duration)
            return null;

        return state.ObserveDefinition(matchedTarget, id, provider, ttl, max, row.Version, row.Status);
    }

    private static bool ValidRevision(DynamicDefinitionWireRow row) =>
        row.Version >= 0 && DefinitionDate(row.CreatedAt, out _) && DefinitionDate(row.UpdatedAt, out _);

    private InfisicalDynamicTarget? MatchTarget(DynamicDefinitionWireRow row, InfisicalDynamicTarget? target)
    {
        if (target is not null) return row.Name == target.Name ? target : null;
        return DynamicDefinitionName.Parse(row.Name) is { } parsed ? new(facade, parsed) : null;
    }

    private DynamicDefinitionId? MatchDefinition(DynamicDefinitionWireRow row, DynamicDefinitionId? expectedId) =>
        DynamicDefinitionId.Parse(row.Id) is { } id && (expectedId is null || id == expectedId) &&
        Guid.TryParse(row.FolderId, out Guid folder) && folder == facade.Scope.FolderId ? id : null;

    internal SecretOutcome<InfisicalDynamicDefinition> DefinitionResult<T>(SecretOutcome<T> response,
        Func<T, DynamicDefinitionWireRow?> evidence,
        InfisicalDynamicTarget target, DynamicDefinitionId? expectedId, InfisicalDynamicMutationReceipt? receipt,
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
        if (MatchLease(row, definition, expected) is not { } id ||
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
        observation = new(reference, createdAt: created, expiresAt: expires, version, status);
        return true;
    }

    private static DynamicLeaseId? MatchLease(DynamicLeaseWireRow row, InfisicalDynamicDefinition definition,
        InfisicalLeaseReference? expected) =>
        DynamicLeaseId.Parse(row.Id) is { } id && (expected is null || expected.LeaseId == id) &&
        DynamicDefinitionId.Parse(row.DynamicSecretId) == definition.DefinitionId ? id : null;

    private static bool DefinitionDate(string? text, out DateTimeOffset value) =>
        DateTimeOffset.TryParseExact(text,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd'T'HH:mm:ssK"],
            CultureInfo.InvariantCulture, DateTimeStyles.None, out value);
}
