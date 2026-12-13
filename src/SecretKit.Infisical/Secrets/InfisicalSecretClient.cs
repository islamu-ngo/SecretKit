using System.Globalization;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Reads and changes static secrets through the selected connection.</summary>
public sealed partial class InfisicalSecretClient : ISecretReader
{
    private readonly InfisicalOperationTiming _timing;
    private readonly InfisicalOperationAdmission _admission;
    private readonly Uri _origin;

    internal bool HasSameOrigin(Uri origin) => origin.Scheme == _origin.Scheme &&
        origin.Port == _origin.Port && origin.DnsSafeHost == _origin.DnsSafeHost;
    private readonly InfisicalDispatch _dispatch;

    /// <summary>The borrowed connection responsible for transport and shutdown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public InfisicalConnection Connection { get; }

    /// <summary>Borrows a connection without acquiring credentials or starting work.</summary>
    public InfisicalSecretClient(InfisicalConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        Connection = connection;
        Authority = connection.Authority;
        _timing = connection.Timing;
        _admission = connection.Admission;
        _origin = connection.Transport.Origin;
        _dispatch = connection.Dispatch;
    }

    /// <summary>The connection's local authority for references; it grants no permissions.</summary>
    public SecretAuthority Authority { get; }

    /// <summary>Reads caller-owned material using this client's selected identity; dispose a successful read.</summary>
    /// <remarks>Missing required evidence yields Unknown; contradictory coordinates yield Invalid.
    /// Unreturned optional scope is not fabricated. Cancellation propagates; no fallback or replay occurs.</remarks>
    public async ValueTask<SecretOutcome<SecretRead>> ReadAsync(
        SecretReference reference, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock,
            InfisicalOperation.Read, ExecuteAsync, shutdown: _admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<SecretRead>> ExecuteAsync(OperationBudget budget)
        {
            SecretOutcome<AcquiredRead> outcome = await AcquireReadAsync(reference, ReadEvidence.Portable, budget)
                .ConfigureAwait(false);
            return outcome.IsSuccess
                ? SecretOutcome<SecretRead>.Success(new SecretRead(outcome.Value.Material, outcome.Value.Observation))
                : outcome.ConvertFailure<SecretRead>();
        }
    }

    /// <summary>Qualifies only raw, non-imported reads; resolved material has no resource-only revision.</summary>
    /// <remarks>The caller owns the successful read. Missing resource/scope/version evidence yields Unknown;
    /// contradictory returned scope yields Invalid. The revision proves no compare-and-swap capability.</remarks>
    public async ValueTask<SecretOutcome<InfisicalSecretRead>> ReadNativeAsync(
        SecretReference reference, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock,
            InfisicalOperation.Read, ExecuteAsync, shutdown: _admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalSecretRead>> ExecuteAsync(OperationBudget budget)
        {
            SecretOutcome<AcquiredRead> outcome = await AcquireReadAsync(reference, ReadEvidence.NativeRevision, budget)
                .ConfigureAwait(false);
            return outcome.IsSuccess
                ? SecretOutcome<InfisicalSecretRead>.Success(new InfisicalSecretRead(
                    outcome.Value.Material, outcome.Value.Observation, outcome.Value.Revision!))
                : outcome.ConvertFailure<InfisicalSecretRead>();
        }
    }

    private sealed record AcquiredRead(SecretMaterial Material, SecretObservation Observation,
        InfisicalSecretRevision? Revision);

    private async ValueTask<SecretOutcome<AcquiredRead>> AcquireReadAsync(
        SecretReference reference, ReadEvidence evidence, OperationBudget budget)
    {
        ArgumentNullException.ThrowIfNull(reference);
        budget.Check();
        if (!reference.BelongsTo(Authority) || reference.Address is not InfisicalSecretAddress address ||
            evidence == ReadEvidence.NativeRevision && (address.Resolution != InfisicalResolution.Raw || address.IncludeImports))
        {
            return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
        }

        using IDisposable operationLease = _admission.Enter();
        try
        {
            using HttpRequestMessage request = RuntimeWire.GetSecretByNameV4(secretName: address.Key, address.ProjectId,
                address.Environment, secretPath: address.Folder, version: address.Version?.ToString(CultureInfo.InvariantCulture), type: "shared", viewSecretValue: "true",
                expandSecretReferences: NativeWireBindings.Boolean(address.Resolution == InfisicalResolution.ExpandedReferences),
                includeImports: NativeWireBindings.Boolean(address.IncludeImports));
            request.Options.Set(HttpOperationMetadata.Key, SecretOperationSemantics.ReadOnly);
            using var custody = new RuntimeWireMaterialScope(32);
            SecretOutcome<GetSecretByNameV4Result> outcome = await _dispatch.ReadResponseAsync(request, budget,
                (response, limit, token) => WireMaterialScope.ReadAsync(response, limit,
                    custody.Context.GetSecretByNameV4Result, token), typedResponse: true).ConfigureAwait(false);
            if (!outcome.IsSuccess)
            {
                return outcome.ConvertFailure<AcquiredRead>();
            }

            var result = ObserveRead(outcome.Value.Secret, address, reference, evidence, budget);
            if (result.IsSuccess) custody.Transfer();
            return result;
        }
        catch (JsonException)
        {
            budget.Check();
            return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        }
        catch (OperationCanceledException)
        {
            return SecretOutcome<AcquiredRead>.Failure(new SecretError(budget.CancellationCode()));
        }
    }

    private enum ReadEvidence { Portable, NativeRevision }

    private SecretOutcome<AcquiredRead> ObserveRead(Secret secret, InfisicalSecretAddress address,
        SecretReference reference, ReadEvidence evidence, OperationBudget budget)
    {
        if (ValidateRead(secret, address) is { } error)
            return SecretOutcome<AcquiredRead>.Failure(new SecretError(error));

        budget.Check();
        int? version = secret.Version.PositiveInt32;
        if (address.Version is { } requested && version != requested)
            return SecretOutcome<AcquiredRead>.Failure(new SecretError(version is null
                ? SecretErrorCode.Unknown : SecretErrorCode.Invalid));

        InfisicalSecretRevision? revision = null;
        if (evidence == ReadEvidence.NativeRevision)
        {
            revision = InfisicalSecretRevision.Observe(_origin, address.Location, secret.Id, version);
            if (revision is null)
                return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        }

        var observation = new SecretObservation(reference, version?.ToString(CultureInfo.InvariantCulture),
            _timing.Clock.GetUtcNow(), SecretValidity.Valid);
        budget.Check();
        return SecretOutcome<AcquiredRead>.Success(new(secret.SecretValue, observation, revision));
    }

    private static SecretErrorCode? ValidateRead(Secret secret, InfisicalSecretAddress address)
    {
        if (secret.SecretKey != address.Key) return SecretErrorCode.Invalid;
        if (secret.SecretValueHidden) return SecretErrorCode.Denied;
        if (secret.Workspace != address.ProjectId || secret.Type != "shared" ||
            !address.IncludeImports && (secret.Environment != address.Environment || secret.SecretPath != address.Folder))
            return SecretErrorCode.Invalid;
        ValidateReadMetadata(secret);
        return null;
    }

    private static void ValidateReadMetadata(Secret secret)
    {
        if (secret.Tags?.Any(static tag => tag is null) == true ||
            secret.SecretMetadata?.Any(static pair => pair is null ||
                pair.Key.Scalars < SecretMetadata.KeyMinimumLength ||
                pair.Key.Scalars > SecretMetadata.KeyMaximumLength ||
                pair.Value.Scalars < SecretMetadata.ValueMinimumLength ||
                pair.Value.Scalars > SecretMetadata.ValueMaximumLength) == true)
            throw new JsonException();
    }
}
