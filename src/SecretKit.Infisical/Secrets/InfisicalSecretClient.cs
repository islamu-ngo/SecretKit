using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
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
    private readonly MutationReceiptIssuer _receipts;
    private readonly int _requestLimit;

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
        _receipts = connection.Receipts;
        _requestLimit = connection.Transport.RequestLimit;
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
            SecretOutcome<AcquiredRead> outcome = await AcquireReadAsync(reference, false, budget)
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
            SecretOutcome<AcquiredRead> outcome = await AcquireReadAsync(reference, true, budget)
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
        SecretReference reference, bool qualifyRevision, OperationBudget budget)
    {
        ArgumentNullException.ThrowIfNull(reference);
        budget.Check();
        if (!reference.BelongsTo(Authority) || reference.Address is not InfisicalSecretAddress address ||
            qualifyRevision && (address.Resolution != InfisicalResolution.Raw || address.IncludeImports))
        {
            return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
        }

        IDisposable operationLease = _admission.Enter();
        try
        {
            using HttpRequestMessage request = RuntimeWire.GetSecretByNameV4(address.Key, address.ProjectId,
                address.Environment, address.Folder, address.Version?.ToString(CultureInfo.InvariantCulture), "shared", "true",
                NativeWireBindings.Boolean(address.Resolution == InfisicalResolution.ExpandedReferences),
                NativeWireBindings.Boolean(address.IncludeImports));
            using var custody = new RuntimeWireMaterialScope(32);
            SecretOutcome<GetSecretByNameV4Result> outcome = await _dispatch.ReadResponseAsync(request, budget,
                (response, limit, token) => WireMaterialScope.ReadAsync(response, limit,
                    custody.Context.GetSecretByNameV4Result, token), typedResponse: true).ConfigureAwait(false);
            if (!outcome.IsSuccess)
            {
                return outcome.ConvertFailure<AcquiredRead>();
            }

            Secret secret = outcome.Value.Secret;
            if (secret.SecretKey != address.Key)
                return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.Invalid));
            if (secret.SecretValueHidden)
                return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.Denied));
            if (secret.Workspace != address.ProjectId || secret.Type != "shared" ||
                !address.IncludeImports && (secret.Environment != address.Environment || secret.SecretPath != address.Folder))
                return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.Invalid));
            if (secret.Tags?.Any(static tag => tag is null) == true ||
                secret.SecretMetadata?.Any(static pair => pair is null ||
                    pair.Key.Scalars < SecretMetadata.KeyMinimumLength ||
                    pair.Key.Scalars > SecretMetadata.KeyMaximumLength ||
                    pair.Value.Scalars < SecretMetadata.ValueMinimumLength ||
                    pair.Value.Scalars > SecretMetadata.ValueMaximumLength) == true)
                throw new JsonException();

            budget.Check();
            string? observedVersion = secret.Version.PositiveInt32?.ToString(CultureInfo.InvariantCulture);
            if (address.Version is { } requestedVersion &&
                observedVersion != requestedVersion.ToString(CultureInfo.InvariantCulture))
            {
                return SecretOutcome<AcquiredRead>.Failure(new SecretError(observedVersion is null
                    ? SecretErrorCode.Unknown : SecretErrorCode.Invalid));
            }

            InfisicalSecretRevision? revision = null;
            if (qualifyRevision)
            {
                string resource = secret.Id;
                if (string.IsNullOrWhiteSpace(resource) || resource.Length > 1024 ||
                    resource.AsSpan().ContainsAny(InfisicalOperationBudget.ControlCharacters) ||
                    secret.Version.PositiveInt32 is not { } version)
                    return SecretOutcome<AcquiredRead>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
                revision = new(_origin, address.ProjectId, address.Environment, address.Folder, resource, version);
            }

            var observation = new SecretObservation(reference, observedVersion, _timing.Clock.GetUtcNow(), SecretValidity.Valid);
            budget.Check();
            var result = SecretOutcome<AcquiredRead>.Success(new(secret.SecretValue, observation, revision));
            custody.Transfer();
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
        finally
        {
            operationLease.Dispose();
        }
    }
}
