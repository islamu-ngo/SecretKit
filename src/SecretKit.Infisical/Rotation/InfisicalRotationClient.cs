using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>
/// Native v2 rotation metadata and explicit controls. SDK-safe transport is the default.
/// Borrowed transport and token sources remain host-owned; arbitrary host-controlled pipeline
/// HTTP, TLS, retries and logging policy is not enforced by the SDK.
/// Construction performs no I/O. No polling, runtime refresh or consumer activation is performed.
/// </summary>
public sealed partial class InfisicalRotationClient : IAsyncDisposable
{
    private readonly InfisicalRequestChannel _transport;
    private readonly InfisicalOperationAdmission _admission;
    private readonly InfisicalOperationTiming _timing;
    private readonly TimeSpan _shutdownTimeout;
    private readonly InfisicalNativeAuthority _administration;
    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _shutdown;
    private readonly AsyncOperationDrain.Scope _operations;
    private Task? _disposeTask;
    private bool _disposed;

    /// <summary>Borrows a connection and uses only the explicitly selected rotation administration identity.</summary>
    public InfisicalRotationClient(InfisicalConnection connection, InfisicalNativeAuthority administration)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(administration);
        _administration = administration;
        Authority = connection.Authority;
        _transport = connection.Transport;
        _admission = connection.Admission;
        _timing = connection.Timing;
        _shutdownTimeout = connection.ShutdownTimeout;
        _operations = _admission.CreateScope();
        _shutdown = CancellationTokenSource.CreateLinkedTokenSource(_admission.Shutdown);
    }

    /// <summary>The exact local authority required by rotation references; not a server permission grant.</summary>
    public SecretAuthority Authority { get; }

    /// <summary>Closes admission and awaits the original bounded shutdown attempt.</summary>
    /// <remarks>Reserved operations may settle. A timeout ends only this wait; owned cleanup still awaits actual drain.</remarks>
    /// <exception cref="TimeoutException">The configured shutdown bound elapsed before cleanup finished.</exception>
    public ValueTask DisposeAsync() => new(BeginShutdown());

    private Task BeginShutdown()
    {
        TaskCompletionSource completion;
        Task drained;
        lock (_gate)
        {
            if (_disposeTask is not null) return _disposeTask;
            _disposed = true;
            drained = _operations.Close();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _disposeTask = completion.Task;
        }
        InfisicalShutdown.Start(completion, drained, _shutdown, _shutdownTimeout, _timing.Clock);
        return completion.Task;
    }

    /// <summary>Observes bounded native rotation metadata for an explicitly authorized project scope.</summary>
    /// <remarks>Every returned row must have supported, unique, correctly scoped metadata, including rows
    /// beyond the local item limit. Completeness reflects local response coverage; no pagination or operation completion is invented.</remarks>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalRotationProgress>>> ListAsync(
        SecretReference scope, int maximumItems = 128, CancellationToken cancellationToken = default)
    {
        return await RunAsync(ExecuteAsync, cancellationToken: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalRotationProgress>>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(scope);
            budget.Check();
            if (maximumItems is < 1 or > 4096 || scope.Address is not InfisicalRotationScope address ||
                !scope.BelongsTo(Authority) || !_administration.Matches(Authority, address))
            {
                return SecretOutcome<InfisicalNativeList<InfisicalRotationProgress>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ReadWireAsync(address, RuntimeWire.ListSecretRotations(address.ProjectId), scope,
                null, null, budget, static c => c.ListSecretRotationsResult, wire =>
                {
                    var items = wire.SecretRotations;
                    var result = new List<InfisicalRotationProgress>(Math.Min(maximumItems, items.Length));
                    var ids = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var item in items)
                    {
                        budget.Check();
                        var progress = Project(item?.Metadata, address.ProjectId, null);
                        if (!ids.Add(progress.Address.RotationId)) throw new JsonException();
                        if (result.Count < maximumItems) result.Add(progress);
                    }
                    return new InfisicalNativeList<InfisicalRotationProgress>(result, items.Length <= maximumItems);
                }).ConfigureAwait(false);
        }
    }

    /// <summary>Observes the latest native state once, not an attributable operation completion.</summary>
    public ValueTask<SecretOutcome<InfisicalRotationProgress>> GetAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        OperationAsync(target, null, null, InfisicalRotationPrecondition.None, cancellationToken);

    /// <summary>Triggers one native rotation with retained dispatch evidence; acceptance remains pending, not completion.</summary>
    /// <remarks>Cancellation or response loss preserves uncertainty. No automatic retry, polling or consumer activation occurs.</remarks>
    public ValueTask<SecretOutcome<InfisicalRotationProgress>> RotateSecretsAsync(SecretReference target,
        InfisicalRotationReceipt receipt, InfisicalRotationPrecondition precondition = InfisicalRotationPrecondition.None,
        CancellationToken cancellationToken = default) =>
        OperationAsync(target, InfisicalRotationAction.RotateSecrets, receipt, precondition, cancellationToken);

    /// <summary>Explicitly changes automatic rotation and requires the correlated response to report the requested setting.</summary>
    /// <remarks>Compare-and-swap and idempotency requirements are Unsupported; retain receipts rather than replaying uncertainty.</remarks>
    public ValueTask<SecretOutcome<InfisicalRotationProgress>> SetAutomaticRotationAsync(SecretReference target,
        bool enabled, InfisicalRotationReceipt receipt,
        InfisicalRotationPrecondition precondition = InfisicalRotationPrecondition.None,
        CancellationToken cancellationToken = default) =>
        OperationAsync(target, enabled ? InfisicalRotationAction.EnableAutomaticRotation :
            InfisicalRotationAction.DisableAutomaticRotation, receipt, precondition, cancellationToken);

    private async ValueTask<SecretOutcome<InfisicalRotationProgress>> OperationAsync(SecretReference target,
        InfisicalRotationAction? action, InfisicalRotationReceipt? receipt,
        InfisicalRotationPrecondition precondition, CancellationToken cancellationToken)
    {
        return await RunAsync(ExecuteAsync,
            () => receipt?.Dispatch switch { InfisicalRotationDispatch.ResponseUnknown => DispatchEvidence.PossiblyDispatched, InfisicalRotationDispatch.ResponseObserved => DispatchEvidence.Applied, InfisicalRotationDispatch.Rejected => DispatchEvidence.Rejected, _ => DispatchEvidence.NotDispatched },
            cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalRotationProgress>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(target);
            budget.Check();
            if (target.Address is not InfisicalRotationAddress address || !target.BelongsTo(Authority) ||
                !_administration.Matches(Authority, address) ||
                (action is { } selected && (receipt is null || !receipt.Available(target, selected))))
            {
                return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
            }
            if (!Enum.IsDefined(precondition))
            {
                return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            if (precondition != InfisicalRotationPrecondition.None)
            {
                return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.UnsupportedContract));
            }
            bool? enabled = action switch
            {
                InfisicalRotationAction.EnableAutomaticRotation => true,
                InfisicalRotationAction.DisableAutomaticRotation => false,
                _ => null
            };
            var outcome = await SendDetailAsync(address, target, action, receipt, budget).ConfigureAwait(false);
            if (!outcome.IsSuccess) return outcome;
            var progress = outcome.Value;
            if (enabled is not null && progress.AutoRotationEnabled != enabled)
                return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
            budget.Check();
            receipt?.Observe(progress, enabled is null ? InfisicalRotationEffect.AcceptedPending :
                InfisicalRotationEffect.AutomaticRotationSettingApplied);
            return outcome;
        }
    }

    private async ValueTask<SecretOutcome<T>> RunAsync<T>(
        Func<OperationBudget, ValueTask<SecretOutcome<T>>> execute,
        Func<DispatchEvidence>? evidence = null, CancellationToken cancellationToken = default) where T : notnull
    {
        using var publication = InfisicalDiagnostics.HoldPublication();
        cancellationToken.ThrowIfCancellationRequested();
        IDisposable operationLease = _operations.Enter();
        try
        {
            // Shutdown applies to pre-dispatch admission only. Reserved sends keep their caller/deadline budget.
            return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock, InfisicalOperation.Rotation,
                execute, evidence, publication: publication, caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            operationLease.Dispose();
        }
    }

    internal async ValueTask<SecretOutcome<HttpResponseMessage>> SendConstructedAsync(InfisicalNativeAddress address,
        HttpRequestMessage request, SecretReference target, InfisicalRotationAction? action,
        InfisicalRotationReceipt? receipt, OperationBudget budget)
    {
        using var ownedRequest = request;
        var cancellationToken = budget.Token;
        HttpResponseMessage? response = null;
        IDisposable? responseCallbacks = null;
        using var admission = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _shutdown.Token);
        bool reserved = false;
        try
        {
            lock (_gate)
            {
                if (_disposed || _admission.IsClosed) return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            InfisicalNativeRequestIntent intent;
            const string collection = "/api/v2/secret-rotations";
            if (address is InfisicalRotationScope scope)
            {
                intent = new(HttpMethod.Get, collection,
                    new Dictionary<string, string> { ["projectId"] = scope.ProjectId });
            }
            else
            {
                var rotation = (InfisicalRotationAddress)address;
                string path = collection + "/" + Uri.EscapeDataString(WireProfile(rotation.Profile)) +
                    "/" + Uri.EscapeDataString(rotation.RotationId);
                HttpMethod method = action switch
                {
                    InfisicalRotationAction.RotateSecrets => HttpMethod.Post,
                    InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation => HttpMethod.Patch,
                    _ => HttpMethod.Get
                };
                intent = new(method, action == InfisicalRotationAction.RotateSecrets ? path + "/rotate-secrets" : path);
            }
            if (!intent.TryBind(request, _transport.Origin))
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            budget.Check();
            var tokenOutcome = await InfisicalDiagnostics.InvokeHostAsync(budget, () => _administration.Tokens.GetTokenAsync(admission.Token)).ConfigureAwait(false);
            if (!tokenOutcome.IsSuccess)
            {
                budget.Check();
                lock (_gate)
                {
                    if (_disposed || _admission.IsClosed) return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
                }
                return tokenOutcome.ConvertFailure<HttpResponseMessage>();
            }
            using var token = tokenOutcome.Value;
            budget.Check();
            lock (_gate)
            {
                if (_disposed || _admission.IsClosed) return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            if (token.ExpiresAt <= _timing.Clock.GetUtcNow())
            {
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Expired));
            }
            if (InfisicalBearer.CreateHeader(token.Material) is not { } authorization)
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            request.Headers.Authorization = authorization;
            budget.Check();
            lock (_gate)
            {
                budget.Check();
                if (_disposed || _admission.IsClosed || action is { } selected && !receipt!.Begin(target, selected))
                    return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
                reserved = true;
            }
            if (action is not null) HttpOperationMetadata.MarkMutation(request);
            responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
            response = await _transport.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is { } final && final != request.RequestUri)
            {
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
            }
            if (response.IsSuccessStatusCode)
            {
                // The generated response type owns the exact success code, checked before body ingress.
                var completed = SecretOutcome<HttpResponseMessage>.Success(response);
                response = null;
                return completed;
            }
            SecretErrorCode code = HttpStatusClassifier.ClassifyCode(response.StatusCode, HttpFailureProfile.InfisicalRotation);
            if (action is not null && code is SecretErrorCode.Invalid or SecretErrorCode.Denied or
                SecretErrorCode.Conflict or SecretErrorCode.NotFoundOrInaccessible)
            {
                receipt!.Reject();
            }
            if (receipt?.Dispatch == InfisicalRotationDispatch.ResponseUnknown) code = SecretErrorCode.Unknown;
            return await InfisicalFailureResponse.ReadAsync<HttpResponseMessage>(response, _transport.ResponseLimit,
                _timing.Clock, code, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!reserved && !cancellationToken.IsCancellationRequested &&
            _shutdown.IsCancellationRequested)
        {
            return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("Native rotation operation canceled.", cancellationToken);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException or
            JsonException or FormatException or OperationCanceledException)
        {
            budget.Check();
            if (!reserved)
            {
                lock (_gate)
                {
                    if (_disposed || _admission.IsClosed) return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
                }
            }
            return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(exception is JsonException
                    ? SecretErrorCode.UncertainResponse : SecretErrorCode.DispatchTransportFailure));
        }
        finally
        {
            try { response?.Dispose(); }
            finally { responseCallbacks?.Dispose(); }
        }
    }

    private static InfisicalRotationProgress Project(IWireRotationMetadata? item, string project,
        InfisicalRotationAddress? expected)
    {
        if (item is null || !Guid.TryParseExact(item.Id, "D", out _) || item.ProjectId != project ||
            !ValidText(item.ProjectId) || !TryProfile(item.Type, out var profile) || !ValidText(item.EnvironmentSlug) ||
            !ValidText(item.FolderPath) || !ValidText(item.RotationStatus) ||
            (item.LastRotationJobId is { } job && !ValidText(job)) ||
            (expected is not null && (item.Id != expected.RotationId || profile != expected.Profile ||
                item.EnvironmentSlug != expected.Environment || item.FolderPath != expected.Folder)))
            throw new JsonException();
        try
        {
            var address = new InfisicalRotationAddress(project, item.EnvironmentSlug, item.FolderPath, profile, item.Id);
            return new(address, item.RotationStatus, item.AutomaticEnabled, item.LastManual, item.LastRotationAttemptedAt,
                item.LastRotatedAt, item.NextRotationAt, item.LastRotationJobId);
        }
        catch (ArgumentException) { throw new JsonException(); }

        static bool ValidText(string text) => !string.IsNullOrWhiteSpace(text) && text.Length <= 1024 && !text.Any(char.IsControl);
    }

    internal static bool TryProfile(string wire, out InfisicalRotationProfile profile)
    {
        InfisicalRotationProfile? selected = wire switch
        {
            "auth0-client-secret" => InfisicalRotationProfile.Auth0ClientSecret,
            "aws-iam-user-secret" => InfisicalRotationProfile.AwsIamUserSecret,
            "azure-client-secret" => InfisicalRotationProfile.AzureClientSecret,
            "cloudflare-api-token" => InfisicalRotationProfile.CloudflareApiToken,
            "cloudflare-r2-access-key" => InfisicalRotationProfile.CloudflareR2AccessKey,
            "convex-access-key" => InfisicalRotationProfile.ConvexAccessKey,
            "databricks-service-principal-secret" => InfisicalRotationProfile.DatabricksServicePrincipalSecret,
            "datadog-api-key" => InfisicalRotationProfile.DatadogApiKey,
            "datadog-application-key-secret" => InfisicalRotationProfile.DatadogApplicationKeySecret,
            "dbt-service-token" => InfisicalRotationProfile.DbtServiceToken,
            "fireworks-api-key" => InfisicalRotationProfile.FireworksApiKey,
            "gcp-service-account-key" => InfisicalRotationProfile.GcpServiceAccountKey,
            "hp-ilo-local-account" => InfisicalRotationProfile.HpIloLocalAccount,
            "ldap-password" => InfisicalRotationProfile.LdapPassword,
            "litellm-api-key" => InfisicalRotationProfile.LitellmApiKey,
            "mongodb-credentials" => InfisicalRotationProfile.MongodbCredentials,
            "mssql-credentials" => InfisicalRotationProfile.MssqlCredentials,
            "mysql-credentials" => InfisicalRotationProfile.MysqlCredentials,
            "okta-client-secret" => InfisicalRotationProfile.OktaClientSecret,
            "open-router-api-key" => InfisicalRotationProfile.OpenRouterApiKey,
            "openai-service-account" => InfisicalRotationProfile.OpenaiServiceAccount,
            "oracledb-credentials" => InfisicalRotationProfile.OracledbCredentials,
            "postgres-credentials" => InfisicalRotationProfile.PostgresCredentials,
            "redis-credentials" => InfisicalRotationProfile.RedisCredentials,
            "salesforce-oauth-credentials" => InfisicalRotationProfile.SalesforceOauthCredentials,
            "snowflake-user-key-pair" => InfisicalRotationProfile.SnowflakeUserKeyPair,
            "stripe-api-key" => InfisicalRotationProfile.StripeApiKey,
            "supabase-api-key" => InfisicalRotationProfile.SupabaseApiKey,
            "unix-linux-local-account" => InfisicalRotationProfile.UnixLinuxLocalAccount,
            "windows-local-account" => InfisicalRotationProfile.WindowsLocalAccount,
            _ => null
        };
        profile = selected.GetValueOrDefault();
        return selected.HasValue;
    }

    internal static string WireProfile(InfisicalRotationProfile profile) => profile switch
    {
        InfisicalRotationProfile.Auth0ClientSecret => "auth0-client-secret",
        InfisicalRotationProfile.AwsIamUserSecret => "aws-iam-user-secret",
        InfisicalRotationProfile.AzureClientSecret => "azure-client-secret",
        InfisicalRotationProfile.CloudflareApiToken => "cloudflare-api-token",
        InfisicalRotationProfile.CloudflareR2AccessKey => "cloudflare-r2-access-key",
        InfisicalRotationProfile.ConvexAccessKey => "convex-access-key",
        InfisicalRotationProfile.DatabricksServicePrincipalSecret => "databricks-service-principal-secret",
        InfisicalRotationProfile.DatadogApiKey => "datadog-api-key",
        InfisicalRotationProfile.DatadogApplicationKeySecret => "datadog-application-key-secret",
        InfisicalRotationProfile.DbtServiceToken => "dbt-service-token",
        InfisicalRotationProfile.FireworksApiKey => "fireworks-api-key",
        InfisicalRotationProfile.GcpServiceAccountKey => "gcp-service-account-key",
        InfisicalRotationProfile.HpIloLocalAccount => "hp-ilo-local-account",
        InfisicalRotationProfile.LdapPassword => "ldap-password",
        InfisicalRotationProfile.LitellmApiKey => "litellm-api-key",
        InfisicalRotationProfile.MongodbCredentials => "mongodb-credentials",
        InfisicalRotationProfile.MssqlCredentials => "mssql-credentials",
        InfisicalRotationProfile.MysqlCredentials => "mysql-credentials",
        InfisicalRotationProfile.OktaClientSecret => "okta-client-secret",
        InfisicalRotationProfile.OpenRouterApiKey => "open-router-api-key",
        InfisicalRotationProfile.OpenaiServiceAccount => "openai-service-account",
        InfisicalRotationProfile.OracledbCredentials => "oracledb-credentials",
        InfisicalRotationProfile.PostgresCredentials => "postgres-credentials",
        InfisicalRotationProfile.RedisCredentials => "redis-credentials",
        InfisicalRotationProfile.SalesforceOauthCredentials => "salesforce-oauth-credentials",
        InfisicalRotationProfile.SnowflakeUserKeyPair => "snowflake-user-key-pair",
        InfisicalRotationProfile.StripeApiKey => "stripe-api-key",
        InfisicalRotationProfile.SupabaseApiKey => "supabase-api-key",
        InfisicalRotationProfile.UnixLinuxLocalAccount => "unix-linux-local-account",
        InfisicalRotationProfile.WindowsLocalAccount => "windows-local-account",
        _ => throw new ArgumentException("Invalid native rotation profile.")
    };
}
