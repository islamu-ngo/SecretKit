using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Authentication;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Closed, copied host proof. Disposal erases this copy, not host credentials.</summary>
public sealed class InfisicalLoginProof : IDisposable
{
    private readonly Lock _gate = new();
    private byte[]? _payload;
    internal ProofLoginStrategy Strategy { get; }

    private InfisicalLoginProof(ProofLoginStrategy strategy, string identityId, string? organizationSlug,
        Action<Utf8JsonWriter> fields)
    {
        ValidateText(identityId, 1024);
        if (organizationSlug is not null) ValidateText(organizationSlug, 64);
        Strategy = strategy;
        const int budget = 128 * 1024;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(budget);
        int written = 0;
        try
        {
            using var stream = new MemoryStream(buffer, index: 0, count: budget, writable: true);
            using (var writer = new Utf8JsonWriter(stream))
            {
                writer.WriteStartObject();
                writer.WriteString(propertyName: "identityId", value: identityId);
                if (organizationSlug is not null) writer.WriteString(propertyName: "organizationSlug", value: organizationSlug);
                fields(writer);
                writer.WriteEndObject();
            }
            written = checked((int)stream.Position);
            _payload = buffer.AsSpan(start: 0, length: written).ToArray();
        }
        catch (NotSupportedException)
        {
            written = budget;
            throw new ArgumentException("Proof exceeds its byte budget.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(start: 0, length: written > 0 ? written : budget));
            ArrayPool<byte>.Shared.Return(buffer, clearArray: false);
        }
    }

    /// <summary>Completed signed AliCloud GetCallerIdentity fields; no signing or key acquisition.</summary>
    public static InfisicalLoginProof AliCloud(string identityId, SecretMaterial accessKeyId,
        SecretMaterial signature, SecretMaterial signatureNonce, string timestamp, string version,
        string? organizationSlug = null)
    {
        ValidateText(timestamp, 1024);
        if (!DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ||
            !timestamp.Contains('T'))
            throw new ArgumentException("Invalid proof timestamp.");
        ValidateText(version, 1024);
        return new(ProofLoginStrategy.AliCloud, identityId, organizationSlug, writer =>
        {
            WriteMaterial(writer, "AccessKeyId", accessKeyId);
            writer.WriteString(propertyName: "Action", value: "GetCallerIdentity");
            writer.WriteString(propertyName: "Format", value: "JSON");
            WriteMaterial(writer, "Signature", signature);
            writer.WriteString(propertyName: "SignatureMethod", value: "HMAC-SHA1");
            WriteMaterial(writer, "SignatureNonce", signatureNonce);
            writer.WriteString(propertyName: "SignatureVersion", value: "1.0");
            writer.WriteString(propertyName: "Timestamp", value: timestamp);
            writer.WriteString(propertyName: "Version", value: version);
        });
    }

    /// <summary>Host-signed STS request body and headers in their native base64 representation.</summary>
    public static InfisicalLoginProof Aws(string identityId, SecretMaterial iamRequestBody,
        SecretMaterial iamRequestHeaders, string? iamHttpRequestMethod = null, string? organizationSlug = null)
    {
        if (iamHttpRequestMethod is not null) ValidateText(iamHttpRequestMethod, 1024);
        return new(ProofLoginStrategy.Aws, identityId, organizationSlug, writer =>
        {
            WriteMaterial(writer, "iamRequestBody", iamRequestBody);
            WriteMaterial(writer, "iamRequestHeaders", iamRequestHeaders);
            if (iamHttpRequestMethod is not null) writer.WriteString(propertyName: "iamHttpRequestMethod", value: iamHttpRequestMethod);
        });
    }

    /// <summary>Copies a host-acquired Azure JWT; does not acquire credentials or infer the selected principal.</summary>
    public static InfisicalLoginProof Azure(string identityId, SecretMaterial jwt, string? organizationSlug = null) =>
        JwtProof(ProofLoginStrategy.Azure, identityId, jwt, organizationSlug);
    /// <summary>Copies a host-acquired GCP JWT for the explicitly selected identity.</summary>
    public static InfisicalLoginProof Gcp(string identityId, SecretMaterial jwt, string? organizationSlug = null) =>
        JwtProof(ProofLoginStrategy.Gcp, identityId, jwt, organizationSlug);
    /// <summary>Copies JWT proof without interpreting claims as token-to-principal evidence.</summary>
    public static InfisicalLoginProof Jwt(string identityId, SecretMaterial jwt, string? organizationSlug = null) =>
        JwtProof(ProofLoginStrategy.Jwt, identityId, jwt, organizationSlug);
    /// <summary>Copies a host-supplied Kubernetes JWT without reading cluster credentials.</summary>
    public static InfisicalLoginProof Kubernetes(string identityId, SecretMaterial jwt, string? organizationSlug = null) =>
        JwtProof(ProofLoginStrategy.Kubernetes, identityId, jwt, organizationSlug);
    /// <summary>Copies host-supplied OIDC JWT proof without running an identity flow.</summary>
    public static InfisicalLoginProof Oidc(string identityId, SecretMaterial jwt, string? organizationSlug = null) =>
        JwtProof(ProofLoginStrategy.Oidc, identityId, jwt, organizationSlug);
    /// <summary>JWT-SVID only; this route does not accept X.509-SVID.</summary>
    public static InfisicalLoginProof Spiffe(string identityId, SecretMaterial jwt, string? organizationSlug = null) =>
        JwtProof(ProofLoginStrategy.Spiffe, identityId, jwt, organizationSlug);

    /// <summary>Copies an LDAP password and explicit username for the selected identity UUID.</summary>
    public static InfisicalLoginProof Ldap(string identityId, string username, SecretMaterial password,
        string? organizationSlug = null)
    {
        if (!WireUuidFormat.IsValid(identityId)) throw new ArgumentException("Invalid LDAP identity selection.");
        ValidateText(username, 255);
        return new(ProofLoginStrategy.Ldap, identityId, organizationSlug, writer =>
        {
            writer.WriteString(propertyName: "username", value: username);
            WriteMaterial(writer, "password", password, 1024);
        });
    }

    /// <summary>Signed OCI headers remain JSON proof fields, never transport headers.</summary>
    public static InfisicalLoginProof Oci(string identityId, string userOcid, SecretMaterial authorization,
        string host, string? date = null, string? xDate = null, string? organizationSlug = null)
    {
        ValidateText(userOcid, 1024);
        ValidateText(host, 1024);
        if (date is not null) ValidateText(date, 1024);
        if (xDate is not null) ValidateText(xDate, 1024);
        return new(ProofLoginStrategy.Oci, identityId, organizationSlug, writer =>
        {
            writer.WriteString(propertyName: "userOcid", value: userOcid);
            writer.WriteStartObject("headers");
            WriteMaterial(writer, "authorization", authorization);
            writer.WriteString(propertyName: "host", value: host);
            if (date is not null) writer.WriteString(propertyName: "date", value: date);
            if (xDate is not null) writer.WriteString(propertyName: "x-date", value: xDate);
            writer.WriteEndObject();
        });
    }

    /// <summary>Identity selection only. The host configures and owns mTLS certificate presentation.</summary>
    public static InfisicalLoginProof TlsCertificate(string identityId, string? organizationSlug = null) =>
        new(ProofLoginStrategy.TlsCertificate, identityId, organizationSlug, _ => { });

    private static InfisicalLoginProof JwtProof(ProofLoginStrategy strategy, string identityId, SecretMaterial jwt,
        string? organizationSlug) => new(strategy, identityId, organizationSlug, writer => WriteMaterial(writer, "jwt", jwt));

    private static void ValidateText(string value, int maximum)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maximum ||
            value.AsSpan().ContainsAny(InfisicalOperationBudget.ControlCharacters))
            throw new ArgumentException("Invalid protected proof field.");
    }

    private static void WriteMaterial(Utf8JsonWriter writer, string name, SecretMaterial material, int maximum = 16384)
    {
        ArgumentNullException.ThrowIfNull(material);
        material.Use((writer, name, maximum), static (characters, state) =>
        {
            if (characters.Length < 1 || characters.Length > state.maximum ||
                characters.ContainsAny(InfisicalOperationBudget.ControlCharacters))
                throw new ArgumentException("Invalid host proof material.");
            state.writer.WriteString(state.name, characters);
        });
    }

    internal byte[] CopyPayload()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_payload is null, this);
            return (byte[])_payload.Clone();
        }
    }

    /// <summary>Erases this proof's copied payload; the host retains its original credentials.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_payload is null) return;
            CryptographicOperations.ZeroMemory(_payload);
            _payload = null;
        }
    }
    /// <summary>Returns a fixed label without proof fields.</summary>
    public override string ToString() => "[InfisicalLoginProof]";
}

/// <summary>One explicit host-proof exchange. No principal acquisition, background login or replay.</summary>
public sealed partial class InfisicalProofAuthentication : IDisposable
{
    private readonly InfisicalTransportBinding _binding;
    private readonly RuntimeWire _wire;
    private readonly TimeProvider _time;
    private readonly int _responseLimit;
    private readonly int _requestLimit;
    private readonly TimeSpan _operationTimeout;
    private readonly InfisicalAuthTransportLease _lease;

    /// <summary>Creates a fixed-origin proof client without acquiring credentials; borrowed transport stays host-owned.</summary>
    public InfisicalProofAuthentication(Uri origin, InfisicalNetworkOptions? network = null,
        TimeProvider? timeProvider = null) : this(origin, network ?? new(), timeProvider, handler: null, ownsHandler: true) { }

    internal InfisicalProofAuthentication(Uri origin, HttpMessageHandler handler,
        InfisicalNetworkOptions? network = null, TimeProvider? timeProvider = null)
        : this(origin, network ?? new(), timeProvider, handler, ownsHandler: false) { }

    private InfisicalProofAuthentication(Uri origin, InfisicalNetworkOptions network,
        TimeProvider? timeProvider, HttpMessageHandler? handler, bool ownsHandler)
    {
        ArgumentNullException.ThrowIfNull(origin);
        InfisicalTransportBinding.ValidateOrigin(origin, network);
        if (!TransferLimits.IsValidByteBudget(network.MaximumResponseBytes))
            throw new ArgumentException("Invalid authentication response budget.");
        _time = timeProvider ?? TimeProvider.System;
        _responseLimit = network.MaximumResponseBytes;
        _requestLimit = network.MaximumRequestBytes;
        _operationTimeout = network.OperationTimeout;
        _binding = new(origin, network, handler, ownsHandler);
        _lease = new(_binding);
        _wire = new(_binding.Client);
    }

    /// <summary>Creates caller-retainable dispatch evidence bound to this authentication client.</summary>
    public InfisicalProofLoginReceipt CreateReceipt()
    {
        _lease.ThrowIfDisposed(this);
        return new(this);
    }

    /// <summary>Exchanges a copied host proof once and transfers a successful login to the caller.</summary>
    /// <remarks>Cancellation propagates while the receipt retains possible dispatch. Unknown is not permission to
    /// replay proof. The caller still owns the supplied proof and must dispose the returned login.</remarks>
    public async ValueTask<SecretOutcome<InfisicalProofLogin>> LoginAsync(InfisicalLoginProof proof,
        InfisicalProofLoginReceipt receipt, CancellationToken cancellationToken = default)
    {
        _lease.BeginOperation(this, cancellationToken);
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(_operationTimeout, _time,
                InfisicalOperation.ProofLogin, budget => ExecuteProofLoginAsync(proof, receipt, budget),
                () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lease.EndOperation();
        }
    }

    private async ValueTask<SecretOutcome<InfisicalProofLogin>> ExecuteProofLoginAsync(
        InfisicalLoginProof proof, InfisicalProofLoginReceipt receipt, OperationBudget budget)
    {
        CancellationToken operationToken = budget.Token;
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(receipt);
        operationToken.ThrowIfCancellationRequested();
        if (!ReferenceEquals(receipt.Owner, this) || receipt.Evidence != DispatchEvidence.NotDispatched)
            return SecretOutcome<InfisicalProofLogin>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
        byte[] payload = proof.CopyPayload();
        try
        {
            if (payload.Length > _requestLimit)
                return SecretOutcome<InfisicalProofLogin>.Failure(new SecretError(SecretErrorCode.RequestTooLarge));
            return await DispatchProofLoginAsync(proof.Strategy, payload, receipt, budget).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw new OperationCanceledException("Proof login canceled.", operationToken);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or
            InvalidOperationException or ArgumentOutOfRangeException)
        {
            return SecretOutcome<InfisicalProofLogin>.Failure(new SecretError(error is HttpRequestException or IOException
                ? SecretErrorCode.DispatchTransportFailure : SecretErrorCode.UncertainResponse));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private async ValueTask<SecretOutcome<InfisicalProofLogin>> DispatchProofLoginAsync(
        ProofLoginStrategy strategy, byte[] payload, InfisicalProofLoginReceipt receipt, OperationBudget budget)
    {
        CancellationToken operationToken = budget.Token;
        using var content = new ByteArrayContent(payload);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using HttpRequestMessage request = BuildRequest(strategy, content);
        _binding.BindRequest(request);
        DateTimeOffset sentAt = _time.GetUtcNow();
        budget.Check();
        HttpOperationMetadata.MarkMutation(request);
        if (!receipt.TryBeginDispatch())
            return SecretOutcome<InfisicalProofLogin>.Failure(new SecretError(SecretErrorCode.Invalid));
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
        using HttpResponseMessage response = await _wire.SendAsync(request, operationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            return await InfisicalAuthenticationResponse.ReadFailureAsync<InfisicalProofLogin>(
                response, _responseLimit, _time, receipt.Record, operationToken).ConfigureAwait(false);

        using var custody = new RuntimeWireMaterialScope(8);
        var dto = await WireMaterialScope.ReadAsync(response, _responseLimit,
            custody.Context.LoginWithUniversalAuthResult, operationToken).ConfigureAwait(false);
        if (dto is null)
            return SecretOutcome<InfisicalProofLogin>.Failure(new SecretError(SecretErrorCode.UncertainResponseTooLarge));
        if (!InfisicalAuthenticationResponse.IsValidLogin(dto))
            return SecretOutcome<InfisicalProofLogin>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        DateTimeOffset expiresAt = sentAt.AddSeconds(dto.ExpiresIn);
        var result = new InfisicalProofLogin(new(dto.AccessToken, expiresAt), dto.ExpiresIn, maximum: dto.AccessTokenMaxTTL);
        receipt.Record(DispatchEvidence.Applied);
        if (operationToken.IsCancellationRequested)
        {
            result.Dispose();
            operationToken.ThrowIfCancellationRequested();
        }
        custody.Transfer();
        return SecretOutcome<InfisicalProofLogin>.Success(result);
    }

    private static HttpRequestMessage BuildRequest(ProofLoginStrategy strategy, HttpContent content) => strategy switch
    {
        ProofLoginStrategy.AliCloud => RuntimeWire.LoginWithAlicloudAuth(content),
        ProofLoginStrategy.Aws => RuntimeWire.LoginWithAwsAuth(content),
        ProofLoginStrategy.Azure => RuntimeWire.LoginWithAzureAuth(content),
        ProofLoginStrategy.Gcp => RuntimeWire.LoginWithGcpAuth(content),
        ProofLoginStrategy.Jwt => RuntimeWire.LoginWithJwtAuth(content),
        ProofLoginStrategy.Kubernetes => RuntimeWire.LoginWithKubernetesAuth(content),
        ProofLoginStrategy.Ldap => RuntimeWire.LoginWithLdapAuth(content),
        ProofLoginStrategy.Oci => RuntimeWire.LoginWithOciAuth(content),
        ProofLoginStrategy.Oidc => RuntimeWire.LoginWithOidcAuth(content),
        ProofLoginStrategy.Spiffe => RuntimeWire.LoginWithSpiffeAuth(content),
        ProofLoginStrategy.TlsCertificate => RuntimeWire.LoginWithTlsCertAuth(content),
        _ => throw new InvalidOperationException("Invalid proof login binding.")
    };

    /// <summary>Releases owned transport resources without disposing borrowed pipelines or revoking logins.</summary>
    public void Dispose() => _lease.Dispose();
    /// <summary>Returns a fixed label without identity or origin details.</summary>
    public override string ToString() => "[InfisicalProofAuthentication]";
}

/// <summary>Caller-held dispatch evidence, not an idempotency key or rollback promise.</summary>
public sealed class InfisicalProofLoginReceipt
{
    internal InfisicalProofLoginReceipt(object owner) => Owner = owner;
    internal object Owner { get; }
    private int _evidence;
    /// <summary>Local dispatch evidence that survives login failure or cancellation.</summary>
    public DispatchEvidence Evidence => (DispatchEvidence)Volatile.Read(ref _evidence);
    internal bool TryBeginDispatch() => Interlocked.CompareExchange(location1: ref _evidence,
        value: (int)DispatchEvidence.PossiblyDispatched, comparand: (int)DispatchEvidence.NotDispatched) == (int)DispatchEvidence.NotDispatched;
    internal void Record(DispatchEvidence evidence) => Volatile.Write(location: ref _evidence, value: (int)evidence);
    /// <summary>Returns evidence without proof or token material.</summary>
    public override string ToString() => $"[InfisicalProofLoginReceipt:{Evidence}]";
}

/// <summary>Reported token lifetime; Max TTL is metadata, not an inferred original expiry ceiling.</summary>
public sealed class InfisicalProofLogin : IDisposable
{
    internal InfisicalProofLogin(InfisicalAccessToken token, double expiresIn, double maximum)
    {
        Token = token;
        ExpiresIn = TimeSpan.FromSeconds(expiresIn);
        AccessTokenMaxTtl = TimeSpan.FromSeconds(maximum);
    }
    /// <summary>The token owned by this login; explicit exports create ordinary plaintext.</summary>
    [JsonIgnore] public InfisicalAccessToken Token { get; }
    /// <summary>Provider-reported expiry interval.</summary>
    public TimeSpan ExpiresIn { get; }
    /// <summary>Provider-reported maximum TTL, not independently verified lifetime policy.</summary>
    public TimeSpan AccessTokenMaxTtl { get; }
    /// <summary>Disposes this login's token material without remote revocation.</summary>
    public void Dispose() => Token.Dispose();
    /// <summary>Returns a fixed label without token details.</summary>
    public override string ToString() => "[InfisicalProofLogin]";
}
