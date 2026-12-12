using System.Buffers;
using System.Net;
using System.Security.Cryptography;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.AzureKeyVault.Management.Internal;

/// <summary>Last controlled SDK send boundary. Host transport internals remain host responsibility.</summary>
internal sealed class ControlledTransport(HttpPipelineTransport inner, Uri origin, string? path,
    RequestMethod method, string? apiVersion, int[] statuses, int maximumBytes,
    ManagementReceipt? receipt = null) : HttpPipelineTransport
{
    private readonly ManagementRoute _route = new(origin, path, apiVersion);
    private readonly Lock _gate = new();
    private readonly HashSet<string> _statusUrls = new(StringComparer.Ordinal);
    private StatusCheckScope? _activeStatusCheck;
    private HttpStatusCode _lastStatus;
    private HttpStatusCode? _definitiveMutationStatus;
    private bool _hasContinuation;
    private string? _sdkRequest;

    internal void CaptureInitialRequest(HttpMessage message)
    {
        if (_route.Path is not null) return;
        Uri uri = message.Request.Uri.ToUri();
        if (!_route.Trusted(uri) || message.Request.Method != method || !_route.Revision(uri))
            throw new BoundaryException();
        lock (_gate)
        {
            if (_sdkRequest is not null) throw new BoundaryException();
            _sdkRequest = uri.AbsoluteUri;
        }
    }

    internal HttpStatusCode LastStatus
    {
        get { lock (_gate) return _lastStatus; }
    }

    internal HttpStatusCode? DefinitiveMutationStatus
    {
        get { lock (_gate) return _definitiveMutationStatus; }
    }

    internal bool HasContinuation
    {
        get { lock (_gate) return _hasContinuation; }
    }

    internal StatusCheckScope BeginStatusCheck()
    {
        lock (_gate)
        {
            if (_activeStatusCheck is not null)
                throw new InvalidOperationException("A status check is already active on this transport.");
            var scope = new StatusCheckScope(this);
            _activeStatusCheck = scope;
            return scope;
        }
    }

    internal sealed class StatusCheckScope : IDisposable
    {
        private readonly ControlledTransport _transport;
        private int _requests;
        private bool _disposed;
        private NativeProvisioningState _operationState = NativeProvisioningState.Unknown;

        internal StatusCheckScope(ControlledTransport transport) => _transport = transport;

        internal SecretErrorCode? Rejection { get; private set; }

        internal void RecordRejection(SecretErrorCode code) => Rejection ??= code;

        internal NativeProvisioningState OperationState
        {
            get { lock (_transport._gate) return _operationState; }
        }

        internal bool TryBeginRequest()
        {
            lock (_transport._gate)
            {
                return !_disposed && ++_requests <= 2;
            }
        }

        internal void RecordState(NativeProvisioningState state)
        {
            lock (_transport._gate)
            {
                if (!_disposed && ReferenceEquals(_transport._activeStatusCheck, this))
                    _operationState = state;
            }
        }

        public void Dispose()
        {
            lock (_transport._gate)
            {
                _disposed = true;
                _operationState = NativeProvisioningState.Unknown;
                if (ReferenceEquals(_transport._activeStatusCheck, this))
                    _transport._activeStatusCheck = null;
            }
        }
    }

    public override Request CreateRequest() => inner.CreateRequest();
    public override void Process(HttpMessage message) => throw new InvalidOperationException("Use asynchronous operations.");

    public override async ValueTask ProcessAsync(HttpMessage message)
    {
        Uri uri = message.Request.Uri.ToUri();
        StatusCheckScope? check = AdmitRequest(message, uri);
        message.BufferResponse = false;
        if (check is null && receipt is not null && message.Request.Headers.Contains("Authorization"))
            receipt.BeginDispatch();

        await inner.ProcessAsync(message).ConfigureAwait(false);
        var response = message.Response;
        var status = (HttpStatusCode)response.Status;
        RecordStatus(status, check);
        try
        {
            ValidateStatus(status, check);
            if (receipt is not null)
                ValidateStatusUrls(uri, response, receipt, check);
            if (response.Headers.TryGetValue(name: "Content-Length", value: out var declared) &&
                long.TryParse(declared, out var bytes) && bytes > maximumBytes)
                throw new BoundaryException();

            if (response.ContentStream is { } stream)
                await BufferResponseAsync(response, stream, check, message.CancellationToken).ConfigureAwait(false);
        }
        catch (Exception primary)
        {
            DisposeRejectedResponse(response, primary);
            throw;
        }
    }

    private StatusCheckScope? AdmitRequest(HttpMessage message, Uri uri)
    {
        StatusCheckScope? check;
        bool issued;
        lock (_gate)
        {
            check = _activeStatusCheck;
            issued = check is not null && _statusUrls.Contains(uri.AbsoluteUri);
        }

        if (!_route.Trusted(uri)) throw new BoundaryException();
        bool original = _route.IsOriginal(uri, _sdkRequest);
        if (check is null)
        {
            if (!original || message.Request.Method != method) throw new BoundaryException();
        }
        else if (message.Request.Method != RequestMethod.Get || !(original || issued) || !check.TryBeginRequest())
        {
            throw new BoundaryException();
        }

        message.CancellationToken.ThrowIfCancellationRequested();
        ValidateRequestSize(message.Request.Content);
        return check;
    }

    private void ValidateRequestSize(RequestContent? content)
    {
        if (content is not null && (!content.TryComputeLength(out var length) || length > maximumBytes))
            throw new BoundaryException();
    }

    private void RecordStatus(HttpStatusCode responseStatus, StatusCheckScope? check)
    {
        lock (_gate)
        {
            _lastStatus = responseStatus;
            if (check is null && receipt?.Evidence == DispatchEvidence.PossiblyDispatched &&
                SecretKit.AzureKeyVault.Internal.AzureFailureClassification.IsDefinitiveMutationRejection(responseStatus))
            {
                _definitiveMutationStatus = responseStatus;
                receipt.Record(responseStatus == HttpStatusCode.Conflict ?
                    DispatchEvidence.Conflict : DispatchEvidence.Rejected);
            }
        }
    }

    private void ValidateStatus(HttpStatusCode status, StatusCheckScope? check)
    {
        if (check is not null && status >= HttpStatusCode.BadRequest)
        {
            // Keep an observation failure out of the ARM handle's terminal exception cache.
            var failure = SecretKit.AzureKeyVault.Internal.AzureFailureClassification.Code(status);
            check.RecordRejection(failure);
            throw new ObservationException(failure);
        }

        if (status < HttpStatusCode.BadRequest && (check is not null
                ? status is not (HttpStatusCode.OK or HttpStatusCode.Created or HttpStatusCode.Accepted or HttpStatusCode.NoContent)
                : !statuses.Contains((int)status)))
            throw new BoundaryException();
    }

    private void ValidateStatusUrls(Uri uri, Response response, ManagementReceipt mutation, StatusCheckScope? check)
    {
        foreach (string header in new[] { "Azure-AsyncOperation", "Location", "Operation-Location" })
        {
            if (!response.Headers.TryGetValue(name: header, value: out var value)) continue;
            if (!Uri.TryCreate(uri, value, out var next) || !_route.AcceptsOperation(next, mutation, header, issued: value))
                throw new BoundaryException();

            lock (_gate)
            {
                if (check is null) _statusUrls.Add(next.AbsoluteUri);
                else if (!_statusUrls.Contains(next.AbsoluteUri)) throw new BoundaryException();
            }
        }
    }

    private async ValueTask BufferResponseAsync(Response response, Stream stream, StatusCheckScope? check,
        CancellationToken cancellationToken)
    {
        // ARM's generated models require a buffered response. Read one byte past the cap to detect overflow.
        var buffer = new MemoryStream();
        try
        {
            using (stream)
            {
                await CopyBoundedAsync(stream, buffer, cancellationToken).ConfigureAwait(false);
                buffer.Position = 0;
                if (_route.RequiresValidation && response.Status < 400 && buffer.Length != 0)
                {
                    bool continuation = ArmResponse.Validate(buffer, _route, receipt, check);
                    lock (_gate) { _hasContinuation = continuation; }
                }

                // Only a successful handoff transfers the live buffer to the Azure response.
                response.ContentStream = buffer;
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
            buffer.Dispose();
            throw;
        }
    }

    private async ValueTask CopyBoundedAsync(Stream stream, MemoryStream buffer, CancellationToken cancellationToken)
    {
        var scratch = ArrayPool<byte>.Shared.Rent(Math.Min(val1: 8192, val2: maximumBytes + 1));
        try
        {
            while (true)
            {
                int remaining = maximumBytes - (int)buffer.Length;
                int count = await stream.ReadAsync(scratch.AsMemory(start: 0, length: Math.Min(val1: scratch.Length, val2: remaining + 1)),
                    cancellationToken).ConfigureAwait(false);
                if (count == 0) return;
                if (count > remaining) throw new BoundaryException();
                // MemoryStream growth copies the body but leaves the old array intact.
                byte[] previous = buffer.GetBuffer();
                buffer.Write(scratch, offset: 0, count);
                if (!ReferenceEquals(previous, buffer.GetBuffer())) CryptographicOperations.ZeroMemory(previous);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scratch);
            ArrayPool<byte>.Shared.Return(scratch);
        }
    }

    // A response was already rejected. Only a fatal disposal failure may supersede that diagnosis.
    private static void DisposeRejectedResponse(Response response, Exception primary)
    {
        try { response.Dispose(); }
        catch (Exception cleanup) when (FatalException.Find(cleanup) is null || FatalException.Find(primary) is not null)
        { }
    }

    internal sealed class BoundaryException() : IOException("Management boundary validation failed.");

    // Projection for status-only poll, audit, and inventory observations until their public migration.
    internal static SecretError Error(Exception exception) => new(exception switch
    {
        ObservationException observation => observation.Code,
        RequestFailedException { InnerException: BoundaryException } => SecretErrorCode.Invalid,
        BoundaryException or ArgumentException or FormatException => SecretErrorCode.Invalid,
        _ => SecretKit.AzureKeyVault.Internal.AzureFailureClassification.Code(exception)
    });

    internal sealed class ObservationException(SecretErrorCode code) : IOException("Status observation failed.")
    {
        internal SecretErrorCode Code { get; } = code;
    }
}
