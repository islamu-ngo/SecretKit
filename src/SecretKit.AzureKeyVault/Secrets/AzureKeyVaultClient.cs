using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.AzureKeyVault.Internal;
using SecretKit.AzureKeyVault.Internal.Lifecycle;
using SecretKit.AzureKeyVault.Internal.Secrets;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault;

/// <summary>
/// Selected Key Vault reads and native writes. Credentials and injected transports stay host-owned.
/// Azure diagnostics and automatic retries are disabled; host instrumentation is independent.
/// </summary>
public sealed class AzureKeyVaultClient : ISecretReader, ISecretInventory, IDisposable
{
    private readonly AzureClientLifetime _lifetime;
    private readonly AzureClientOperations _operations;
    private readonly AzureSecretReader _reader;
    private readonly AzureSecretWriter _writer;
    private readonly AzureSecretInventory _inventory;
    private readonly AzureNativeLifecycle _native;
    private readonly AzureBackupOperations _backup;
    private readonly MutationReceiptIssuer _receipts = new();

    /// <summary>
    /// Accepts HTTPS vault origins in public, US government, or China Azure clouds.
    /// Private endpoints retain their normal vault DNS name and TLS validation.
    /// </summary>
    /// <param name="vaultUri">A fixed trusted HTTPS vault origin without path, query or user information.</param>
    /// <param name="credential">The explicitly selected host-owned credential; construction does not acquire a token.</param>
    /// <param name="transport">An optional host-owned transport; its own instrumentation and retry policy remain host responsibility.</param>
    /// <param name="timeProvider">The clock used for validity observations, or the system clock.</param>
    /// <param name="maximumResponseBytes">The local response limit, from 1 KiB through 16 MiB.</param>
    /// <param name="operationTimeout">Optional cooperative deadline for one public operation.</param>
    /// <exception cref="ArgumentNullException">The vault URI or credential is null.</exception>
    /// <exception cref="ArgumentException">The vault URI is not an admitted origin.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The response limit is outside its supported range.</exception>
    public AzureKeyVaultClient(Uri vaultUri, TokenCredential credential,
        HttpPipelineTransport? transport = null, TimeProvider? timeProvider = null,
        int maximumResponseBytes = 1024 * 1024, TimeSpan? operationTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        ArgumentNullException.ThrowIfNull(credential);
        if (!TransferLimits.IsValidByteBudget(maximumResponseBytes))
        {
            throw new ArgumentOutOfRangeException(nameof(maximumResponseBytes));
        }

        if (!vaultUri.IsAbsoluteUri || vaultUri.Scheme != Uri.UriSchemeHttps ||
            !vaultUri.IsDefaultPort || vaultUri.UserInfo.Length != 0 ||
            vaultUri.AbsolutePath != "/" || vaultUri.Query.Length != 0 || vaultUri.Fragment.Length != 0 ||
            !AzureOriginTransport.IsTrustedVault(vaultUri.Host))
        {
            throw new ArgumentException("A trusted HTTPS vault origin is required.", nameof(vaultUri));
        }

        if (operationTimeout is { } timeout && !TransferLimits.IsValidTimeout(timeout))
            throw new ArgumentOutOfRangeException(nameof(operationTimeout));

        var time = timeProvider ?? TimeProvider.System;
        var coordinates = new AzureSecretCoordinates(vaultUri, Authority);
        _lifetime = AzureOriginTransport.Select(transport, out var selected);
        try
        {
            var origin = new AzureOriginTransport(vaultUri, selected, maximumResponseBytes, _receipts);
            var reads = new AzureReadBindingPolicy();
            var options = origin.Options();
            options.AddPolicy(reads, HttpPipelinePosition.PerCall);
            var sdk = new SecretClient(vaultUri, credential, options);
            var writes = new AzureMutationCoordinator(vaultUri, credential, origin.Options(), _receipts, maximumResponseBytes, coordinates);
            _operations = new(_lifetime, time, operationTimeout);
            _reader = new(sdk, reads, coordinates, time);
            _writer = new(writes, _receipts, coordinates);
            _inventory = new(sdk, origin, coordinates, time);
            _native = new(sdk, writes, _inventory, coordinates);
            _backup = new(sdk, writes, coordinates, maximumResponseBytes);
        }
        catch { _lifetime.Dispose(); throw; }
    }

    /// <summary>Gets this client's local reference-binding authority; it grants no remote permissions.</summary>
    public SecretAuthority Authority { get; } = new();

    /// <summary>Issues read-only local evidence for one exact reference owned by this client.</summary>
    /// <param name="target">The secret reference whose mutation evidence the caller will retain.</param>
    /// <returns>Undispatched evidence; issuance performs no I/O and grants no provider authority.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="target"/> is null.</exception>
    /// <exception cref="ArgumentException">The reference does not belong to this client or is not an Azure secret.</exception>
    public MutationReceipt CreateReceipt(SecretReference target)
    {
        using var admission = _lifetime.Enter();
        ArgumentNullException.ThrowIfNull(target);
        if (!target.BelongsTo(Authority) || target.Address is not AzureSecretAddress)
            throw new ArgumentException("The reference is outside this client's authority.", nameof(target));
        return _receipts.Create(target);
    }

    /// <summary>
    /// Creates a new native version. A receipt is single-use even when validation or cancellation
    /// prevents dispatch. Lost responses are never retried or reconciled as uniquely this caller's.
    /// The official SDK necessarily creates plaintext strings for its wire payload.
    /// </summary>
    /// <param name="request">An unversioned target and caller-owned material; only an unconditional write is supported.</param>
    /// <param name="receipt">Unused evidence issued by this client for the exact request target; retain it before awaiting.</param>
    /// <param name="cancellationToken">Cancels local waiting without proving that an already dispatched effect was undone.</param>
    /// <returns>The validated created version, or a bounded failure; a lost response retains uncertainty in the receipt.</returns>
    /// <exception cref="ArgumentNullException">The request or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed; inspect the retained receipt before recovery.</exception>
    public ValueTask<SecretOutcome<AzureSetSecretResult>> SetSecretAsync(
        AzureSetSecretRequest request, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.SetSecret, token => _writer.SetSecretAsync(request, receipt, token),
            receipt, cancellationToken);

    /// <summary>Reads independently owned material only when the returned secret is currently valid for consumption.</summary>
    /// <param name="reference">This client's current or exact-version secret reference.</param>
    /// <param name="cancellationToken">Cancels acquisition; cancellation is propagated.</param>
    /// <returns>A read the caller must dispose, or a bounded scope, validity or provider failure.</returns>
    /// <exception cref="ArgumentNullException">The reference is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<SecretRead>> ReadAsync(
        SecretReference reference, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.Read, token => _reader.ReadAsync(reference, token),
            null, cancellationToken);

    /// <summary>Collects bounded current-version metadata without reading values or proving permission to use them.</summary>
    /// <param name="scope">An Azure inventory scope bound to this client's authority.</param>
    /// <param name="cancellationToken">Cancels collection; cancellation is propagated.</param>
    /// <returns>Observations over a collection window, with explicit completeness, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
        SecretInventoryScope scope, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.Inventory, token => _inventory.InspectAsync(scope, token),
            null, cancellationToken);

    /// <summary>
    /// Retrieves an exact native version including disabled/expired metadata, unlike consumption ReadAsync.
    /// The service can still deny value access. Returned material is independently owned.
    /// </summary>
    /// <param name="target">This client's exact-version reference; an unversioned reference is unsupported.</param>
    /// <param name="cancellationToken">Cancels acquisition and propagates cancellation.</param>
    /// <returns>A caller-disposable read with native validity metadata, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The target is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<SecretRead>> GetSecretVersionAsync(
        SecretReference target, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeRead, token => _reader.GetSecretVersionAsync(target, token),
            null, cancellationToken);

    /// <summary>Collects bounded version metadata for one name without acquiring values or creating a remote snapshot.</summary>
    /// <param name="target">This client's unversioned secret reference.</param>
    /// <param name="scope">Page/item bounds under this client's authority.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates cancellation.</param>
    /// <returns>Native metadata with explicit completeness, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The target or scope is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<AzureNativeInventory>> GetSecretVersionsAsync(
        SecretReference target, AzureInventoryScope scope, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeInventory, token => _inventory.GetSecretVersionsAsync(target, scope, token),
            null, cancellationToken);

    /// <summary>Updates exact-version attributes without changing the value; null fields are omitted and empty tags clear tags.</summary>
    /// <param name="request">The bounded exact-version patch; conditional writes are unsupported.</param>
    /// <param name="receipt">Unused evidence issued by this client for the exact patch target.</param>
    /// <param name="cancellationToken">Cancels locally; dispatch uncertainty remains in the receipt.</param>
    /// <returns>Validated resulting metadata, or a bounded failure without mutation replay.</returns>
    /// <exception cref="ArgumentNullException">The request or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed; the attempt may already be consumed.</exception>
    public ValueTask<SecretOutcome<AzureSecretMetadata>> UpdatePropertiesAsync(
        AzureUpdatePropertiesRequest request, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeMutation, token => _writer.UpdatePropertiesAsync(request, receipt, token),
            receipt, cancellationToken);

    /// <summary>Observes native soft-deleted metadata without recovering the secret.</summary>
    /// <param name="target">This client's unversioned reference to the deleted name.</param>
    /// <param name="cancellationToken">Cancels acquisition and propagates cancellation.</param>
    /// <returns>Validated deleted metadata, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The target is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<AzureSecretMetadata>> GetDeletedSecretAsync(
        SecretReference target, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeRead, token => _native.GetDeletedSecretAsync(target, token),
            null, cancellationToken);

    /// <summary>Collects bounded soft-deleted metadata without secret values or a remote snapshot.</summary>
    /// <param name="scope">Page/item bounds under this client's authority.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates cancellation.</param>
    /// <returns>Deleted-secret observations with explicit completeness, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<AzureNativeInventory>> GetDeletedSecretsAsync(
        AzureInventoryScope scope, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeInventory, token => _inventory.GetDeletedSecretsAsync(scope, token),
            null, cancellationToken);

    /// <summary>Starts all-version deletion. Success contains Pending evidence, without a status request.</summary>
    /// <param name="target">This client's unversioned secret reference.</param>
    /// <param name="receipt">Unused client-issued evidence for this exact target; one attempt consumes it.</param>
    /// <param name="cancellationToken">Cancels locally without undoing a dispatched deletion.</param>
    /// <returns>An acknowledged start with a local status selector, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The target or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed; inspect retained evidence.</exception>
    public ValueTask<SecretOutcome<AzureLifecycleResult>> StartDeleteSecretAsync(
        SecretReference target, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeMutation, token => _native.StartDeleteSecretAsync(target, receipt, token),
            receipt, cancellationToken);

    /// <summary>Starts native recovery. No automatic wait, background worker or recovery replay.</summary>
    /// <param name="target">This client's unversioned reference to the deleted name.</param>
    /// <param name="receipt">Unused client-issued evidence for this exact target; one attempt consumes it.</param>
    /// <param name="cancellationToken">Cancels locally without undoing a dispatched recovery.</param>
    /// <returns>An acknowledged pending start, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The target or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed; inspect retained evidence.</exception>
    public ValueTask<SecretOutcome<AzureLifecycleResult>> StartRecoverDeletedSecretAsync(
        SecretReference target, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeMutation, token => _native.StartRecoverDeletedSecretAsync(target, receipt, token),
            receipt, cancellationToken);

    /// <summary>
    /// One explicit native availability observation following an acknowledged start.
    /// A matching object is observed Applied, not proof that no concurrent actor changed it.
    /// The start receipt remains its original Pending evidence.
    /// </summary>
    /// <param name="operation">The local selector returned by this client's acknowledged lifecycle start.</param>
    /// <param name="cancellationToken">Cancels this explicit observation.</param>
    /// <returns>Applied when the expected object is observed, Pending on absence, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The operation is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<AzureLifecycleResult>> CheckLifecycleStatusAsync(
        AzureLifecycleOperation operation, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.LifecycleCheck, token => _native.CheckLifecycleStatusAsync(operation, token),
            null, cancellationToken);

    /// <summary>Requests permanent removal of a deleted secret without retrying; provider retention protections remain authoritative.</summary>
    /// <param name="target">This client's unversioned deleted-secret reference.</param>
    /// <param name="receipt">Unused client-issued evidence for this exact target.</param>
    /// <param name="cancellationToken">Cancels locally without establishing that purge did not occur.</param>
    /// <returns>The native acknowledgement, not proof of immediate global disappearance, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The target or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed; inspect retained evidence.</exception>
    public ValueTask<SecretOutcome<AzurePurgeResult>> PurgeDeletedSecretAsync(
        SecretReference target, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeMutation, token => _native.PurgeDeletedSecretAsync(target, receipt, token),
            receipt, cancellationToken);

    /// <summary>Acquires an independently owned opaque all-version artifact; no mutation receipt is needed.</summary>
    /// <param name="target">This client's unversioned secret reference.</param>
    /// <param name="cancellationToken">Cancels acquisition; unpublished owned bytes are cleared.</param>
    /// <returns>A backup the caller must dispose, or a bounded failure. Azure controls restore eligibility.</returns>
    /// <exception cref="ArgumentNullException">The target is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed.</exception>
    public ValueTask<SecretOutcome<AzureSecretBackup>> BackupSecretAsync(
        SecretReference target, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.Backup, token => _backup.BackupSecretAsync(target, token),
            null, cancellationToken);

    /// <summary>Restores an opaque all-version artifact into this vault without rename, conditional write or replay.</summary>
    /// <param name="request">The expected unversioned target and borrowed backup, retained by the caller through execution.</param>
    /// <param name="receipt">Unused client-issued evidence for this exact expected target.</param>
    /// <param name="cancellationToken">Cancels locally without undoing an applied restore.</param>
    /// <returns>Validated restored metadata, or a bounded failure; an uncertain response does not authorize another restore.</returns>
    /// <exception cref="ArgumentNullException">The request or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Cancellation was observed; inspect retained evidence.</exception>
    public ValueTask<SecretOutcome<AzureSecretMetadata>> RestoreSecretBackupAsync(
        AzureRestoreSecretRequest request, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _operations.RunAsync(AzureDiagnosticOperation.NativeMutation, token => _backup.RestoreSecretBackupAsync(request, receipt, token),
            receipt, cancellationToken);

    /// <summary>Closes this client to new calls. Admitted operations retain the owned transport until they settle.</summary>
    public void Dispose() => _lifetime.Dispose();
}
