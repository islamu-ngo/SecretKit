using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Distinguishes a validated applied response from approval submission.</summary>
public enum InfisicalChangeDisposition
{
    /// <summary>The response identifies the selected secret and its applied version.</summary>
    Applied,
    /// <summary>An approval was submitted; secret application has not been observed.</summary>
    SubmittedForApproval
}

/// <summary>Native change evidence; approval and applied version are distinct outcomes.</summary>
public sealed class InfisicalStaticChange
{
    internal InfisicalStaticChange(InfisicalChangeDisposition disposition, string? version, string? approvalId)
    {
        Disposition = disposition;
        Version = version;
        ApprovalId = approvalId;
    }

    /// <summary>Whether the response proves application or only approval submission.</summary>
    public InfisicalChangeDisposition Disposition { get; }
    /// <summary>The validated applied version, absent for approval submission.</summary>
    [JsonIgnore]
    public string? Version { get; }
    /// <summary>The approval identifier, absent for an applied response.</summary>
    [JsonIgnore]
    public string? ApprovalId { get; }
    /// <summary>Returns disposition without identifiers or values.</summary>
    public override string ToString() => $"[InfisicalStaticChange:{Disposition}]";
}

public sealed partial class InfisicalSecretClient
{
    /// <summary>Creates a selected shared secret; provider policy may submit an approval instead.</summary>
    /// <remarks>Copies borrowed material before awaiting. Retain the receipt across cancellation or Unknown:
    /// dispatch may have occurred. Missing response evidence is Unknown; contradictory scope is Invalid.
    /// Neither result authorizes replay.</remarks>
    public ValueTask<SecretOutcome<InfisicalStaticChange>> CreateAsync(SecretReference target,
        SecretMaterial material, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        ChangeValueAsync(target, material, receipt, HttpMethod.Post, cancellationToken);

    /// <summary>Updates a selected shared secret without pretending to provide compare-and-swap.</summary>
    /// <remarks>The caller retains its input material and receipt. Approval is not application;
    /// a lost response or cancellation does not undo a possibly dispatched write.</remarks>
    public ValueTask<SecretOutcome<InfisicalStaticChange>> UpdateValueAsync(SecretReference target,
        SecretMaterial material, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        ChangeValueAsync(target, material, receipt, HttpMethod.Patch, cancellationToken);

    private async ValueTask<SecretOutcome<InfisicalStaticChange>> ChangeValueAsync(SecretReference target,
        SecretMaterial material, MutationReceipt receipt, HttpMethod method, CancellationToken cancellationToken)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(Connection.OperationTimeout, Connection.Time,
            InfisicalOperation.StaticMutation, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: Connection.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalStaticChange>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(target);
            ArgumentNullException.ThrowIfNull(material);
            ArgumentNullException.ThrowIfNull(receipt);
            budget.Check();
            if (!target.BelongsTo(Authority) || target.Address is not InfisicalSecretAddress address ||
                !Connection.Receipts.Owns(receipt) || !receipt.IsFor(target) || receipt.Evidence != DispatchEvidence.NotDispatched)
            {
                return SecretOutcome<InfisicalStaticChange>.Failure(SecretStatus.Invalid);
            }

            if (address.Version is not null || address.IncludeImports ||
                address.Resolution != InfisicalResolution.Raw)
            {
                return SecretOutcome<InfisicalStaticChange>.Failure(SecretStatus.Unsupported, reason: SecretFailureReason.UnsupportedContract);
            }

            // Copy before awaiting token/network work; the caller continues owning its original.
            if (material.GetUtf8ByteCount() > Connection.RequestLimit)
                return SecretOutcome<InfisicalStaticChange>.Failure(SecretStatus.Invalid,
                    reason: SecretFailureReason.RequestTooLarge);
            byte[] payload;
            using (SecretMaterial owned = material.Copy())
            {
                payload = InfisicalOperationBudget.Serialize(writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString("projectId", address.ProjectId);
                    writer.WriteString("environment", address.Environment);
                    writer.WriteString("secretPath", address.Folder);
                    owned.Use(writer, static (chars, w) => w.WriteString("secretValue", chars));
                    writer.WriteString("type", "shared");
                    writer.WriteBoolean("skipMultilineEncoding", true);
                    writer.WriteEndObject();
                }, Connection.RequestLimit);
            }
            if (payload.Length == 0)
            {
                CryptographicOperations.ZeroMemory(payload);
                return SecretOutcome<InfisicalStaticChange>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.RequestTooLarge);
            }

            IDisposable operationLease;
            try
            {
                operationLease = Connection.Drain.Enter();
            }
            catch
            {
                CryptographicOperations.ZeroMemory(payload);
                throw;
            }

            try
            {
                using var content = new ByteArrayContent(payload);
                content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
                using HttpRequestMessage request = method == HttpMethod.Post
                    ? RuntimeWire.CreateSecretV4(address.Key, content)
                    : RuntimeWire.UpdateSecretV4(address.Key, content);
                var context = StaticMutationWireContext.Default;
                return method == HttpMethod.Post
                    ? await ReadChangeAsync(context.CreateSecretV4Result).ConfigureAwait(false)
                    : await ReadChangeAsync(context.UpdateSecretV4Result).ConfigureAwait(false);

                async ValueTask<SecretOutcome<InfisicalStaticChange>> ReadChangeAsync<T>(JsonTypeInfo<T> metadata)
                    where T : StaticMutationAcknowledgement, IWireResponse
                {
                    var result = await Connection.Dispatch.ReadResponseAsync(request, budget,
                        (response, limit, token) => WireMaterialScope.ReadAcknowledgementAsync(response, limit, metadata, token),
                        receipt, target, typedResponse: true).ConfigureAwait(false);
                    return result.IsSuccess
                        ? ObserveStaticChange(result.Value, address, receipt)
                        : result.ConvertFailure<InfisicalStaticChange>();
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                operationLease.Dispose();
            }
        }
    }

    private SecretOutcome<InfisicalStaticChange> ObserveStaticChange(StaticMutationAcknowledgement acknowledgement,
        InfisicalSecretAddress address, MutationReceipt receipt)
    {
        if (acknowledgement.Approval is { } approval)
        {
            if (!acknowledgement.HasSecret && approval.IsUnmerged && Guid.TryParse(approval.Id, out _))
            {
                Connection.Receipts.Record(receipt, DispatchEvidence.Pending);
                return SecretOutcome<InfisicalStaticChange>.Success(new(
                    InfisicalChangeDisposition.SubmittedForApproval, null, approval.Id));
            }
        }
        else if (acknowledgement.Secret is { } secret &&
            secret.SecretKey == address.Key && secret.Workspace == address.ProjectId &&
            secret.Environment == address.Environment &&
            (!secret.HasSecretPath || secret.SecretPath == address.Folder) &&
            (!secret.HasType || secret.Type == "shared") &&
            secret.Version.PositiveInt32 is { } version)
        {
            Connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return SecretOutcome<InfisicalStaticChange>.Success(new(
                InfisicalChangeDisposition.Applied, version.ToString(CultureInfo.InvariantCulture), null));
        }

        return SecretOutcome<InfisicalStaticChange>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.InvalidResponse);
    }
}
