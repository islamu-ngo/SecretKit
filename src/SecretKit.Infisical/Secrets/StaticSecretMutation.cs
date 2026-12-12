using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Secrets;

internal sealed class StaticSecretMutation(InfisicalConnection connection, SecretReference target,
    SecretMaterial material, MutationReceipt receipt, HttpMethod method)
{
    internal async ValueTask<SecretOutcome<InfisicalStaticChange>> ExecuteAsync(CancellationToken cancellationToken)
    {
        connection.Admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(connection.Timing.Timeout, connection.Timing.Clock,
            InfisicalOperation.StaticMutation, DispatchAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: connection.Admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<SecretOutcome<InfisicalStaticChange>> DispatchAsync(OperationBudget budget)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(receipt);
        budget.Check();
        if (!target.BelongsTo(connection.Authority) || target.Address is not InfisicalSecretAddress address ||
            !connection.Receipts.Owns(receipt) || !receipt.IsFor(target) || receipt.Evidence != DispatchEvidence.NotDispatched)
            return SecretOutcome<InfisicalStaticChange>.Failure(new SecretError(SecretErrorCode.Invalid));

        if (!IsDirectWrite(address))
            return SecretOutcome<InfisicalStaticChange>.Failure(new SecretError(SecretErrorCode.UnsupportedContract));

        SecretOutcome<byte[]> serialized = Serialize(address);
        if (!serialized.IsSuccess) return serialized.ConvertFailure<InfisicalStaticChange>();
        IDisposable? lease = null;
        try
        {
            lease = connection.Admission.Enter();
            return await SendAsync(address, serialized.Value, budget).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serialized.Value);
            lease?.Dispose();
        }
    }

    private static bool IsDirectWrite(InfisicalSecretAddress address) =>
        address.Version is null && !address.IncludeImports && address.Resolution == InfisicalResolution.Raw;

    private SecretOutcome<byte[]> Serialize(InfisicalSecretAddress address)
    {
        // Copy before awaiting token/network work. The caller continues owning its original.
        int limit = connection.Transport.RequestLimit;
        if (material.GetUtf8ByteCount() > limit)
            return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.RequestTooLarge));
        using SecretMaterial owned = material.Copy();
        return InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "projectId", value: address.ProjectId);
            writer.WriteString(propertyName: "environment", value: address.Environment);
            writer.WriteString(propertyName: "secretPath", value: address.Folder);
            owned.Use(writer, static (chars, w) => w.WriteString("secretValue", chars));
            writer.WriteString(propertyName: "type", value: "shared");
            writer.WriteBoolean("skipMultilineEncoding", value: true);
            writer.WriteEndObject();
        }, limit);
    }

    private async ValueTask<SecretOutcome<InfisicalStaticChange>> SendAsync(InfisicalSecretAddress address,
        byte[] payload, OperationBudget budget)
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

        ValueTask<SecretOutcome<InfisicalStaticChange>> ReadChangeAsync<T>(JsonTypeInfo<T> metadata)
            where T : StaticMutationAcknowledgement, IWireResponse =>
            connection.Dispatch.ReadResponseAsync(request, budget,
                (response, limit, token) => WireMaterialScope.ReadAcknowledgementAsync(response, limit, metadata, token),
                acknowledgement => Observe(acknowledgement, address),
                receipt, target, typedResponse: true);
    }

    private SecretOutcome<InfisicalStaticChange> Observe(StaticMutationAcknowledgement acknowledgement,
        InfisicalSecretAddress address)
    {
        if (acknowledgement.Approval is { } approval)
        {
            if (!acknowledgement.HasSecret && approval.IsUnmerged && Guid.TryParse(approval.Id, out _))
            {
                connection.Receipts.Record(receipt, DispatchEvidence.Pending);
                return SecretOutcome<InfisicalStaticChange>.Success(new(
                    InfisicalChangeDisposition.SubmittedForApproval, null, approvalId: approval.Id));
            }
        }
        else if (acknowledgement.Secret is { } secret && Matches(secret, address) &&
            secret.Version.PositiveInt32 is { } version)
        {
            connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return SecretOutcome<InfisicalStaticChange>.Success(new(
                InfisicalChangeDisposition.Applied, version: version.ToString(CultureInfo.InvariantCulture), null));
        }

        return SecretOutcome<InfisicalStaticChange>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
    }

    private static bool Matches(StaticAppliedEvidence secret, InfisicalSecretAddress address) =>
        secret.SecretKey == address.Key && secret.Workspace == address.ProjectId &&
        secret.Environment == address.Environment &&
        (!secret.HasSecretPath || secret.SecretPath == address.Folder) &&
        (!secret.HasType || secret.Type == "shared");
}
