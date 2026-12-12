using System.Buffers;
using System.Net;
using System.Security.Cryptography;
using Azure.Core;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal;

internal enum AzureMutationKind
{
    Set, Update, UpdateAndClearTags, StartDelete, StartRecovery, Purge, Restore
}

internal sealed class AzureMutationContext : IDisposable
{
    internal AzureMutationContext(MutationReceipt receipt, SecretReference target, AzureMutationKind kind)
    {
        Receipt = receipt;
        Target = target;
        var address = Address;
        (Method, Path) = kind switch
        {
            AzureMutationKind.Set => (RequestMethod.Put, address.Path),
            AzureMutationKind.Update or AzureMutationKind.UpdateAndClearTags => (RequestMethod.Patch, address.Path),
            AzureMutationKind.StartDelete => (RequestMethod.Delete, address.Path),
            AzureMutationKind.StartRecovery => (RequestMethod.Post, $"/deletedsecrets/{address.Name}/recover"),
            AzureMutationKind.Purge => (RequestMethod.Delete, $"/deletedsecrets/{address.Name}"),
            AzureMutationKind.Restore => (RequestMethod.Post, "/secrets/restore"),
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
        ClearTags = kind == AzureMutationKind.UpdateAndClearTags;
        Acknowledgement = kind is AzureMutationKind.StartDelete or AzureMutationKind.StartRecovery
            ? DispatchEvidence.Pending : DispatchEvidence.Applied;
    }

    internal MutationReceipt Receipt { get; }
    internal SecretReference Target { get; }
    internal AzureSecretAddress Address => (AzureSecretAddress)Target.Address;
    internal string Path { get; }
    internal RequestMethod Method { get; }
    internal bool ClearTags { get; }
    internal DispatchEvidence Acknowledgement { get; }
    internal HttpStatusCode? DefinitiveStatus { get; set; }
    internal byte[]? PatchBuffer { get; set; }

    internal static AzureMutationContext? From(HttpMessage message) =>
        message.TryGetProperty(typeof(AzureMutationContext), out var value) ? (AzureMutationContext?)value : null;

    public void Dispose()
    {
        if (PatchBuffer is not { } buffer) return;
        PatchBuffer = null;
        CryptographicOperations.ZeroMemory(buffer);
        ArrayPool<byte>.Shared.Return(buffer);
    }
}
