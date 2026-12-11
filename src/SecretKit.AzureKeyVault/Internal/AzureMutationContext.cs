using System.Buffers;
using System.Security.Cryptography;
using Azure.Core;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal;

internal sealed class AzureMutationContext(MutationReceipt receipt, SecretReference target, string path, RequestMethod method, bool clearTags) : IDisposable
{
    internal MutationReceipt Receipt { get; } = receipt;
    internal SecretReference Target { get; } = target;
    internal string Path { get; } = path;
    internal RequestMethod Method { get; } = method;
    internal bool ClearTags { get; } = clearTags;
    internal int? DefinitiveStatus { get; set; }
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
