using System.Buffers;
using System.Text.Json;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;


// Preserve the SDK's exact patch bytes. Insert one field only on explicit clear and
// keep the buffer owned by this invocation through both challenge and authenticated send.
internal sealed class AzureEmptyTagsPolicy(AzureTransferLimit limit) : HttpPipelineSynchronousPolicy
{
    public override void OnSendingRequest(HttpMessage message)
    {
        if (AzureMutationContext.From(message) is not { ClearTags: true } context) return;
        var content = message.Request.Content;
        if (content is null || !content.TryComputeLength(out long size) || size < 2 || size > limit.Bytes)
            throw new ResponseBudgetExceededException();
        var buffer = ArrayPool<byte>.Shared.Rent((int)size + 10);
        context.PatchBuffer = buffer;
        using var source = new MemoryStream(buffer, index: 0, count: (int)size, writable: true, publiclyVisible: false);
        content.WriteTo(source, message.CancellationToken);
        if (source.Position != size) throw new ResponseBudgetExceededException();
        int length = InsertEmptyTags(buffer, (int)size);
        message.Request.Content = RequestContent.Create(buffer.AsMemory(start: 0, length));
        content.Dispose();
    }

    private int InsertEmptyTags(byte[] buffer, int size)
    {
        var reader = new Utf8JsonReader(buffer.AsSpan(start: 0, length: size));
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject || !reader.Read())
            throw new JsonException();
        bool empty = reader.TokenType == JsonTokenType.EndObject;
        int insert = (int)reader.TokenStartIndex;
        ReadOnlySpan<byte> field = empty ? "\"tags\":{}"u8 : "\"tags\":{},"u8;
        int length = size + field.Length;
        if (length > limit.Bytes) throw new ResponseBudgetExceededException();
        buffer.AsSpan(start: insert, length: size - insert).CopyTo(buffer.AsSpan(insert + field.Length));
        field.CopyTo(buffer.AsSpan(insert));
        return length;
    }
}
