using System.Buffers;
using System.Text.Json;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;


// Preserve the SDK's exact patch bytes. Insert one field only on explicit clear and
// keep the buffer owned by this invocation through both challenge and authenticated send.
internal sealed class AzureEmptyTagsPolicy(int maximum) : HttpPipelineSynchronousPolicy
{
    public override void OnSendingRequest(HttpMessage message)
    {
        if (AzureMutationContext.From(message) is not { ClearTags: true } context) return;
        var content = message.Request.Content;
        if (content is null || !content.TryComputeLength(out long size) || size < 2 || size > maximum)
            throw new ResponseBudgetExceededException();
        var buffer = ArrayPool<byte>.Shared.Rent((int)size + 10);
        context.PatchBuffer = buffer;
        using var source = new MemoryStream(buffer, 0, (int)size, true, false);
        content.WriteTo(source, message.CancellationToken);
        if (source.Position != size) throw new ResponseBudgetExceededException();
        var reader = new Utf8JsonReader(buffer.AsSpan(0, (int)size));
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject || !reader.Read())
            throw new JsonException();
        bool empty = reader.TokenType == JsonTokenType.EndObject;
        int insert = (int)reader.TokenStartIndex;
        ReadOnlySpan<byte> field = empty ? "\"tags\":{}"u8 : "\"tags\":{},"u8;
        int length = (int)size + field.Length;
        if (length > maximum) throw new ResponseBudgetExceededException();
        buffer.AsSpan(insert, (int)size - insert).CopyTo(buffer.AsSpan(insert + field.Length));
        field.CopyTo(buffer.AsSpan(insert));
        message.Request.Content = RequestContent.Create(buffer.AsMemory(0, length));
        content.Dispose();
    }
}
