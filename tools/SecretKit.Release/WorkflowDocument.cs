using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace SecretKit.Release;

internal static partial class WorkflowDocument
{
    private const int MaximumBytes = 256 * 1024;
    private const int MaximumDepth = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static JsonElement Parse(byte[] bytes)
    {
        Guard.Require(bytes.Length is > 0 and <= MaximumBytes, "workflow-size");
        try
        {
            string text = StrictUtf8.GetString(bytes);
            if (text.StartsWith('\uFEFF'))
                text = text[1..];
            // Reject line separators that YAML readers can tokenize differently and NUL,
            // which a scanner can treat as end of input.
            Guard.Require(text.AsSpan().IndexOfAny("\0\u0085\u2028\u2029\uFEFF") < 0, "workflow-encoding");
            // YAML directives start in column one. Reject even reserved directives
            // a reader could discard. Indented workflow block scalars are unaffected.
            Guard.Require(!text.StartsWith('%') && !text.Contains("\n%", StringComparison.Ordinal) &&
                !text.Contains("\r%", StringComparison.Ordinal), "workflow-directive");

            using var input = new StringReader(text);
            IParser parser = new Parser(input);
            parser.Consume<StreamStart>();
            parser.Consume<DocumentStart>();
            Guard.Require(parser.Current is MappingStart, "workflow-root");

            var json = new ArrayBufferWriter<byte>();
            using (var writer = new Utf8JsonWriter(json))
            {
                WriteNode(parser, writer, 0);
            }

            parser.Consume<DocumentEnd>();
            Guard.Require(parser.Current is StreamEnd, "workflow-document");
            using var document = JsonDocument.Parse(json.WrittenMemory, new JsonDocumentOptions { MaxDepth = MaximumDepth });
            return document.RootElement.Clone();
        }
        catch (Exception ex) when (ex is DecoderFallbackException or EncoderFallbackException)
        {
            throw new ReleaseException("workflow-encoding");
        }
        catch (Exception ex) when (ex is YamlException or JsonException)
        {
            throw new ReleaseException("workflow-document");
        }
    }

    private static void WriteNode(IParser parser, Utf8JsonWriter writer, int depth)
    {
        switch (parser.Current)
        {
            case MappingStart mapping:
                CheckCollection(mapping, depth);
                parser.MoveNext();
                writer.WriteStartObject();
                var keys = new HashSet<string>(StringComparer.Ordinal);
                while (!parser.TryConsume<MappingEnd>(out _))
                {
                    if (parser.Current is not Scalar key)
                        throw new ReleaseException("workflow-key");
                    CheckScalar(key);
                    Guard.Require(key.Value.Length > 0 && key.Value != "<<" &&
                        (key.Style != ScalarStyle.Plain || key.Value == "on" || IsPlainString(key.Value)),
                        "workflow-key");
                    Guard.Require(keys.Add(key.Value), "workflow-duplicate-key");
                    writer.WritePropertyName(key.Value);
                    parser.MoveNext();
                    WriteNode(parser, writer, depth + 1);
                }
                writer.WriteEndObject();
                break;
            case SequenceStart sequence:
                CheckCollection(sequence, depth);
                parser.MoveNext();
                writer.WriteStartArray();
                while (!parser.TryConsume<SequenceEnd>(out _))
                    WriteNode(parser, writer, depth + 1);
                writer.WriteEndArray();
                break;
            case Scalar scalar:
                CheckScalar(scalar);
                WriteScalar(writer, scalar);
                parser.MoveNext();
                break;
            default:
                throw new ReleaseException("workflow-node");
        }
    }

    private static void CheckCollection(NodeEvent node, int depth)
    {
        CheckNode(node);
        Guard.Require(depth < MaximumDepth, "workflow-depth");
    }

    private static void CheckScalar(Scalar scalar)
    {
        CheckNode(scalar);
        Guard.Require(scalar.Style is ScalarStyle.Plain or ScalarStyle.SingleQuoted or ScalarStyle.DoubleQuoted
            or ScalarStyle.Literal or ScalarStyle.Folded, "workflow-scalar");
        _ = StrictUtf8.GetByteCount(scalar.Value);
    }

    private static void CheckNode(NodeEvent node) =>
        Guard.Require(node.Anchor.IsEmpty && node.Tag.IsEmpty, "workflow-node");

    private static void WriteScalar(Utf8JsonWriter writer, Scalar scalar)
    {
        string value = scalar.Value;
        if (scalar.Style != ScalarStyle.Plain || IsPlainString(value))
        {
            writer.WriteStringValue(value);
            return;
        }
        switch (value)
        {
            case "true":
                writer.WriteBooleanValue(true);
                break;
            case "false":
                writer.WriteBooleanValue(false);
                break;
            case "null":
                writer.WriteNullValue();
                break;
            default:
                Guard.Require(DecimalInteger().IsMatch(value), "workflow-scalar");
                writer.WriteRawValue(value);
                break;
        }
    }

    // Reserve spellings which YAML schemas can resolve to non-strings. Only the
    // canonical forms in WriteScalar are admitted; quote the rest to make them strings.
    private static bool IsPlainString(string value) =>
        value.Length > 0 && !ReservedScalar().IsMatch(value);

    [GeneratedRegex(@"\A-?(?:0|[1-9][0-9]*)\z", RegexOptions.NonBacktracking)]
    private static partial Regex DecimalInteger();

    [GeneratedRegex(
        @"\A(?:(?:true|false|null|~|y|yes|n|no|on|off|[+-]?\.(?:inf|nan)" +
        @"|[+-]?0(?:x[0-9a-f_]+|o[0-7_]+|b[01_]+)" +
        @"|[+-]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:e[+-]?[0-9_]+)?" +
        @"|[+-]?[0-9][0-9_]*(?::[0-9_]+)+(?:\.[0-9_]*)?)\z" +
        @"|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:\z|[t \t]))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex ReservedScalar();
}
