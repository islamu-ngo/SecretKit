using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace SecretKit.Internal;

// Only names of still-open objects survive between reads; the reader's state
// retains grammar position, not the body or parsed value tree.
internal readonly record struct StreamingJsonLimits(
    int MaximumMembers, int MaximumPropertyLength, int MaximumStringLength)
{
    internal static StreamingJsonLimits Unbounded => new(int.MaxValue, int.MaxValue, int.MaxValue);
}

// Row-local structural faults never authorize a row. The owner may retain only
// earlier evidence after the entire enclosing response has been validated.
internal sealed class JsonRowEvidence(string arrayProperty)
{
    internal string ArrayProperty { get; } = arrayProperty;
    internal int? FirstDuplicateRow { get; private set; }
    internal void Duplicate(int index) => FirstDuplicateRow ??= index;
}

internal sealed class StreamingJsonValidator(int maxDepth, StreamingJsonLimits? limits = null,
    JsonRowEvidence? rows = null)
{
    private readonly Stack<ObjectFrame> _objects = new();
    private readonly Stack<ArrayFrame> _arrays = new();
    private readonly StreamingJsonLimits _limits = limits ?? StreamingJsonLimits.Unbounded;
    private JsonReaderState _state = new(new JsonReaderOptions { MaxDepth = maxDepth });
    private bool _nextRowArray;
    private int _rowArrayDepth = -1;
    private int _rowIndex = -1;

    private sealed class ObjectFrame
    {
        internal HashSet<byte[]> Names { get; } = new(NameComparer.Instance);
        internal int Count { get; set; }
    }

    private sealed class ArrayFrame(int depth)
    {
        internal int Depth { get; } = depth;
        internal int Count { get; set; }
    }

    internal int Consume(ReadOnlySpan<byte> input, bool final)
    {
        var reader = new Utf8JsonReader(input, final, _state);
        while (reader.Read())
        {
            bool value = reader.TokenType is not (JsonTokenType.EndArray or JsonTokenType.EndObject or JsonTokenType.PropertyName);
            if (_rowArrayDepth >= 0 && reader.CurrentDepth == _rowArrayDepth + 1 && value)
                _rowIndex++;
            if (_nextRowArray)
            {
                if (reader.TokenType == JsonTokenType.StartArray)
                    _rowArrayDepth = reader.CurrentDepth;
                _nextRowArray = false;
            }
            if (reader.TokenType == JsonTokenType.EndArray && reader.CurrentDepth == _rowArrayDepth)
                _rowArrayDepth = -1;
            if (_arrays.TryPeek(out var array) && reader.CurrentDepth == array.Depth + 1 &&
                value &&
                ++array.Count > _limits.MaximumMembers)
                throw new StructuralJsonException();
            switch (reader.TokenType)
            {
                case JsonTokenType.StartArray when _limits.MaximumMembers != int.MaxValue:
                    _arrays.Push(new(reader.CurrentDepth));
                    break;
                case JsonTokenType.EndArray when _limits.MaximumMembers != int.MaxValue:
                    _arrays.Pop();
                    break;
                case JsonTokenType.StartObject:
                    _objects.Push(new());
                    break;
                case JsonTokenType.EndObject:
                    Clear(_objects.Pop().Names);
                    break;
                case JsonTokenType.PropertyName:
                    AddName(ref reader);
                    _nextRowArray = rows is not null && reader.CurrentDepth == 1 &&
                        reader.ValueTextEquals(rows.ArrayProperty);
                    break;
                case JsonTokenType.String:
                    ValidateString(reader.ValueSpan, reader.ValueIsEscaped, _limits.MaximumStringLength);
                    break;
            }
        }
        // An unfinished token may already contain irrecoverably invalid UTF-8.
        // Reject that read-ahead before releasing any complete prefix to the DTO reader.
        ReadOnlySpan<byte> pending = input[(int)reader.BytesConsumed..];
        while (!pending.IsEmpty)
        {
            OperationStatus status = Rune.DecodeFromUtf8(pending, out _, out int consumed);
            if (status == OperationStatus.InvalidData) throw new StructuralJsonException();
            if (status == OperationStatus.NeedMoreData) break;
            pending = pending[consumed..];
        }
        _state = reader.CurrentState;
        return (int)reader.BytesConsumed;
    }

    private void AddName(ref Utf8JsonReader reader)
    {
        ReadOnlySpan<byte> raw = reader.ValueSpan;
        ValidateString(raw, reader.ValueIsEscaped, _limits.MaximumPropertyLength);
        if (!reader.ValueIsEscaped)
        {
            SaveName(raw);
            return;
        }

        byte[] scratch = ArrayPool<byte>.Shared.Rent(raw.Length);
        try { SaveName(scratch.AsSpan(0, reader.CopyString(scratch))); }
        finally
        {
            CryptographicOperations.ZeroMemory(scratch);
            ArrayPool<byte>.Shared.Return(scratch);
        }
    }

    private void SaveName(ReadOnlySpan<byte> value)
    {
        ObjectFrame frame = _objects.Peek();
        if (++frame.Count > _limits.MaximumMembers) throw new StructuralJsonException();
        byte[] name = value.ToArray();
        if (frame.Names.Add(name)) return;
        CryptographicOperations.ZeroMemory(name);
        if (_rowArrayDepth >= 0)
        {
            rows!.Duplicate(_rowIndex);
            return;
        }
        throw new StructuralJsonException();
    }

    private static void ValidateString(ReadOnlySpan<byte> raw, bool escaped, int maximumLength)
    {
        if (!Utf8.IsValid(raw)) throw new StructuralJsonException();
        bool countLength = maximumLength != int.MaxValue;
        int length = countLength ? Encoding.UTF8.GetCharCount(raw) : 0;
        if (!escaped)
        {
            if (length > maximumLength) throw new StructuralJsonException();
            return;
        }

        // Reader.Read validates escape syntax, but skipping strings does not
        // transcode UTF-8 or require paired Unicode surrogate escapes.
        while (raw.IndexOf((byte)'\\') is int escape && escape >= 0)
        {
            raw = raw[(escape + 1)..];
            if (raw[0] != (byte)'u')
            {
                if (countLength) length--;
                raw = raw[1..];
                continue;
            }
            bool surrogate = IsSurrogateEscape(raw);
            if (countLength) length -= 5;
            bool high = raw[2] is (>= (byte)'8' and <= (byte)'9') or (>= (byte)'a' and <= (byte)'b') or (>= (byte)'A' and <= (byte)'B');
            raw = raw[5..];
            if (!surrogate) continue;
            if (!high || raw.Length < 6 || raw[0] != (byte)'\\' || raw[1] != (byte)'u' ||
                !IsSurrogateEscape(raw[1..]) || raw[3] is not ((>= (byte)'c' and <= (byte)'f') or (>= (byte)'C' and <= (byte)'F')))
                throw new StructuralJsonException();
            if (countLength) length -= 5;
            raw = raw[6..];
        }
        if (length > maximumLength) throw new StructuralJsonException();
    }

    private static bool IsSurrogateEscape(ReadOnlySpan<byte> escape) =>
        escape[1] is (byte)'d' or (byte)'D' && escape[2] >= (byte)'8';

    internal void ClearNames()
    {
        while (_objects.TryPop(out var frame)) Clear(frame.Names);
        _arrays.Clear();
    }

    private static void Clear(HashSet<byte[]> names)
    {
        foreach (byte[] name in names)
            CryptographicOperations.ZeroMemory(name);
    }

    private sealed class NameComparer : IEqualityComparer<byte[]>
    {
        internal static readonly NameComparer Instance = new();

        public bool Equals(byte[]? left, byte[]? right) =>
            left.AsSpan().SequenceEqual(right);

        public int GetHashCode(byte[] name)
        {
            var hash = new HashCode();
            hash.AddBytes(name);
            return hash.ToHashCode();
        }
    }
}
