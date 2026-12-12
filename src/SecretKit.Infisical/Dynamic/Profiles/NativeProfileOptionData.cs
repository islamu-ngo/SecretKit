using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Internal.Dynamic.Profiles;

// Only fixed, handwritten option constructors supply these field names.
internal sealed class NativeProfileOptionData : IDisposable
{
    internal readonly Dictionary<string, SecretMaterial?> Text = new(StringComparer.Ordinal);
    internal readonly Dictionary<string, bool> Flags = new(StringComparer.Ordinal);
    internal readonly Dictionary<string, SecretMaterial[]> Strings = new(StringComparer.Ordinal);
    internal readonly Dictionary<string, NativeProfileOptionData[]> Objects = new(StringComparer.Ordinal);

    internal NativeProfileOptionData Copy()
    {
        var copy = new NativeProfileOptionData();
        try
        {
            copy.Text.EnsureCapacity(Text.Count);
            foreach (var (key, value) in Text) copy.Text.Add(key, value?.Copy());
            foreach (var (key, value) in Flags) copy.Flags.Add(key, value);
            foreach (var (key, values) in Strings)
                AddCopies(copy.Strings, key, values, 128, static value => value.Copy());
            foreach (var (key, values) in Objects)
                AddCopies(copy.Objects, key, values, 128, static value => value.Copy());
            return copy;
        }
        catch { copy.Dispose(); throw; }
    }

    internal static void AddStrings(Dictionary<string, SecretMaterial[]> destination, string field,
        IReadOnlyList<string> values, bool allowEmpty) =>
        AddCopies(destination, field, values, 128, static value => value.Length is < 1 or > 4096
            ? throw new ArgumentException("Invalid protected native array item.")
            : SecretMaterial.FromText(value), allowEmpty);

    // Validate the same elements we copy. The caller's collection can change between
    // Count and enumeration, and any copy or enumerator may fail part way through.
    internal static void AddCopies<T, TCopy>(Dictionary<string, TCopy[]> destination, string field,
        IReadOnlyList<T> values, int maximum, Func<T, TCopy> copy, bool allowEmpty = true)
        where T : class where TCopy : class, IDisposable
    {
        int count = values.Count;
        if (count < (allowEmpty ? 0 : 1) || count > maximum)
            throw new ArgumentException("Invalid native array budget.");
        var copies = new TCopy[count];
        int copied = 0;
        try
        {
            foreach (T value in values)
            {
                if (copied == count || value is null)
                    throw new ArgumentException("Invalid native array item.");
                copies[copied] = copy(value);
                copied++;
            }
            if (copied != count) throw new ArgumentException("Invalid native array size.");
            destination.Add(field, copies);
        }
        catch
        {
            for (int i = 0; i < copied; i++) copies[i].Dispose();
            throw;
        }
    }

    internal void Write(Utf8JsonWriter writer)
    {
        foreach (var (key, value) in Text)
            if (value is null) writer.WriteNull(key);
            else value.Use((writer, key), static (chars, state) => state.writer.WriteString(state.key, chars));
        foreach (var (key, value) in Flags) writer.WriteBoolean(key, value);
        foreach (var (key, values) in Strings)
        {
            writer.WriteStartArray(key);
            foreach (var value in values) value.Use(writer, static (chars, w) => w.WriteStringValue(chars));
            writer.WriteEndArray();
        }
        foreach (var (key, values) in Objects)
        {
            writer.WriteStartArray(key);
            foreach (var value in values)
            {
                writer.WriteStartObject(); value.Write(writer); writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
    }

    public void Dispose()
    {
        foreach (var value in Text.Values) value?.Dispose();
        foreach (var values in Strings.Values) foreach (var value in values) value.Dispose();
        foreach (var values in Objects.Values) foreach (var value in values) value.Dispose();
    }
}
