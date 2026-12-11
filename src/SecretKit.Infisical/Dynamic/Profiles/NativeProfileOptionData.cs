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
        foreach (var (key, value) in Text) copy.Text.Add(key, value?.Copy());
        foreach (var (key, value) in Flags) copy.Flags.Add(key, value);
        foreach (var (key, values) in Strings)
            copy.Strings.Add(key, values.Select(value => value.Copy()).ToArray());
        foreach (var (key, values) in Objects) copy.Objects.Add(key, values.Select(value => value.Copy()).ToArray());
        return copy;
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
