using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Dynamic;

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

/// <summary>Protected, independently copied native inputs. Disposal never contacts a provider.</summary>
public abstract class NativeProfileOptions : IDisposable
{
    private readonly Lock _gate = new();
    private readonly NativeProfileOptionData _data = new();
    private bool _disposed;
    private protected NativeProfileOptions() { }

    private protected void Text(string field, string? value, int maximum = 65536, bool required = false)
    {
        if (value is null && !required) return;
        if (value is null || value.Length > maximum || required && value.Length == 0)
        {
            Dispose(); throw new ArgumentException("Invalid protected native option.");
        }
        _data.Text.Add(field, SecretMaterial.FromText(value));
    }
    private protected void Null(string field) => _data.Text.Add(field, null);
    private protected void Flag(string field, bool? value)
    {
        if (value is { } flag) _data.Flags.Add(field, flag);
    }
    private protected void Strings(string field, IReadOnlyList<string>? values)
    {
        if (values is null) return;
        if (values.Count > 128 || values.Any(value => value is null || value.Length is < 1 or > 4096))
        {
            Dispose(); throw new ArgumentException("Invalid protected native array.");
        }
        _data.Strings.Add(field, values.Select(value => SecretMaterial.FromText(value)).ToArray());
    }
    private protected void Objects<T>(string field, IReadOnlyList<T>? values, int maximum = 128)
        where T : NativeProfileOptions
    {
        if (values is null) return;
        if (values.Count > maximum || values.Any(value => value is null))
        {
            Dispose(); throw new ArgumentException("Invalid protected native object array.");
        }
        var copies = new List<NativeProfileOptionData>();
        try
        {
            foreach (var value in values) copies.Add(value.Copy());
            _data.Objects.Add(field, copies.ToArray());
        }
        catch
        {
            foreach (var copy in copies) copy.Dispose();
            Dispose(); throw;
        }
    }
    internal NativeProfileOptionData Copy()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _data.Copy();
        }
    }
    /// <summary>Erases this option object's copied fields; already-created profiles retain their independent copies.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true; _data.Dispose();
        }
        GC.SuppressFinalize(this);
    }
    /// <summary>Returns a fixed label without native option contents.</summary>
    public sealed override string ToString() => "[NativeProfileOptions]";
}
