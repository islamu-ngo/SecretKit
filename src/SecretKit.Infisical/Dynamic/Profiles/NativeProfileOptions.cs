using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal.Dynamic.Profiles;

namespace SecretKit.Infisical.Dynamic;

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
