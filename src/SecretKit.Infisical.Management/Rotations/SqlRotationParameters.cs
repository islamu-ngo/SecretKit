using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Rotations;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native configuration only. Statement material is copied, never executed by the SDK.</summary>
public sealed class SqlRotationParameters : IDisposable
{
    private readonly Lock _gate = new();
    private bool _disposed;
    private SecretMaterial? _statement;
    /// <summary>Captures alternating usernames and copies optional statement material; caller retains the original material.</summary>
    public SqlRotationParameters(string username1, string username2,
        SqlRotationPasswordRequirements? passwordRequirements = null, SecretMaterial? rotationStatement = null)
    {
        ManagementJson.Text(username1, 16384);
        ManagementJson.Text(username2, 16384);
        Username1 = username1;
        Username2 = username2;
        PasswordRequirements = passwordRequirements;
        if (rotationStatement is not null)
        {
            SecretMaterial copy = rotationStatement.Copy();
            try
            {
                copy.Use(static characters =>
                {
                    if (characters.Length is 0 or > 16384) throw new ArgumentException("Invalid rotation statement budget.");
                });
                _statement = copy;
            }
            catch
            {
                copy.Dispose();
                throw;
            }
        }
    }
    internal SqlRotationParameters(SqlRotationWire value)
    {
        value.RequireClosed();
        Username1 = SqlSecretRotationShared.Nonempty(value.Username1);
        Username2 = SqlSecretRotationShared.Nonempty(value.Username2);
        if (value.PasswordRequirements.Present)
            PasswordRequirements = new(value.PasswordRequirements.Required);
        if (value.RotationStatement.Present)
        {
            var statement = value.RotationStatement.Required;
            if (statement.GetUtf8ByteCount() == 0) throw new ManagementContractException(SecretErrorCode.Unknown);
            _statement = statement;
        }
    }
    /// <summary>Gets the first configured rotation username, not a generated credential.</summary>
    [JsonIgnore] public string Username1 { get; }
    /// <summary>Gets the second configured rotation username, not a generated credential.</summary>
    [JsonIgnore] public string Username2 { get; }
    /// <summary>Gets optional password-generation requirements, or null when omitted.</summary>
    [JsonIgnore] public SqlRotationPasswordRequirements? PasswordRequirements { get; }
    /// <summary>Gets the owned statement copy, or null when omitted; access after disposal throws and the SDK never executes it.</summary>
    [JsonIgnore]
    public SecretMaterial? RotationStatement
    {
        get { lock (_gate) { ObjectDisposedException.ThrowIf(_disposed, this); return _statement; } }
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            writer.WriteStartObject("parameters");
            writer.WriteString(propertyName: "username1", value: Username1);
            writer.WriteString(propertyName: "username2", value: Username2);
            PasswordRequirements?.Write(writer);
            _statement?.Use(writer, static (characters, w) => w.WriteString("rotationStatement", characters));
            writer.WriteEndObject();
        }
    }
    /// <summary>Disposes the owned statement copy and prevents further serialization.</summary>
    public void Dispose()
    {
        lock (_gate) { _disposed = true; _statement?.Dispose(); _statement = null; }
    }
    /// <summary>Returns a marker without usernames or statement text.</summary>
    public override string ToString() => "[SqlRotationParameters]";
}
