using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Rotations;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Owned generated username/password pair; dispose after use and protect any deliberate plaintext exports.</summary>
public sealed class SqlGeneratedCredential : IDisposable
{
    internal SqlGeneratedCredential(SecretMaterial username, SecretMaterial password) =>
        (Username, Password) = (username, password);
    /// <summary>Gets owned generated username material, not a destination key name.</summary>
    [JsonIgnore] public SecretMaterial Username { get; }
    /// <summary>Gets owned generated password material.</summary>
    [JsonIgnore] public SecretMaterial Password { get; }
    /// <summary>Disposes both credential buffers; does not revoke the database credential or erase exported strings.</summary>
    public void Dispose() { Username.Dispose(); Password.Dispose(); }
    /// <summary>Returns a marker without generated authentication material.</summary>
    public override string ToString() => "[SqlGeneratedCredential]";
}

/// <summary>One observed material response, not proof of current database access or trigger attribution.</summary>
public sealed class SqlGeneratedCredentials : IDisposable
{
    internal SqlGeneratedCredentials(SqlRotationWire value, SqlSecretRotationFamily family, string rotationId)
    {
        value.RequireClosed();
        MembershipWireRow.Equal(value.Type, family.CredentialType);
        MembershipWireRow.Equal(value.RotationId, rotationId);
        RotationId = SqlSecretRotationShared.Uuid(value.RotationId);
        ActiveIndex = SqlSecretRotationShared.Number(value.ActiveIndex);
        var values = value.GeneratedCredentials.Required;
        var parsed = new List<SqlGeneratedCredential>();
        try
        {
            foreach (var item in values)
            {
                item.RequireClosed();
                if (parsed.Count == 2) throw new ManagementContractException(SecretErrorCode.Unknown);
                // Empty values are established here, independently of creation parameters.
                parsed.Add(new(username: item.CredentialUsername.Required, password: item.CredentialPassword.Required));
            }
            if (parsed.Count == 0) throw new ManagementContractException(SecretErrorCode.Unknown);
            Items = Array.AsReadOnly(parsed.ToArray());
        }
        catch { foreach (var item in parsed) item.Dispose(); throw; }
    }
    /// <summary>Gets the returned rotation UUID matched to the request.</summary>
    [JsonIgnore] public string RotationId { get; }
    /// <summary>Gets the native reported active slot without testing database authentication.</summary>
    [JsonIgnore] public double ActiveIndex { get; }
    /// <summary>Gets one or two owned credential pairs from this observed response.</summary>
    [JsonIgnore] public IReadOnlyList<SqlGeneratedCredential> Items { get; }
    /// <summary>Disposes all owned generated credential pairs.</summary>
    public void Dispose() { foreach (var item in Items) item.Dispose(); }
    /// <summary>Returns a marker without generated credentials.</summary>
    public override string ToString() => "[SqlGeneratedCredentials]";
}
