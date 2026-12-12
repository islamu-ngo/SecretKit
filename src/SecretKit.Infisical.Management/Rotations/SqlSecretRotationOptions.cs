using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Rotations;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>A single-dialect catalog option. Statements are protected template text, never executed.</summary>
public sealed class SqlSecretRotationOption : IDisposable
{
    internal SqlSecretRotationOption(SqlRotationWire value, SqlSecretRotationFamily family)
    {
        value.RequireClosed();
        MembershipWireRow.Equal(value.Type, family.CredentialType);
        MembershipWireRow.Equal(value.ConnectionApp, family.App);
        MembershipWireRow.Equal(value.Name, family.OptionName);
        SqlRotationWire template = value.Template.Required;
        template.RequireClosed();
        SecretsMapping = new(template.SecretsMapping.Required, allowEmptyTemplateKeys: true);
        CreateUserStatement = template.CreateUserStatement.Required;
        RotationStatement = template.RotationStatement.Required;
    }
    /// <summary>Gets owned create-user statement template text; the SDK does not execute it.</summary>
    [JsonIgnore] public SecretMaterial CreateUserStatement { get; }
    /// <summary>Gets owned rotation statement template text; the SDK does not execute it.</summary>
    [JsonIgnore] public SecretMaterial RotationStatement { get; }
    /// <summary>Gets template destination key mappings, not generated credentials.</summary>
    [JsonIgnore] public SqlRotationSecretsMapping SecretsMapping { get; }
    /// <summary>Disposes both owned statement templates.</summary>
    public void Dispose() { CreateUserStatement.Dispose(); RotationStatement.Dispose(); }
    /// <summary>Returns a marker without statement templates or key mappings.</summary>
    public override string ToString() => "[SqlSecretRotationOption]";
}

/// <summary>Owned profile-only catalog projection; it never claims completeness for the mixed native catalog.</summary>
public sealed class SqlSecretRotationOptions : IDisposable
{
    internal SqlSecretRotationOptions(InfisicalRotationProfile profile, IEnumerable<SqlSecretRotationOption> items)
    {
        Profile = profile;
        Items = Array.AsReadOnly(items.ToArray());
    }
    /// <summary>Gets the selected profile, including when the catalog contained no matching options.</summary>
    public InfisicalRotationProfile Profile { get; }
    /// <summary>Gets selected owned catalog options; dispose the collection after inspection.</summary>
    [JsonIgnore] public IReadOnlyList<SqlSecretRotationOption> Items { get; }
    /// <summary>Disposes all owned option statement templates.</summary>
    public void Dispose() { foreach (var item in Items) item.Dispose(); }
    /// <summary>Returns a marker without catalog statement templates.</summary>
    public override string ToString() => "[SqlSecretRotationOptions]";
}
