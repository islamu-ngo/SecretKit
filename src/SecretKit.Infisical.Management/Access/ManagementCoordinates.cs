using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management.Internal.Access;

// These routes require concrete coordinates. ManagementTarget also represents
// other endpoints where an explicitly empty project selector is meaningful.
internal sealed record OrganizationId
{
    internal OrganizationId(string value)
    {
        ManagementJson.Text(value);
        Value = value;
    }

    internal string Value { get; }
    public override string ToString() => "[OrganizationId]";
}

internal sealed record ProjectId
{
    internal ProjectId(string value)
    {
        ManagementJson.Text(value);
        Value = value;
    }

    internal string Value { get; }
    public override string ToString() => "[ProjectId]";
}

internal sealed record MachineIdentityId
{
    internal MachineIdentityId(string value)
    {
        ManagementJson.Text(value);
        Value = value;
    }

    internal string Value { get; }
    public override string ToString() => "[MachineIdentityId]";
}
