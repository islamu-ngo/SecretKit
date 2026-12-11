using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native mixed group-member kind selector.</summary>
public enum GroupMemberFilter { /** <summary>Omits the scalar member-kind filter.</summary> */ All, /** <summary>Selects user members.</summary> */ Users, /** <summary>Selects machine-identity members.</summary> */ MachineIdentities }

/// <summary>Known principal kinds in mixed group inventory.</summary>
public enum GroupMemberKind { /** <summary>A user principal.</summary> */ User, /** <summary>A machine-identity principal.</summary> */ MachineIdentity }

/// <summary>Native mixed membership metadata; the principal and membership IDs are distinct.</summary>
public sealed class GroupMemberMetadata
{
    internal GroupMemberMetadata(ListGroupMembersResultMembersItem row)
    {
        if (row.Variant1 is { } user)
        {
            Id = CloudAuthJson.Text(user.Id);
            JoinedAt = user.JoinedGroupAt;
            Kind = GroupMemberKind.User;
            PrincipalId = user.User.Id;
            Name = CloudAuthJson.Text(user.User.Username);
            Email = GroupText.Optional(user.User.Email);
            FirstName = GroupText.Optional(user.User.FirstName);
            LastName = GroupText.Optional(user.User.LastName);
        }
        else if (row.Variant2 is { } machine)
        {
            Id = CloudAuthJson.Text(machine.Id);
            JoinedAt = machine.JoinedGroupAt;
            Kind = GroupMemberKind.MachineIdentity;
            PrincipalId = machine.MachineIdentity.Id;
            Name = CloudAuthJson.Text(machine.MachineIdentity.Name);
        }
        else throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    /// <summary>Gets the returned principal kind.</summary>
    public GroupMemberKind Kind { get; }
    /// <summary>Gets the returned membership identifier, distinct from the principal identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the nested principal identifier.</summary>
    [JsonIgnore] public string PrincipalId { get; }
    /// <summary>Gets the returned username or machine-identity name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets reported group join time, or null when explicitly absent.</summary>
    [JsonIgnore] public string? JoinedAt { get; }
    /// <summary>Gets user email, or null for missing user metadata or machine identities.</summary>
    [JsonIgnore] public string? Email { get; }
    /// <summary>Gets user given name, or null for missing user metadata or machine identities.</summary>
    [JsonIgnore] public string? FirstName { get; }
    /// <summary>Gets user family name, or null for missing user metadata or machine identities.</summary>
    [JsonIgnore] public string? LastName { get; }
    /// <summary>Returns a marker without principal or membership details.</summary>
    public override string ToString() => "[GroupMemberMetadata]";
}
