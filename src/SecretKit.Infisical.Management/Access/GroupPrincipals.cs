using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native group identity assignment filter; omission remains a separate selection.</summary>
public enum GroupIdentityFilter { /** <summary>Selects assigned machine identities.</summary> */ Assigned, /** <summary>Selects unassigned machine identities.</summary> */ Unassigned }

/// <summary>Native group user-membership filter; omission remains a separate selection.</summary>
public enum GroupUserFilter { /** <summary>Selects existing user members.</summary> */ Members, /** <summary>Selects users not in the group.</summary> */ NonMembers }

/// <summary>Returned machine-identity membership metadata, not a credential or access decision.</summary>
public sealed class GroupIdentity
{
    internal GroupIdentity(ListGroupMachineIdentitiesResultMachineIdentitiesItem row)
    {
        Id = row.Id;
        Name = CloudAuthJson.Text(row.Name);
        IsMember = row.IsPartOfGroup;
        JoinedAt = row.JoinedGroupAt;
    }
    /// <summary>Gets the returned machine-identity identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned identity name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets reported join time, or null when the provider explicitly reports no time.</summary>
    [JsonIgnore] public string? JoinedAt { get; }
    /// <summary>Gets the provider-reported group membership flag.</summary>
    public bool IsMember { get; }
    /// <summary>Returns a marker without identity metadata.</summary>
    public override string ToString() => "[GroupIdentity]";
}

/// <summary>Returned user metadata; mutation responses may omit membership attestation.</summary>
public sealed class GroupUser
{
    internal GroupUser(string id, string username, WireOptional<string> email, WireOptional<string> first,
        WireOptional<string> last, bool? membership = null, string? joined = null)
    {
        Id = id;
        Username = CloudAuthJson.Text(username);
        Email = GroupText.Optional(email);
        FirstName = GroupText.Optional(first);
        LastName = GroupText.Optional(last);
        IsMember = membership;
        JoinedAt = joined;
    }
    /// <summary>Gets the returned user identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned native username.</summary>
    [JsonIgnore] public string Username { get; }
    /// <summary>Gets returned email, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Email { get; }
    /// <summary>Gets returned given name, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? FirstName { get; }
    /// <summary>Gets returned family name, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? LastName { get; }
    /// <summary>Gets reported join time, or null when not supplied.</summary>
    [JsonIgnore] public string? JoinedAt { get; }
    /// <summary>Gets reported membership flag for inventory; mutations leave it null rather than inferring it.</summary>
    public bool? IsMember { get; }
    /// <summary>Returns a marker without user metadata.</summary>
    public override string ToString() => "[GroupUser]";
}
