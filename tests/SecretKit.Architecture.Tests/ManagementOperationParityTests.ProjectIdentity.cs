using System.Reflection;
using System.Text.Json;
using SecretKit.Infisical.Management;

namespace SecretKit.Architecture.Tests;

public sealed partial class ManagementOperationParityTests
{
    private const string WitnessProject = "10000000-0000-4000-8000-000000000002";
    private const string WitnessIdentity = "10000000-0000-4000-8000-000000000003";

    private sealed record ProjectIdentityBinding(string Verb, bool ScalarRole = false)
    {
        internal string Grant => $"infisical.{Verb.ToLowerInvariant()}.v1.projects.by.projectId.memberships.identities.by.identityId";
        internal string Path => $"/api/v1/projects/{WitnessProject}/memberships/identities/{WitnessIdentity}";
        private bool HasRoles => Verb != "Delete";

        internal static ProjectIdentityBinding? For(MethodInfo method) => method.DeclaringType == typeof(MembershipOperations)
            ? method.Name switch
            {
                nameof(MembershipOperations.AddProjectIdentity) => new("Post"),
                nameof(MembershipOperations.AddProjectIdentityWithRoleSelection) => new("Post", ScalarRole: true),
                nameof(MembershipOperations.UpdateProjectIdentityRoles) => new("Patch"),
                nameof(MembershipOperations.RemoveProjectIdentity) => new("Delete"),
                _ => null
            }
            : null;

        internal MembershipRoleSelection Roles(IReadOnlyList<MembershipRole> roles) =>
            new(role: ScalarRole ? "admin" : null, roles);

        internal ManagementTarget ApprovedTarget(IReadOnlyList<MembershipRole> roles) => HasRoles
            ? MembershipOperations.RoleSelectionTarget(organizationId: WitnessId, projectId: WitnessProject, principalId: WitnessIdentity, Roles(roles))
            : new(organizationId: WitnessId, projectId: WitnessProject, resourceId: WitnessIdentity);

        internal void RequireMatrix(JsonElement branch)
        {
            string roles = ScalarRole ? "roles" : "new MembershipRoleSelection(roles: roles)";
            string target = HasRoles ? $"RoleSelectionTarget(organizationId, projectId, identityId, {roles})" :
                "new(organizationId, projectId, identityId)";
            Require(Text(branch, "grantOperation") == $"\"{Grant}\"" &&
                Text(branch, "checkedMethod") == "HttpMethod." + Verb &&
                Text(branch, "checkedPath") == "ProjectIdentityPath(projectId, identityId)" &&
                Text(branch, "target") == target &&
                Text(branch.GetProperty("request"), "writer") == (HasRoles ? roles + ".WriteObject" : "null"),
                $"project identity resolved binding: {Verb}/{(ScalarRole ? "role-selection" : "roles")}");
        }

        internal async Task RequireBody(HttpContent? content, CancellationToken token)
        {
            Require((content is not null) == HasRoles, $"project identity body presence: {Verb}");
            if (content is null)
                return;
            using JsonDocument document = JsonDocument.Parse(await content.ReadAsStringAsync(token));
            JsonElement body = document.RootElement;
            RequireSame($"project identity body fields: {Verb}", expected: ScalarRole ? ["role", "roles"] : ["roles"],
                actual: body.EnumerateObject().Select(property => property.Name));
            Require(Text(body.GetProperty("roles").EnumerateArray().Single(), "role") == "member" &&
                (!ScalarRole || Text(body, "role") == "admin"), $"project identity role writer: {Verb}");
        }
    }
}
