using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalSqlRotationPatchCalibrationTests
{
    [Test]
    [Arguments("Postgres")]
    [Arguments("MySql")]
    [Arguments("MsSql")]
    public async Task PublicManagementSeamCalibratesSeparatePersistenceMaterialBackendAndJobJournals(string profile)
    {
        await using var store = new InfisicalSqlRotationPatchFixture();
        using var environment = store.Environment();
        var definition = InfisicalSqlRotationPatchFixture.Definition(profile, variant: "patch.empty");
        var c = new ProjectFamilyContext(environment, profile + "SecretRotations", definition, new());
        await c.EnsureProjectAsync(CancellationToken.None, runtimeMember: true);
        string name = ProjectFamilyContext.FreshName();
        await using var fixture = await store.CreateAsync(environment, definition, c.ProjectId, c.Input,
            name, CancellationToken.None);
        var lease = (InfisicalSqlRotationPatchFixture.Lease)fixture;
        try
        {
            switch (profile)
            {
                case "Postgres":
                    using (var p = new SqlRotationParameters(fixture.Username1, fixture.Username2,
                        new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2, "!@"), fixture.RotationStatement))
                    using (var changed = new SqlRotationParameters(fixture.Username1, fixture.Username2,
                        new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2)))
                        await CalibrateAsync(c, lease,
                            () => PostgresSecretRotationOperations.Create(c.OrganizationId, new(fixture.Name,
                                c.ProjectId, fixture.Environment, secretPath: fixture.SourcePath, fixture.ConnectionId, 2,
                                p, new(username: fixture.UsernameKey, password: fixture.PasswordKey), new(hours: 2, minutes: 3), new(fixture.Name), isAutoRotationEnabled: false)),
                            id => PostgresSecretRotationOperations.Update(c.OrganizationId, Address(id),
                                new(parameters: changed)), s => s.Id);
                    break;
                case "MySql":
                    using (var p = new SqlRotationParameters(fixture.Username1, fixture.Username2,
                        new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2, "!@"), fixture.RotationStatement))
                    using (var changed = new SqlRotationParameters(fixture.Username1, fixture.Username2,
                        new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2)))
                        await CalibrateAsync(c, lease,
                            () => MySqlSecretRotationOperations.Create(c.OrganizationId, new(fixture.Name,
                                c.ProjectId, fixture.Environment, secretPath: fixture.SourcePath, fixture.ConnectionId, 2,
                                p, new(username: fixture.UsernameKey, password: fixture.PasswordKey), new(hours: 2, minutes: 3), new(fixture.Name), isAutoRotationEnabled: false)),
                            id => MySqlSecretRotationOperations.Update(c.OrganizationId, Address(id),
                                new(parameters: changed)), s => s.Id);
                    break;
                default:
                    using (var p = new SqlRotationParameters(fixture.Username1, fixture.Username2,
                        new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2, "!@"), fixture.RotationStatement))
                    using (var changed = new SqlRotationParameters(fixture.Username1, fixture.Username2,
                        new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2)))
                        await CalibrateAsync(c, lease,
                            () => MsSqlSecretRotationOperations.Create(c.OrganizationId, new(fixture.Name,
                                c.ProjectId, fixture.Environment, secretPath: fixture.SourcePath, fixture.ConnectionId, 2,
                                p, new(username: fixture.UsernameKey, password: fixture.PasswordKey), new(hours: 2, minutes: 3), new(fixture.Name), isAutoRotationEnabled: false)),
                            id => MsSqlSecretRotationOperations.Update(c.OrganizationId, Address(id),
                                new(parameters: changed)), s => s.Id);
                    break;
            }
        }
        finally
        {
            await lease.SqlRotationPatch!.RecoverAsync(CancellationToken.None);
            await lease.CleanupAsync(CancellationToken.None);
            await lease.SqlRotationPatch.CloseAsync(CancellationToken.None);
            await c.CleanupAsync();
        }
        await Assert.That(store.Residual).IsEqualTo(0);
        await Assert.That(store.Projects.Count).IsEqualTo(0);
        await Assert.That(store.BorrowedIntact).IsTrue();

        InfisicalRotationAddress Address(string id) =>
            new(c.ProjectId, fixture.Environment, path: fixture.SourcePath, fixture.BackendCoordinate.Profile, id);
    }

    private static async Task CalibrateAsync<T>(ProjectFamilyContext c, InfisicalSqlRotationPatchFixture.Lease lease,
        Func<ManagementRequest<T>> creation, Func<string, ManagementRequest<T>> patch, Func<T, string> id) where T : notnull
    {
        var trial = lease.SqlRotationPatch!;
        string rotation = await trial.SeedAsync(c, creation, id, CancellationToken.None);
        var binding = trial.Binding;
        using var before = await lease.Source.ReadAsync(binding, rotation, CancellationToken.None);
        await Assert.That(before.Statement!.Reveal()).IsEqualTo("owned-original-statement");
        await Assert.That(before.Configuration.PasswordRequirements!.AllowedSymbols).IsEqualTo("!@");
        await Assert.That(before.Attempts).IsEqualTo(0);
        using var controls = await lease.Source.ControlsAsync(binding, rotation, CancellationToken.None);
        await Assert.That(controls.Rows.Length).IsEqualTo(12);
        await Assert.That(controls.Rows.All(r => r.Status == 400 && r.State.Attempts == 0)).IsTrue();
        // The SDK always emits complete requirements; send the partial shape only to this loopback fixture.
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false });
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "administrative");
        var partial = new JsonObject
        {
            ["parameters"] = new JsonObject
            {
                ["username1"] = lease.Username1,
                ["username2"] = lease.Username2,
                ["passwordRequirements"] = new JsonObject
                {
                    ["length"] = 16,
                    ["required"] = new JsonObject { ["digits"] = 1, ["lowercase"] = 1, ["uppercase"] = 1 }
                }
            }
        };
        string type = lease.Owner.Configurations[rotation]["type"]!.GetValue<string>();
        using var content = new StringContent(partial.ToJsonString(), Encoding.UTF8, "application/json");
        using var rejection = await http.PatchAsync(new Uri(lease.Owner.Origin, $"api/v2/secret-rotations/{type}/{rotation}"), content);
        await Assert.That(rejection.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
        using var afterRejection = await lease.Source.ReadAsync(binding, rotation, CancellationToken.None);
        await Assert.That(afterRejection.Configuration).IsEqualTo(before.Configuration);
        await Assert.That(InfisicalDatabaseFamilies.SameMaterial(left: afterRejection.Statement, right: before.Statement)).IsTrue();
        await Assert.That(afterRejection.Attempts).IsEqualTo(0);
        await Assert.That(afterRejection.Pending).IsEqualTo(0);
        T changed = await c.NeedAsync(() => patch(rotation), NativeIdentityRole.Administrative, CancellationToken.None);
        if (changed is IDisposable changedOwned) changedOwned.Dispose();
        using var committed = await lease.Source.CompleteAsync(binding, rotation, DispatchEvidence.Applied, CancellationToken.None);
        await Assert.That(committed.Statement).IsNull();
        await Assert.That(committed.Configuration.PasswordRequirements!.AllowedSymbols).IsNull();
        await Assert.That(committed.Configuration.Username1).IsEqualTo(lease.Username1);
        await Assert.That(committed.Configuration.Username2).IsEqualTo(lease.Username2);
        await Assert.That(committed.Attempts).IsEqualTo(1);
        await Assert.That(committed.TerminalAttempts).IsEqualTo(1);
        await Assert.That(committed.Scheduled).IsEqualTo(1);
        using var username = SecretMaterial.FromText(lease.Username1);
        using var password = SecretMaterial.FromText(lease.Password);
        using var wrong = SecretMaterial.FromText("wrong-password");
        var accepted = await lease.Backend.AuthenticateAsync(username, password, CancellationToken.None);
        var rejected = await lease.Backend.AuthenticateAsync(username, password: wrong, CancellationToken.None);
        await Assert.That(accepted.Selected).IsEqualTo(DatabaseAuthentication.Accepted);
        await Assert.That(rejected.Selected).IsEqualTo(DatabaseAuthentication.Rejected);
        await InfisicalDatabaseFamilies.MappingAsync(c, lease, lease.Environment, path: lease.SourcePath,
            username, password, present: true, CancellationToken.None);
        await Assert.That(JsonSerializer.Serialize(committed)).IsEqualTo("{}");
        await Assert.That(JsonSerializer.Serialize(binding)).IsEqualTo("{}");
        await Assert.That(JsonSerializer.Serialize(controls)).IsEqualTo("{}");
    }
}
