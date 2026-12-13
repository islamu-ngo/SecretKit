using System.Text.Json;

namespace SecretKit.Infisical.Management.Tests;

public sealed class ManagementIntentOptionsTests
{
    [Test]
    public async Task ProjectOptionsKeepCoordinatesPrivateAndFreezeTheIgnoreList()
    {
        string[] values = ["private-pattern"];
        var creation = new ProjectCreation(name: "private-name", slug: "private-slug");
        var update = new ProjectUpdate { SecretDetectionIgnoreValues = values };
        ManagementTarget expected = ProjectOperations.ProjectUpdateTarget(organizationId: "org", projectId: "project", update);
        values[0] = "changed";
        var current = ProjectOperations.ProjectUpdateTarget(organizationId: "org", projectId: "project", update);
        await Assert.That(current.SecondaryId).IsEqualTo(expected.SecondaryId);
        await Assert.That(update.SecretDetectionIgnoreValues!.Single()).IsEqualTo("private-pattern");
        await Assert.That(JsonSerializer.Serialize(creation)).IsEqualTo("{}");
        await Assert.That(JsonSerializer.Serialize(update)).IsEqualTo("{}");
        await Assert.That(creation.ToString()!.Contains("private-", StringComparison.Ordinal)).IsFalse();
        await Assert.That(update.ToString()!.Contains("private-", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task RotationApprovalDistinguishesAllNineDeletionChoices()
    {
        var address = new InfisicalRotationAddress(projectId: "project", environment: "dev", path: "/",
            InfisicalRotationProfile.MysqlCredentials, "11111111-1111-4111-8111-111111111111");
        bool?[] states = [null, false, true];
        var intents = new HashSet<string?>(StringComparer.Ordinal);
        foreach (bool? delete in states)
            foreach (bool? revoke in states)
            {
                var options = new SqlRotationDeletion { DeleteSecrets = delete, RevokeGeneratedCredentials = revoke };
                using var request = MySqlSecretRotationOperations.Delete("org", address, options);
                var target = MySqlSecretRotationOperations.DeletionTarget("org", address, options);
                await Assert.That(request.Target.SecondaryId).IsEqualTo(target.SecondaryId);
                intents.Add(target.SecondaryId);
            }
        await Assert.That(intents.Count).IsEqualTo(9);
    }
}
