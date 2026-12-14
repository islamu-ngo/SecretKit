using System.Text.Json;

namespace SecretKit.Release;

public static class ReleaseProfile
{
    public const string Complete = "complete-live";
    public const string Preview = "infisical-free-preview";
    public const string OverlayFile = "infisical-free-preview.json";

    public static IReadOnlyList<string> PackageIds(string policy) => policy switch
    {
        Complete => Manifest.PackageIds,
        Preview => ["SecretKit.Core", "SecretKit.Infisical", "SecretKit.Extensions.Configuration",
            "SecretKit.Extensions.Hosting", "SecretKit.Extensions.Hosting.Infisical"],
        _ => throw new ReleaseException("release-policy")
    };

    public static IReadOnlyList<string> Providers(string policy) => policy switch
    {
        Complete => ["Infisical", "AzureKeyVault"],
        Preview => ["Infisical"],
        _ => throw new ReleaseException("release-policy")
    };

    public static IReadOnlyList<string> InventoryFiles(string policy) => policy switch
    {
        Complete => ["infisical.json", "azure-key-vault.json"],
        Preview => ["infisical.json", OverlayFile],
        _ => throw new ReleaseException("release-policy")
    };

    public static AdmissionInventory[] ReadInventories(string directory, ReleaseScope scope)
    {
        Manifest.ExactSet(scope.Inventories.Select(f => f.File), InventoryFiles(scope.Policy), "inventory-coverage");
        Manifest.ExactSet(scope.ProviderScopes.Select(s => s.Provider).Distinct(), Providers(scope.Policy), "inventory-provider");
        byte[]? overlay = scope.Policy == Preview
            ? Manifest.ReadDigest(directory, scope.Inventories.Single(f => f.File == OverlayFile)) : null;
        return scope.Inventories.Where(f => f.File != OverlayFile).Select(file =>
        {
            var inventory = Manifest.Parse<AdmissionInventory>(Manifest.ReadDigest(directory, file));
            Guard.Require(inventory.Provider == (file.File == "infisical.json" ? "Infisical" : "AzureKeyVault"),
                "inventory-incomplete");
            return Select(scope.Policy, inventory, overlay);
        }).ToArray();
    }

    public static AdmissionInventory Select(string policy, AdmissionInventory inventory, byte[]? overlay)
    {
        Admission.Validate(inventory, inventory.Operations.Select(o => o.Member).ToArray());
        if (policy == Complete)
        {
            Guard.Require(overlay is null && inventory.Operations.All(o => o.Contract == "implemented-subset"),
                "inventory-incomplete");
            return inventory;
        }

        Guard.Require(policy == Preview && inventory.Provider == "Infisical" && overlay is not null &&
            JsonElement.DeepEquals(Reviewed.Document, Manifest.Parse<JsonElement>(overlay)), "preview-overlay");
        var operations = inventory.Operations.ToDictionary(o => o.Id, StringComparer.Ordinal);
        return inventory with
        {
            Operations = Reviewed.Selection.Operations.Select(row =>
            {
                if (!operations.TryGetValue(row.Id, out AdmissionOperation? operation) ||
                    operation.Member != row.Member || operation.Contract != "implemented-subset")
                    throw new ReleaseException("preview-member");
                string[] variants = row.Groups.SelectMany(group => group.Variants).ToArray();
                Guard.Require(variants.Length > 0 && variants.Distinct().Count() == variants.Length &&
                    !variants.Except(operation.Variants, StringComparer.Ordinal).Any(), "preview-variant");
                Manifest.ExactSet(operation.Prerequisites, row.Prerequisites, "preview-prerequisite");
                foreach (Group group in row.Groups)
                    Manifest.ExactSet(group.Cases.Keys, operation.RequiredCases, "preview-cases");
                return operation with { Variants = variants };
            }).ToArray()
        };
    }

    public static string ObservationKind(string operation, string variant, string @case) =>
        Reviewed.Kinds.TryGetValue((operation, variant, @case), out string? kind)
            ? kind : throw new ReleaseException("preview-case");

    private sealed record Overlay(int SchemaVersion, string Policy, Entry[] Operations);
    private sealed record Entry(string Id, string Member, string[] Prerequisites, Group[] Groups);
    private sealed record Group(string[] Variants, Dictionary<string, string> Cases);

    // Compare the independently fetched policy with the verifier's own reviewed resource.
    private static class Reviewed
    {
        internal static readonly JsonElement Document;
        internal static readonly Overlay Selection;
        internal static readonly Dictionary<(string, string, string), string> Kinds = [];

        static Reviewed()
        {
            using Stream stream = typeof(ReleaseProfile).Assembly.GetManifestResourceStream(OverlayFile)
                ?? throw new ReleaseException("preview-resource");
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            Document = Manifest.Parse<JsonElement>(buffer.ToArray());
            Selection = Document.Deserialize<Overlay>(Manifest.JsonOptions)!;
            Guard.Require(Selection.SchemaVersion == 1 && Selection.Policy == Preview &&
                Selection.Operations.Select(o => o.Id).Distinct().Count() == Selection.Operations.Length, "preview-selection");
            foreach (Entry row in Selection.Operations)
                foreach (Group group in row.Groups)
                    foreach (string variant in group.Variants)
                        foreach ((string key, string kind) in group.Cases)
                            Guard.Require(kind is "real-provider" or "controlled-fault" or "local-refusal" &&
                                Kinds.TryAdd((row.Id, variant, key), kind), "preview-kind");
        }
    }
}
