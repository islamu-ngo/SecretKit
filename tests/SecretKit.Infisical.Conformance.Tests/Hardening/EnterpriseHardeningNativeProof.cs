using System.Runtime.InteropServices;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Release;

namespace SecretKit.Infisical.Conformance.Tests;

// This selection requests installed execution and sandbox inspection, not provider authority.
internal sealed record EnterpriseHardeningNativeSelection(string Profile, string Scenario,
    string ProfileSha256, string SourceRevision, string CohortSha256, string Sdk, string Runtime, string Platform);

internal sealed class EnterpriseHardeningNativeProof
{
    private readonly byte[] expected;
    internal EnterpriseHardeningNativeProof(EnterpriseHardeningExpectation expected) =>
        this.expected = JsonSerializer.SerializeToUtf8Bytes(expected, EnterpriseHardeningProfile.JsonOptions);
    internal EnterpriseHardeningExpectation Expectation =>
        JsonSerializer.Deserialize<EnterpriseHardeningExpectation>(expected, EnterpriseHardeningProfile.JsonOptions)!;
    internal bool Matches(EnterpriseHardeningExpectation candidate) =>
        expected.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(candidate, EnterpriseHardeningProfile.JsonOptions));
    internal static string ReportHash(LocalNativeReport report) => Hash(report with
    {
        // Neither parent-owned cleanup result belongs to the child's evidence.
        Cases = report.Cases.Where(row => row.Id != "cleanup").ToArray(),
        ProducerCleanup = new("unavailable", 0, 0)
    });
    internal static string Hash<T>(T value)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, NativeWorkflow.JsonOptions);
        try { return Manifest.Hash(bytes); }
        finally { Array.Clear(bytes); }
    }
    public override string ToString() => "[EnterpriseHardeningNativeProof]";
}

// An observation returned after admission, not an importable authority.
internal sealed class EnterpriseHardeningNativeObservation(EnterpriseHardeningExpectation evidence)
{
    internal string Kind => "controlled-owner-observation";
    internal bool NativeQualified => false;
    internal EnterpriseHardeningExpectation Evidence { get; } = evidence;
    public override string ToString() => "[EnterpriseHardeningNativeObservation]";
}

internal sealed partial class OwnedSandbox
{
    private sealed record NativeInspection(string Labels, string Image, string Ingress, string Mounts, string Volumes)
    {
        public override string ToString() => "[NativeInspection]";
    }
    private NativeInspection? nativeInspection;
    // Only VerifyAsync calls this, after its actual successful child commands.
    // ObserveInspection remains useful to controlled fixtures and cannot issue it.
    private void RecordNativeInspection(string labels, string image, string ingress, string mounts, string volumes) =>
        nativeInspection = new(labels, image, ingress, mounts, volumes);
    internal void RequireNativeInspection()
    {
        NativeWorkflow.Require(nativeInspection is not null && Verified);
        ObserveInspection(nativeInspection!.Labels, nativeInspection.Image, nativeInspection.Ingress,
            nativeInspection.Mounts, nativeInspection.Volumes);
    }
}

internal sealed partial class LocalNativeProof
{
    private sealed record EnterpriseActor(string Identity, string Configuration, string Client, string? Role,
        string? Project, string? OtherProject, int Ttl, int Maximum, int Period, long Uses)
    {
        public override string ToString() => "[EnterpriseActor]";
    }
    private readonly Dictionary<string, EnterpriseActor> enterpriseActors = [];
    private EnterpriseHardeningNativeSelection? enterpriseSelection;
    private EnterpriseHardeningNativeProof? enterpriseProof;
    private Task<LocalProducerCleanup>? enterpriseCleanup = null;
    private bool enterpriseClosed = false;

    internal void SelectEnterprise(EnterpriseHardeningNativeSelection selected)
    {
        NativeWorkflow.Require(produced is null && enterpriseSelection is null && !enterpriseClosed &&
            selected.Profile == EnterpriseHardeningProfile.Name && selected.Scenario == "S24" &&
            Manifest.IsHash(selected.ProfileSha256) && Manifest.IsHash(selected.CohortSha256) &&
            selected.SourceRevision.Length == 40 &&
            selected.SourceRevision.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') &&
            Version.TryParse(selected.Sdk, out var sdk) && sdk.Major == 10 &&
            Version.TryParse(selected.Runtime, out var runtime) && runtime.Major == 10 &&
            !string.IsNullOrWhiteSpace(selected.Platform) && selection.AllowLoopbackDevelopmentHttp);
        enterpriseSelection = selected with { };
    }

    private void RecordEnterpriseActor(TrialActor actor, string? role, string? project, string? otherProject)
    {
        if (enterpriseSelection is null) return;
        enterpriseActors.Add(actor.Purpose, new(actor.Identity, actor.ConfigurationId, actor.ClientId,
            role, project, otherProject, actor.Ttl, actor.Maximum, actor.Period, actor.Uses));
    }

    private void CaptureEnterpriseReport(LocalNativeReport report)
    {
        if (enterpriseSelection is not { } selected) return;
        // Failure to qualify must not prevent adoption of the original child
        // effects or the existing cleanup protocol.
        if (enterpriseClosed || enterpriseProof is not null || !childObserved ||
            produced is null || !challengesObserved || !report.ExecutionCompleted ||
            report.ProofRun != RunId || report.Platform != selected.Platform ||
            !LocalProfileConformance.SameBinding(report.Binding, binding) ||
            report.CreateEffect != DispatchEvidence.Applied || report.UpdateEffect != DispatchEvidence.Applied) return;
        string[] required = ["read", "read-native", "denied-read", "runtime-write-denied", "create",
            "update-value", "network", "actor-binding", "policy-binding"];
        if (!required.All(id => report.Cases.Single(c => c.Id == id).Status == "passed") ||
            !report.SupplementalCases.All(c => c.Status == "passed" && c.Reason == "observed") ||
            !new[] { "runtime", "denied", "writer", "observer" }.All(enterpriseActors.ContainsKey)) return;
        if (enterpriseActors["runtime"].Identity != produced.Runtime.Id ||
            enterpriseActors["denied"].Identity != produced.Denied.Id ||
            enterpriseActors["writer"].Identity != produced.Writer.Id ||
            enterpriseActors["observer"].Identity != produced.Observer.Id) return;
        var actors = enterpriseActors.OrderBy(pair => pair.Key, StringComparer.Ordinal).ToArray();
        var evidence = new EnterpriseHardeningBinding(selected.ProfileSha256, selected.SourceRevision,
            binding.SourceSha256, RunId, selected.Sdk, selected.Runtime, selected.Platform,
            EnterpriseHardeningNativeProof.ReportHash(report))
        {
            Archives = binding.Packages.OrderBy(package => package.Id, StringComparer.Ordinal)
                .Select(package => new EnterpriseHardeningArchive(package.Id, binding.Version, package.Sha256)).ToArray(),
            CohortSha256 = selected.CohortSha256,
            TransportSha256 = EnterpriseHardeningNativeProof.Hash(new
            {
                Profile = "owned-ipv4-loopback-http",
                Origin = sandbox.Origin.AbsoluteUri,
                selection.AllowLoopbackDevelopmentHttp,
                ConsumerTransport = "HostControlled-SocketsHttpHandler",
                AllowAutoRedirect = false,
                UseCookies = false,
                Propagation = "none",
                Proxy = "system-default"
            }),
            PrincipalSha256 = EnterpriseHardeningNativeProof.Hash(actors.Select(pair => new
            {
                Role = pair.Key,
                pair.Value.Identity,
                pair.Value.Configuration,
                pair.Value.Client
            }).ToArray()),
            PolicySha256 = EnterpriseHardeningNativeProof.Hash(actors),
            EffectSha256 = EnterpriseHardeningNativeProof.Hash(new
            {
                report.CreateEffect,
                report.UpdateEffect,
                report.Cases,
                report.SupplementalCases
            }),
            AuthorizationSha256 = EnterpriseHardeningNativeProof.Hash(new
            {
                Authority = "owned-local-native-execution",
                sandbox.Owner,
                RunId
            })
        };
        enterpriseProof = new(new("native-observation", ["S24"], "Infisical", evidence));
    }

    internal EnterpriseHardeningNativeProof EnterpriseProof =>
        !enterpriseClosed && enterpriseProof is { } proof ? proof :
            throw new InvalidOperationException("enterprise-owner-proof-unavailable");

    internal EnterpriseHardeningNativeObservation AdmitEnterprise(EnterpriseHardeningNativeProof proof,
        EnterpriseHardeningExpectation expected)
    {
        NativeWorkflow.Require(!enterpriseClosed && ReferenceEquals(enterpriseProof, proof) &&
            proof.Matches(expected) && enterpriseCleanup is { IsCompletedSuccessfully: true } &&
            enterpriseCleanup.Result == new LocalProducerCleanup("complete", 0, 0));
        return new(proof.Expectation);
    }

    internal void RequireInstalledEnterpriseOwner(EnterpriseHardeningNativeSelection selected,
        LocalNativeBinding archives, LocalNativeReport report)
    {
        NativeWorkflow.Require(!enterpriseClosed && enterpriseSelection == selected &&
            LocalProfileConformance.SameBinding(binding, archives) &&
            EnterpriseProof.Expectation.Binding.EvidenceSha256 == EnterpriseHardeningNativeProof.ReportHash(report));
        sandbox.RequireNativeInspection();
    }
}

internal static partial class LocalProfileConformance
{
    private static EnterpriseHardeningNativeSelection SelectEnterpriseCohort(string root, string cohort,
        LocalNativeBinding archives, string observedSdk)
    {
        NativeWorkflow.Require(Path.IsPathFullyQualified(cohort) && OperatingSystem.IsLinux() &&
            RuntimeInformation.ProcessArchitecture == Architecture.X64);
        VerificationCohortRecord verified = VerificationCohort.Check(root, cohort);
        NativeWorkflow.Require(verified.Sdk == observedSdk &&
            SameBinding(archives, Freeze(root, Path.Combine(cohort, "local"), Path.Combine(cohort, "qualification"))));
        string directory = Path.Combine(root, "docs/internal/compatibility");
        _ = EnterpriseHardeningProfile.ReadDeclaration(directory);
        return new(EnterpriseHardeningProfile.Name, "S24",
            Manifest.Hash(Manifest.ReadFile(directory, "enterprise-hardening-profile.json", EnterpriseHardeningProfile.MaximumBytes)),
            verified.SourceCommit, Manifest.Hash(Manifest.ReadFile(cohort, VerificationCohort.RecordFile, 4 * 1024 * 1024)),
            observedSdk, Environment.Version.ToString(), RuntimeInformation.RuntimeIdentifier);
    }

    // Installed-process provenance cannot substitute for provider authority.
    private static void ValidateInstalledEnterpriseObservation(LocalNativeProof owner,
        EnterpriseHardeningNativeSelection selected, LocalNativeBinding archives, LocalNativeReport report)
    {
        owner.RequireInstalledEnterpriseOwner(selected, archives, report);
        var proof = owner.EnterpriseProof;
        _ = owner.AdmitEnterprise(proof, proof.Expectation);
    }
}
