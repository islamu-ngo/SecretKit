using System.Collections.Immutable;
using System.Text.Json;

namespace SecretKit.Release;

public sealed record PackageState(string Id, string Sha256, string State, bool Available, string Attempt);
public sealed record Checkpoint(int Sequence, string PreviousSha256, string ManifestSha256, ImmutableArray<PackageState> Packages);

public sealed class Journal : IDisposable
{
    private readonly string directory;
    private readonly FileStream lease;
    private readonly VerifiedRelease release;
    private readonly string? recoveredUnknown;
    public Checkpoint Head { get; private set; }
    public Checkpoint? Previous { get; private set; }
    public string HeadSha256 { get; private set; }

    public Journal(string directory, VerifiedRelease release, string? approvedHead = null)
    {
        ReleaseAuthorization.ValidateFamily(release);
        this.release = release;
        this.directory = Path.GetFullPath(directory);
        Directory.CreateDirectory(this.directory);
        Guard.Require((File.GetAttributes(this.directory) & FileAttributes.ReparsePoint) == 0, "journal-link");
        lease = new FileStream(Path.Combine(this.directory, ".lock"), FileMode.OpenOrCreate,
            FileAccess.ReadWrite, FileShare.None);
        try
        {
            string[] paths = Directory.GetFiles(this.directory, "*.json").Order(StringComparer.Ordinal).ToArray();
            Checkpoint? previous = null;
            string previousHash = "new";
            foreach (string path in paths)
            {
                Guard.Require(Path.GetFileName(path) == $"{(previous?.Sequence ?? 0) + 1:D6}.json", "journal-sequence");
                byte[] bytes = Manifest.ReadFile(this.directory, Path.GetFileName(path), 1024 * 1024);
                Checkpoint checkpoint = Manifest.Parse<Checkpoint>(bytes);
                Validate(checkpoint, previous, previousHash, release);
                Previous = previous;
                previous = checkpoint;
                previousHash = Manifest.Hash(bytes);
            }

            Guard.Require(approvedHead is null || approvedHead == previousHash, "journal-approval");
            Head = previous ?? new(0, "new", release.ManifestSha256,
                [.. ReleaseProfile.PackageIds(release.Manifest.Policy).Select(id =>
                    new PackageState(id, release.Originals[id].Sha256, "pending", false, ""))]);
            HeadSha256 = previousHash;
            // Reopening an approved recovery head grants observation only, even without the local marker.
            if (approvedHead is not null)
                recoveredUnknown = Head.Packages.SingleOrDefault(p => p.State == "unknown")?.Id;
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    public void Save(IEnumerable<PackageState> packages)
    {
        EnsureBound(release);
        var next = new Checkpoint(Head.Sequence + 1, HeadSha256, Head.ManifestSha256, [.. packages]);
        Validate(next, Head, HeadSha256, release);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(next, Manifest.JsonOptions);
        using (var output = new FileStream(Path.Combine(directory, $"{next.Sequence:D6}.json"),
            FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough))
        {
            output.Write(bytes);
            output.Flush(flushToDisk: true);
        }

        Previous = Head;
        Head = next;
        HeadSha256 = Manifest.Hash(bytes);
    }

    internal void EnsureBound(VerifiedRelease selected)
    {
        Guard.Require(lease.CanWrite && selected.ManifestSha256 == Head.ManifestSha256, "journal-binding");
        ReleaseAuthorization.ValidateFamily(selected);
    }

    public void Set(PackageState state)
    {
        Guard.Require(release.Originals.ContainsKey(state.Id), "journal-family");
        Save(Head.Packages.Select(p => p.Id == state.Id ? state : p));
    }

    public void MarkDispatchStarted(string id, string attempt)
    {
        EnsureBound(release);
        Guard.Require(recoveredUnknown != id, "recovery-dispatch-forbidden");
        Guard.Require(Head.Packages.Any(p => p.Id == id && p.State == "unknown" &&
            p.Attempt == attempt), "dispatch-attempt");
        using var marker = new FileStream(Path.Combine(directory, $"{id}.{attempt}.started"),
            FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1, FileOptions.WriteThrough);
        marker.WriteByte(1);
        marker.Flush(flushToDisk: true);
    }

    public void Dispose() => lease.Dispose();

    private static void Validate(Checkpoint checkpoint, Checkpoint? previous, string previousHash, VerifiedRelease release)
    {
        Guard.Require(checkpoint.Sequence == (previous?.Sequence ?? 0) + 1 &&
            checkpoint.PreviousSha256 == previousHash && checkpoint.ManifestSha256 == release.ManifestSha256, "journal-chain");
        Manifest.ExactSet(checkpoint.Packages.Select(p => p.Id), release.Originals.Keys, "journal-family");
        Guard.Require(checkpoint.Packages.Count(p => p.State == "unknown") <= 1, "journal-uncertainty");
        foreach (PackageState state in checkpoint.Packages)
        {
            Guard.Require(state.Sha256 == release.Originals[state.Id].Sha256 &&
                state.State is "pending" or "accepted" or "unknown" &&
                (!state.Available || state.State == "accepted") &&
                (state.State != "pending" || state.Attempt == "") &&
                (state.Attempt == "" ? state.State != "unknown" : ValidAttempt(state.Attempt)), "journal-state");
        }

        if (previous is not null)
        {
            ValidateTransition(previous.Packages, checkpoint.Packages);
        }
    }

    private static bool ValidAttempt(string attempt) =>
        attempt.Length <= 60 && attempt.Split('-') is [var run, var number] &&
        run.Length > 0 && run[0] != '0' && run.All(char.IsAsciiDigit) &&
        number.Length > 0 && number[0] != '0' && number.All(char.IsAsciiDigit);

    private static void ValidateTransition(ImmutableArray<PackageState> previous, ImmutableArray<PackageState> next)
    {
        Manifest.ExactSet(next.Select(p => p.Id), previous.Select(p => p.Id), "journal-transition-family");
        foreach (PackageState state in next)
        {
            PackageState before = previous.Single(p => p.Id == state.Id);
            Guard.Require(before.Sha256 == state.Sha256 &&
                (before.State == "pending" || state.State == before.State ||
                    (before.State == "unknown" && state.State == "accepted")) &&
                (before.State == "pending" || before.Attempt == state.Attempt) &&
                (!before.Available || state.Available), "journal-transition");
        }
    }
}
