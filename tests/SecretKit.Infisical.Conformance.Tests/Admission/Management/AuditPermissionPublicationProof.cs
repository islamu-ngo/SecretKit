using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Conformance.Tests;

// A sealed page is not a publication fence. The publisher's contiguous census
// closes admitted producer work; independent storage must contain its entire image.
// The seed commit and ingress authenticate the parent, including SDK input bytes.
// Neither a timestamp match nor AuditEntry's deliberately absent metadata can do so.
internal sealed class AuditPermissionPublicationProof(AuditPermissionRoot root, AuditPermissionPlan plan)
{
    private AuditPermissionEvent[] published = [];
    private AuditPermissionState[] historical = [];
    private AuditPermissionIngress[] ingress = [];
    private AuditPermissionSeedCommit[] produced = [];
    private AuditPermissionCredential[] credentials = [];
    internal void CheckPolicyWrites(AuditPermissionPacket packet, IReadOnlyList<AuditPermissionWriteAttempt> writes,
        AuditPermissionPolicy[] before, string? settledHistory, string? membershipBeforeActivation)
    {
        var admissions = packet.Ingress.Payload.Content.Where(r => r.Phase is "original" or "activation").ToList();
        var policies = packet.Policy.Payload.Content;
        var remaining = policies.Commits.ToList();
        var expected = before.ToDictionary(p => p.Resource);
        var ids = new AuditPermissionIssued([], packet.Storage.Payload.Content.Bindings);
        var original = new List<AuditPermissionCommit>();
        string revision = before.SingleOrDefault()?.Revision ?? "policy-1";
        foreach (var a in writes)
        {
            var matches = admissions.Where(a.Matches).ToArray();
            var commits = remaining.Where(c => matches.Any(r => r.Request == c.Request)).ToArray();
            AuditPermissionContract.Require(a.AccountsFor(matches, commits.Length), "effect-mismatch");
            bool first = a.Phase == "original", copy = !first && AuditPermissionContract.Template(root.Operation);
            if (!first && commits.Length == 0)
                AuditPermissionContract.Require(membershipBeforeActivation == AuditPermissionContract.Hash(packet.Membership.Payload.Content) &&
                    ids.Id(copy ? AuditPermissionPlan.CopyProject : AuditPermissionPlan.Assignment).Length == 0, "effect-mismatch");
            if (matches.Length == 0) continue;
            var entry = matches[0];
            AuditPermissionContract.Require(entry.At >= root.From && entry.At < root.Until &&
                packet.Issuer.Payload.Content.History.Count(c => c.Principal == entry.Actor && c.Kind == entry.Kind &&
                    c.Organization == entry.Organization && c.Hash == entry.CredentialHash) == 1, "effect-mismatch");
            admissions.Remove(entry);
            if (commits.Length == 0) continue;
            var commit = commits[0];
            string key = copy ? AuditPermissionPlan.CopiedRole : plan.PolicyKey;
            AuditPermissionContract.Require(commit.Policy.Resource == ids.Id(key) && commit.PreviousRevision == revision &&
                (first ? commit.Policy.Revision != revision : commit.Policy.Revision == revision), "effect-mismatch");
            string? created = first ? AuditPermissionContract.Create(root.Operation) ? plan.PolicyKey : null :
                copy ? AuditPermissionPlan.CopyProject : root.ScopeProfile == AuditPermissionScope.Project ? AuditPermissionPlan.Assignment : null;
            if (created is not null)
                AuditPermissionContract.Require(ids.Bindings.Any(b => b.Intent == created && b.Request == entry.Request), "effect-mismatch");
            if (!first)
                AuditPermissionContract.Require(packet.Membership.Payload.Content.Any(j => j.Membership == ids.Id(plan.ActorMembership(0, copy)) &&
                    j.Assigned && j.RoleId == commit.Policy.Resource && j.Principal == commit.Policy.Actor), "effect-mismatch");
            expected[commit.Policy.Resource] = commit.Policy;
            revision = commit.Policy.Revision;
            if (first) original.Add(commit);
            remaining.Remove(commit);
        }
        AuditPermissionContract.Require(admissions.Count == 0 && remaining.Count == 0 &&
            (settledHistory is null || settledHistory == AuditPermissionContract.Hash(original.ToArray())) &&
            (writes.Count == 0 || AuditPermissionContract.Hash(expected.Values.OrderBy(p => p.Resource)) ==
                AuditPermissionContract.Hash(policies.Inventory.OrderBy(p => p.Resource))), "effect-mismatch");
    }

    internal void CheckAttempts(AuditPermissionPacket packet, IReadOnlyList<AuditPermissionSeedAttempt> attempts)
    {
        var admissions = packet.Ingress.Payload.Content.Where(r => r.Phase == "seed").ToArray();
        var commits = packet.Storage.Payload.Content.Seeds;
        AuditPermissionContract.Require(admissions.Select(r => r.Request).Distinct().Count() == admissions.Length &&
            commits.Select(c => c.Seed).Distinct().Count() == commits.Length, "effect-mismatch");
        var requests = admissions.ToDictionary(r => r.Request);
        foreach (var a in attempts)
        {
            var matches = requests.Values.Where(r => a.Matches(r) && r.BodyHash == a.Input).Take(2).ToArray();
            var commit = commits.SingleOrDefault(c => c.Seed == a.Seed.Key);
            // After a lost reply absence alone cannot distinguish censorship from non-arrival.
            // Release requires independently attributable ingress for a dispatched seed.
            AuditPermissionContract.Require(a.AccountsFor(matches, commit is null ? 0 : 1) &&
                (matches.Length == 0 || matches[0].Authorized == (commit is not null)) &&
                (commit is null || commit.Request == matches[0].Request) &&
                (a.AcknowledgedId is null || a.AcknowledgedId == commit?.Target), "effect-mismatch");
            if (matches.Length == 1)
            {
                var match = matches[0];
                AuditPermissionContract.Require(match.At >= root.From && match.At < root.Until &&
                    packet.Issuer.Payload.Content.History.Count(c => c.Principal == match.Actor && c.Kind == match.Kind &&
                        c.Organization == match.Organization && c.Hash == match.CredentialHash) == 1);
                requests.Remove(match.Request);
            }
        }
        AuditPermissionContract.Require(requests.Count == 0, "effect-mismatch");
    }
    internal void Check(AuditPermissionPacket packet, bool fenced)
    {
        var p = packet.Publisher.Payload.Content; var s = packet.Storage.Payload.Content;
        var requests = packet.Ingress.Payload.Content; var issuedCredentials = packet.Issuer.Payload.Content.History;
        AuditPermissionContract.Require(issuedCredentials.Length >= credentials.Length && issuedCredentials.Take(credentials.Length).SequenceEqual(credentials) &&
            issuedCredentials.Select(c => c.Id).Distinct().Count() == issuedCredentials.Length &&
            packet.Issuer.Payload.Content.Credentials.All(issuedCredentials.Contains));
        AuditPermissionContract.Require(requests.Length >= ingress.Length && requests.Take(ingress.Length).SequenceEqual(ingress) &&
            requests.Select(r => r.Request).Distinct().Count() == requests.Length &&
            s.Seeds.Length >= produced.Length && s.Seeds.Take(produced.Length).SequenceEqual(produced) &&
            s.Seeds.Select(c => c.Seed).Distinct().Count() == s.Seeds.Length && s.Seeds.Select(c => c.Request).Distinct().Count() == s.Seeds.Length &&
            p.Events.Length >= published.Length && p.Events.Take(published.Length).SequenceEqual(published) &&
            s.Inventory.Length >= historical.Length && s.Inventory.Take(historical.Length).SequenceEqual(historical));
        AuditPermissionContract.Require(requests.All(r => issuedCredentials.Any(c => c.Principal == r.Actor && c.Kind == r.Kind &&
            c.Organization == r.Organization && c.Hash == r.CredentialHash)));
        // Even root-only recovery must account for every admitted successful seed.
        // A publisher and storage snapshot cannot jointly hide an ingress request.
        AuditPermissionContract.Require(requests.Count(r => r.Phase == "seed" && r.Authorized) == s.Seeds.Length &&
            requests.Where(r => r.Phase == "seed" && r.Authorized).All(r => s.Seeds.Any(c => c.Request == r.Request)) &&
            s.Bindings.Count(b => b.Kind == "seed-role") == s.Seeds.Length);
        var issued = new AuditPermissionIssued([], s.Bindings);
        foreach (var commit in s.Seeds)
        {
            var seed = plan.Seeds.SingleOrDefault(v => v.Key == commit.Seed);
            AuditPermissionContract.Require(seed is not null);
            using var expected = AuditPermissionClient.SeedRequest(root, issued, seed!);
            var request = requests.SingleOrDefault(r => r.Request == commit.Request);
            var binding = s.Bindings.SingleOrDefault(b => b.Intent == seed!.Target);
            AuditPermissionContract.Require(request is not null && binding is not null && binding.Request == commit.Request &&
                binding.CanonicalId == commit.Target && request.Phase == "seed" && request.Actor == root.Authorities.Setup &&
                request.Kind == MemberPermissionActorKind.Machine && request.Organization == root.Organization && request.Authorized &&
                request.Method == "POST" && request.Path == AuditPermissionClient.SeedPath(root, issued, seed!) &&
                request.IntentHash == expected.Target.SecondaryId && request.BodyHash == expected.Target.SecondaryId &&
                commit.InputHash == expected.Target.SecondaryId && commit.Organization == issued.Id(seed!.Organization) &&
                commit.Project == issued.Id(seed.Project) && request.At >= root.From && request.At < root.Until);
        }
        AuditPermissionContract.Require(p.Events.Select(e => e.Event).Distinct().Count() == p.Events.Length &&
            p.Events.Select(e => e.Seed).Distinct().Count() == p.Events.Length && p.Events.Select(e => e.ParentRequest).Distinct().Count() == p.Events.Length &&
            p.Events.Select(e => e.Ordinal).SequenceEqual(Enumerable.Range(1, p.Events.Length).Select(i => (long)i)) &&
            p.Watermark == p.Events.Length && p.Count == p.Events.Length && p.CensusHash == AuditPermissionContract.Hash(p.Events) &&
            s.Inventory.Select(r => r.Id).Distinct().Count() == s.Inventory.Length && s.Inventory.Select(r => r.Publication).Distinct().Count() == s.Inventory.Length &&
            s.CensusHash == AuditPermissionContract.Hash(s.Inventory) && s.Inventory.Length == p.Events.Length);
        foreach (var e in p.Events)
        {
            var commit = s.Seeds.SingleOrDefault(c => c.Seed == e.Seed);
            var request = requests.SingleOrDefault(r => r.Request == e.ParentRequest);
            var seed = plan.Seeds.SingleOrDefault(v => v.Key == e.Seed);
            // Ingress identifies the credential by this tuple, not by an issuance ID.
            // The publisher's ID cannot disambiguate two matching issuer records.
            var candidates = issuedCredentials.Where(c => c.Principal == e.Actor && c.Kind == e.Kind &&
                c.Organization == e.Organization && c.Hash == e.CredentialHash).Take(2).ToArray();
            AuditPermissionContract.Require(commit is not null && request is not null && seed is not null &&
                e.ParentRequest == commit.Request && e.ProducerCommitHash == AuditPermissionContract.Hash(commit) &&
                e.Actor == request.Actor && e.Kind == request.Kind && e.CredentialHash == request.CredentialHash &&
                candidates.Length == 1 && candidates[0].Id == e.CredentialId &&
                e.Organization == commit.Organization && e.Project == commit.Project && e.Target == commit.Target &&
                e.InputHash == commit.InputHash && e.At == request.At && e.At >= root.From && e.At < root.Until &&
                e.EventClass == AuditEventClass.Management && e.EventType == plan.EventType);
            var binding = s.Bindings.SingleOrDefault(b => b.Intent == seed!.Audit);
            var row = s.Inventory.SingleOrDefault(r => r.Publication == e.Event);
            AuditPermissionContract.Require(binding is not null && row is not null && binding.Request == e.Event && binding.CanonicalId == row.Id &&
                row == new AuditPermissionState(binding.CanonicalId, e.Event, e.ParentRequest, AuditPermissionContract.Hash(e), e.Organization, e.Project,
                    e.Actor, e.Kind, e.CredentialHash, e.EventType, e.EventClass, e.At, e.InputHash, e.Target, root.RetainUntil));
        }
        if (fenced)
            AuditPermissionContract.Require(p.ProducerFence && p.PublicationFence && p.PendingProducers == 0 && p.PendingPublications == 0 &&
                packet.Owner.Payload.Content.ProducerFence && packet.Owner.Payload.Content.PublicationFence &&
                p.Events.Length == s.Seeds.Length && s.Bindings.Count(b => b.Kind == "audit-row") == s.Inventory.Length);
        credentials = issuedCredentials.ToArray(); ingress = requests.ToArray(); produced = s.Seeds.ToArray(); published = p.Events.ToArray(); historical = s.Inventory.ToArray();
    }
}
