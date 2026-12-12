namespace SecretKit.Infisical.Conformance.Tests;

// Eight fixture writer keys simulate distinct trust roles. They are NOT evidence
// of independently administered native processes or deployment authority.
internal sealed partial class InfisicalAuditPermissionFixture
{
    private AuditPermissionSigned<T> Sign<T>(AuditPermissionStep step, AuditPermissionJournal journal, T content) => writers[journal].Sign(root!, step, content);
    private AuditPermissionJoin[] Joins()
    {
        if (closed) return [];
        var joins = actors.Select((actor, i) => new AuditPermissionJoin(actor.Principal,
            Kind: actor.Kind == MemberPermissionActorKind.User ? "user" : "machine", actor.Organization,
            Project: root!.ScopeProfile == AuditPermissionScope.Project ? Id(AuditPermissionPlan.Project) : "", Membership: Id(plan!.ActorMembership(i)),
            i == 0 && (!AuditPermissionContract.Create(root.Operation) || assigned && !copied), RoleId: i == 0 && (!AuditPermissionContract.Create(root.Operation) || assigned && !copied) ? Id(plan.PolicyKey) : "",
            RoleSlug: i == 0 && (!AuditPermissionContract.Create(root.Operation) || assigned && !copied) ? Fault == "wrong-role-binding" ? "foreign-role" : plan.Slug : "no-access", Active: true, "accepted")).ToList();
        if (copied) joins.Add(new(actors[0].Principal, Kind: "user", Organization, Project: Id(AuditPermissionPlan.CopyProject), Membership: Id(plan!.ActorMembership(0, copy: true)),
            Assigned: true, RoleId: Id(AuditPermissionPlan.CopiedRole), RoleSlug: Fault == "wrong-role-binding" ? "foreign-role" : plan.Slug, Active: true, "accepted"));
        return joins.ToArray();
    }
    private AuditPermissionPacket Packet(AuditPermissionStep step)
    {
        bool open = step == AuditPermissionStep.Open, published = step == AuditPermissionStep.PublishedBefore;
        var issue = issuanceBindings.ToArray(); var storage = storageBindings.ToArray();
        if (open && issue.Length > 1)
        {
            switch (Fault)
            {
                case "binding-substitution": storage[0] = storage[0] with { CanonicalId = Guid.NewGuid().ToString() }; break;
                case "binding-duplicate": issue[1] = issue[1] with { CanonicalId = issue[0].CanonicalId }; storage = issue.ToArray(); break;
                case "binding-work": issue[0] = issue[0] with { Work = "foreign-work" }; storage = issue.ToArray(); break;
                case "binding-input": issue[0] = issue[0] with { InputHash = "foreign-input" }; storage = issue.ToArray(); break;
                case "binding-scope": issue[0] = issue[0] with { Scope = "foreign-scope" }; storage = issue.ToArray(); break;
                case "binding-borrowed": issue[0] = issue[0] with { CanonicalId = borrowedObjects.Keys.First() }; storage = issue.ToArray(); break;
                case "binding-missing": issue = issue.Skip(1).ToArray(); break;
            }
        }
        var credentialRows = credentials.ToArray(); var joins = Joins(); var inventory = states.ToArray();
        if (published && Fault == "ambiguous-seed-issuance" &&
            !credentialHistory.Any(c => c.Id == "second-setup-issuance"))
        {
            var setup = credentialHistory.Single(c => c.Principal == Authorities.Setup);
            credentialHistory.Add(setup with { Id = "second-setup-issuance" });
        }
        var history = credentialHistory.ToArray(); var events = publications.ToArray(); var requests = ingress.ToArray();
        var seeds = seedCommits.ToArray();
        var remaining = resources.Values.ToArray();
        if (published && Fault is ("omitted-recovery-seed" or "restored-recovery-seed") ||
            step == AuditPermissionStep.Recover && Fault is ("omitted-recovery-seed" or "undecodable-omitted-seed"))
        {
            // Consistently omit the last original from all eight writers' views, not from
            // the actual stores. Internal joins, counts, contiguous ordinals and seals agree.
            var omitted = seeds[^1];
            var seed = plan!.Seeds.Single(s => s.Key == omitted.Seed);
            issue = issue.Where(b => b.Intent != seed.Target && b.Intent != seed.Audit).ToArray();
            storage = storage.Where(b => b.Intent != seed.Target && b.Intent != seed.Audit).ToArray();
            remaining = remaining.Where(r => r.Intent != seed.Target).ToArray();
            requests = requests.Where(r => r.Request != omitted.Request).ToArray();
            seeds = seeds[..^1]; events = events[..^1]; inventory = inventory[..^1];
        }
        var access = decisions.ToArray();
        if (step == AuditPermissionStep.Recover && Fault == "unobserved-close-access")
            access = [.. access, access[^1] with { Request = Id("unobserved-close-access") }];
        if (step == AuditPermissionStep.Recover && Fault == "unobserved-close-ingress")
        {
            var read = requests.Last(row => row.Phase == "read");
            requests = [.. requests, read with { Request = Id("unobserved-close-ingress") }];
        }
        if (step == AuditPermissionStep.Arm && Fault == "omit-prior-access")
            access = access.Skip(1).ToArray();
        if (step == AuditPermissionStep.ObserveAfter && Fault == "rewrite-prior-access")
            access[0] = access[0] with { Allowed = !access[0].Allowed };
        if (step == AuditPermissionStep.ObserveAfter && Fault == "reject-new-access")
        {
            int firstNew = Array.FindIndex(access, row => row.Revision == revision);
            access[firstNew] = access[firstNew] with { Allowed = !access[firstNew].Allowed };
        }
        if (open && Fault == "actor-kind") { credentialRows[0] = credentialRows[0] with { Kind = MemberPermissionActorKind.User }; history[0] = credentialRows[0]; }
        if (open && Fault == "credential-wrong-actor") { credentialRows[^1] = credentialRows[^1] with { Principal = Authorities.Observer }; history[^1] = credentialRows[^1]; }
        if (open && Fault == "membership-wrong-member") joins[0] = joins[0] with { Principal = Authorities.Observer };
        if (published && events.Length > 0)
        {
            switch (Fault)
            {
                case "causal-gap": events = events.SkipLast(1).ToArray(); inventory = inventory.SkipLast(1).ToArray(); break;
                case "producer-censorship": seeds = seeds.SkipLast(1).ToArray(); events = events.SkipLast(1).ToArray(); inventory = inventory.SkipLast(1).ToArray(); break;
                case "omitted-row": inventory = inventory.SkipLast(1).ToArray(); break;
                case "duplicate-row": inventory[1] = inventory[0]; break;
                case "fabricated-row": inventory[0] = inventory[0] with { Id = Guid.NewGuid().ToString() }; break;
                case "wrong-parent": events[0] = events[0] with { ParentRequest = events[1].ParentRequest }; break;
                case "wrong-input": events[0] = events[0] with { InputHash = "foreign-input" }; break;
                case "wrong-event-actor": events[0] = events[0] with { Actor = Authorities.Runtime }; break;
                case "wrong-event-kind": events[0] = events[0] with { Kind = MemberPermissionActorKind.User }; break;
                case "wrong-event-credential": events[0] = events[0] with { CredentialId = "foreign-credential" }; break;
                case "wrong-event-scope": events[0] = events[0] with { Project = Id(AuditPermissionPlan.OtherProject) }; break;
                case "wrong-event-type": events[0] = events[0] with { EventType = "view-audit-logs" }; break;
                case "wrong-event-class": events[0] = events[0] with { EventClass = SecretKit.Infisical.Management.AuditEventClass.DataAccess }; break;
                case "late-event": events[0] = events[0] with { At = root!.Until.AddSeconds(1) }; break;
                case "duplicate-event": events[1] = events[0]; break;
                case "canonical-parent": inventory[0] = inventory[0] with { ParentRequest = "foreign-request" }; break;
                case "canonical-binding": inventory[0] = inventory[0] with { Publication = "foreign-event" }; break;
            }
        }
        var allPolicies = new[] { policy, copiedPolicy }.OfType<AuditPermissionPolicy>().OrderBy(p => p.Resource).ToArray();
        var committed = commits.ToArray();
        if (step is AuditPermissionStep.Recover or AuditPermissionStep.Release &&
            Fault == "lost-activation-restored-membership")
            joins[1] = joins[1] with { Assigned = true, RoleId = Id(plan!.PolicyKey), RoleSlug = plan.Slug };
        bool omitOriginal = step == AuditPermissionStep.Settle && Fault.StartsWith("refused-original-", StringComparison.Ordinal) ||
            step == AuditPermissionStep.Recover && Fault.EndsWith("original-omitted", StringComparison.Ordinal);
        bool omitActivation = step == AuditPermissionStep.SeedAfter && Fault.StartsWith("refused-activation-", StringComparison.Ordinal) ||
            step == AuditPermissionStep.Recover && Fault.EndsWith("activation-omitted", StringComparison.Ordinal);
        if (omitOriginal || omitActivation)
        {
            string phase = omitOriginal ? "original" : "activation";
            var omitted = requests.Single(r => r.Phase == phase);
            requests = requests.Where(r => r.Request != omitted.Request).ToArray();
            committed = committed.Where(c => c.Request != omitted.Request).ToArray();
        }
        if (step == AuditPermissionStep.Settle && Fault == "wrong-policy-target" && committed.Length == 1)
        { committed[0] = committed[0] with { Policy = committed[0].Policy with { Resource = Guid.NewGuid().ToString() } }; allPolicies = [committed[0].Policy]; }
        var intents = plan!.Intents.ToArray();
        if (open && Fault == "intent-mutation") intents[0] = intents[0] with { Input = "changed" };
        var packet = new AuditPermissionPacket(
            Sign(step, AuditPermissionJournal.Ownership, new AuditPermissionOwner(intents, remaining, Borrowed(), CollisionChecked: true, Exclusive: true,
                IssuerFence: settled || closed, IngressFence: settled || closed, producerFence, publicationFence, Pending: open && Fault == "pending-issuer" ? 1 : 0,
                Registrations: closed ? 0 : 1, open ? actors : [], closing ? AuditPermissionContract.Hash(inventory) : "", root!.RetainUntil)),
            Sign(step, AuditPermissionJournal.Ingress, requests),
            Sign(step, AuditPermissionJournal.Policy, new AuditPermissionPolicies(allPolicies, committed)),
            Sign(step, AuditPermissionJournal.Storage, new AuditPermissionStorage(storage, inventory, seeds, AuditPermissionContract.Hash(inventory))),
            Sign(step, AuditPermissionJournal.Issuer, new AuditPermissionIssuance(issue, Credentials: credentialRows, history)),
            Sign(step, AuditPermissionJournal.Membership, joins), Sign(step, AuditPermissionJournal.Access, access),
            Sign(step, AuditPermissionJournal.Publisher, new AuditPermissionPublication(events, producerFence, PublicationFence: publicationFence && !(published && Fault == "unsealed-publication"),
                PendingProducers: 0, PendingPublications: outbox.Count + (published && Fault == "pending-publication" ? 1 : 0), events.Length, events.Length, AuditPermissionContract.Hash(events))), []);
        var seals = new List<AuditPermissionSigned<MemberPermissionSeal>>();
        Add(AuditPermissionJournal.Ownership, packet.Owner.Payload); Add(AuditPermissionJournal.Ingress, packet.Ingress.Payload);
        Add(AuditPermissionJournal.Policy, packet.Policy.Payload); Add(AuditPermissionJournal.Storage, packet.Storage.Payload);
        Add(AuditPermissionJournal.Issuer, packet.Issuer.Payload); Add(AuditPermissionJournal.Membership, packet.Membership.Payload);
        Add(AuditPermissionJournal.Access, packet.Access.Payload); Add(AuditPermissionJournal.Publisher, packet.Publisher.Payload);
        return packet with { Seals = open && Fault == "missing-seal" ? seals.Skip(1).ToArray() : seals.ToArray() };
        void Add<T>(AuditPermissionJournal journal, T payload) => seals.Add(Sign(step, journal,
            new MemberPermissionSeal(AuditPermissionContract.Hash(payload), !(open && Fault == "nonterminal"), Pending: 0, Count: 1)));
    }
}
