using System.Text.Json.Nodes;

namespace SecretKit.Infisical.Conformance.Tests;

// Compares observations from the source's commit journal and storage reader.
// Retain only the seed coordinate, never a second copy of the private profile.
internal sealed class SqlRetainedProfileWitness
{
    private (Guid Definition, long Sequence)? seed;

    internal bool Matches(SqlInputFence fence, string phase, Guid definition, long? committedSequence,
        JsonObject snapshot, JsonObject baseline)
    {
        if (!fence.OriginalAttemptSettled || !fence.ExcludesLateCommit || !fence.NoReplay || fence.DefinitionAbsent ||
            fence.DefinitionId != definition || definition == Guid.Empty || phase != fence.Arm.Attempt.Id ||
            snapshot["committedDefinitionId"] is not JsonValue id || !id.TryGetValue<Guid>(out var storedId) ||
            storedId != definition || snapshot["commitSequence"] is not JsonValue revision ||
            !revision.TryGetValue<long>(out var storedSequence) ||
            !JsonNode.DeepEquals(snapshot["committedInputs"], baseline))
            return false;

        var attempt = fence.Arm.Attempt;
        if (!fence.Applied)
            return attempt.Operation == "UpdateDefinitionAsync" && attempt.Variant == "inputs.omitted" &&
                attempt.DefinitionId == definition && committedSequence is null && fence.MatchedCommits == 0 &&
                seed is { } unchanged && unchanged.Definition == definition && unchanged.Sequence == storedSequence;

        if (fence.MatchedRequests != 1 || fence.MatchedCommits != 1 ||
            committedSequence is not long sequence || sequence <= fence.Arm.Cursor || storedSequence != sequence)
            return false;
        if (attempt.Operation == "CreateDefinitionAsync" && attempt.Variant == "seed" && seed is null)
        {
            seed = (definition, sequence);
            return true;
        }
        return attempt.Operation == "UpdateDefinitionAsync" && attempt.Variant == "inputs.omitted" &&
            attempt.DefinitionId == definition && seed is { } prior &&
            prior.Definition == definition && prior.Sequence < sequence;
    }
}
