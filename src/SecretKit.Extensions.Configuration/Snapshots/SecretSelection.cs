using System.Text.Json.Serialization;
using SecretKit.Core;

namespace SecretKit.Extensions.Configuration;

/// <summary>Whether an explicit absence can be admitted into a generation.</summary>
public enum SecretPresencePolicy
{
    /// <summary>A successful valid read is required.</summary>
    Required,
    /// <summary>Explicit absence is admitted; other failures still reject the generation.</summary>
    Optional
}

/// <summary>Explicitly selects one consumer key, presence policy and reader authority.</summary>
public sealed class SecretSelection
{
    /// <summary>Binds a nonblank consumer key to the exact reader-owned reference, without reading it.</summary>
    /// <exception cref="ArgumentException">The key is blank or the reference has a different authority.</exception>
    public SecretSelection(string consumerKey, ISecretReader reader, SecretReference reference,
        SecretPresencePolicy presencePolicy = SecretPresencePolicy.Required)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(consumerKey);
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(reference);
        if (!Enum.IsDefined(presencePolicy))
            throw new ArgumentOutOfRangeException(paramName: nameof(presencePolicy), message: "Presence policy must be defined.");
        if (!reference.BelongsTo(reader.Authority))
            throw new ArgumentException("Reference does not belong to the selected reader.");
        ConsumerKey = consumerKey;
        Reader = reader;
        Reference = reference;
        PresencePolicy = presencePolicy;
    }

    /// <summary>The protected, case-sensitive key used to retrieve this selection from a generation.</summary>
    [JsonIgnore]
    public string ConsumerKey { get; }
    /// <summary>The borrowed reader; the loader never disposes it or selects another identity.</summary>
    [JsonIgnore]
    public ISecretReader Reader { get; }
    /// <summary>The exact reference that successful reader observations must preserve.</summary>
    [JsonIgnore]
    public SecretReference Reference { get; }
    /// <summary>The explicit presence policy; Required is the default.</summary>
    public SecretPresencePolicy PresencePolicy { get; }

    /// <summary>Returns a bounded description without selected keys or coordinates.</summary>
    public override string ToString() => "[SecretSelection]";
}

/// <summary>The local disposition of a collection or validation attempt, independent of activation.</summary>
public enum SecretCollectionState
{
    /// <summary>No attempt has been observed.</summary>
    NotAttempted,
    /// <summary>The attempt completed successfully.</summary>
    Succeeded,
    /// <summary>The attempt did not produce an accepted result.</summary>
    Failed,
    /// <summary>The caller canceled the attempt.</summary>
    Canceled
}

/// <summary>Material-free evidence for the last collection. Protected correlation is not retained.</summary>
public sealed class SecretCollectionAttempt
{
    internal SecretCollectionAttempt(DateTimeOffset started, DateTimeOffset completed,
        SecretCollectionState state, SecretError? error = null)
    {
        StartedAt = started;
        CompletedAt = completed;
        State = state;
        ErrorCode = error?.Code;
        RetryAfter = error?.RetryAfter;
        ResponseDetailLimitExceeded = error?.ResponseDetailLimitExceeded == true;
    }

    /// <summary>The injected-clock time immediately before this serialized collection.</summary>
    public DateTimeOffset StartedAt { get; }
    /// <summary>The injected-clock time when this attempt completed or was recorded as canceled.</summary>
    public DateTimeOffset CompletedAt { get; }
    /// <summary>The attempt disposition, independent of the currently published generation.</summary>
    public SecretCollectionState State { get; }
    /// <summary>The selected failure code; null for a successful or canceled attempt.</summary>
    public SecretErrorCode? ErrorCode { get; }
    /// <summary>The reader's optional retry advice, not an automatic retry or timer.</summary>
    public TimeSpan? RetryAfter { get; }
    /// <summary>Whether inspection of the selected rejection's optional detail exceeded its budget.</summary>
    public bool ResponseDetailLimitExceeded { get; }
    /// <summary>Returns only the attempt disposition, without keys or provider diagnostics.</summary>
    public override string ToString() => $"[SecretCollectionAttempt:{State}]";
}
