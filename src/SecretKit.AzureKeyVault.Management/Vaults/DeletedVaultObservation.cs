using System.Text.Json.Serialization;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Native soft-deleted vault metadata without a recovery or purge guarantee.</summary>
/// <param name="scope">The deleted-vault coordinates.</param>
/// <param name="deletedOn">The reported deletion time, if present.</param>
/// <param name="scheduledPurgeOn">The reported scheduled purge time, if present.</param>
/// <param name="purgeProtected">The reported protection setting, if present.</param>
public sealed class DeletedVaultObservation(DeletedVaultScope scope, DateTimeOffset? deletedOn,
    DateTimeOffset? scheduledPurgeOn, bool? purgeProtected)
{
    /// <summary>Gets the protected deleted-vault scope.</summary>
    [JsonIgnore]
    public DeletedVaultScope Scope { get; } = scope;
    /// <summary>Gets the reported deletion time.</summary>
    public DateTimeOffset? DeletedOn { get; } = deletedOn;
    /// <summary>Gets the reported purge schedule, not a guarantee of disappearance.</summary>
    public DateTimeOffset? ScheduledPurgeOn { get; } = scheduledPurgeOn;
    /// <summary>Gets reported purge protection, or null when absent.</summary>
    public bool? PurgeProtected { get; } = purgeProtected;
    /// <summary>Returns a marker without deleted-vault coordinates.</summary>
    public override string ToString() => "[DeletedVaultObservation]";
}
