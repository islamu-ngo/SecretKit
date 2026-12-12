global using ProvisioningCheck = SecretKit.Core.SecretOutcome<SecretKit.AzureKeyVault.Management.NativeProvisioningState>;
using System.Text.Json.Serialization;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

// Material-free facts retained by an independent observer. Default/missing evidence is not success.
internal readonly record struct ObservedCall
{
    [JsonConstructor]
    public ObservedCall(bool isSuccess, SecretErrorCategory? failureCategory)
    {
        if (isSuccess != (failureCategory is null) || (failureCategory is { } category && !Enum.IsDefined(category)))
            throw new System.Text.Json.JsonException("Invalid observation.");
        IsSuccess = isSuccess;
        FailureCategory = failureCategory;
    }

    [JsonRequired] public bool IsSuccess { get; init; }
    [JsonRequired] public SecretErrorCategory? FailureCategory { get; init; }

    internal static ObservedCall Accepted => new(isSuccess: true, null);
    internal static ObservedCall Rejected(SecretErrorCategory category) => new(isSuccess: false, category);
    internal static ObservedCall From<T>(SecretOutcome<T> result) where T : notnull =>
        new(result.IsSuccess, result.Error?.Category);
}

internal static class ObserverEvidence
{
    internal static ObservedCall ToObservation<T>(this SecretOutcome<T> result) where T : notnull => ObservedCall.From(result);
    internal static ObservedCall ToObservation<T>(this SecretKit.AzureKeyVault.Management.ManagementInventory<T> result) where T : notnull =>
        new(result.IsSuccess, result.Error?.Category);
    internal static ObservedCall ToObservation(this SecretKit.AzureKeyVault.Management.AuditQueryResult result) =>
        new(result.IsSuccess, result.Error?.Category);
}
