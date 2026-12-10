using Azure;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault;

internal static class AzureOperationFailure
{
    internal static SecretStatus Status(Exception exception) => exception switch
    {
        ResponseBudgetExceededException or NativeCoordinateException or AzureReadEvidence.InvalidSecretTextException => SecretStatus.Invalid,
        RequestFailedException { InnerException: ResponseBudgetExceededException or NativeCoordinateException } => SecretStatus.Invalid,
        ArgumentException => SecretStatus.Invalid,
        _ => AzureFailureClassification.Status(exception)
    };

    internal static SecretStatus MutationFailure(MutationReceipt receipt, AzureMutationContext? context, Exception exception) =>
        receipt.Evidence == DispatchEvidence.PossiblyDispatched ? SecretStatus.Unknown :
        context?.DefinitiveStatus is { } observed ? AzureFailureClassification.Status(observed) :
        exception is ObjectDisposedException ? SecretStatus.Invalid : Status(exception);
}
