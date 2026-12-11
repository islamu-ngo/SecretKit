using Azure;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal static class AzureOperationFailure
{
    internal static SecretError Error(Exception exception) => new(exception switch
    {
        ResponseBudgetExceededException or RequestFailedException { InnerException: ResponseBudgetExceededException } => SecretErrorCode.ResponseTooLarge,
        NativeCoordinateException or AzureReadEvidence.InvalidSecretTextException => SecretErrorCode.InvalidResponse,
        RequestFailedException { InnerException: NativeCoordinateException } => SecretErrorCode.InvalidResponse,
        ArgumentException => SecretErrorCode.Invalid,
        _ => AzureFailureClassification.Code(exception)
    });

    internal static SecretError MutationFailure(MutationReceipt receipt, AzureMutationContext? context, Exception exception) =>
        receipt.Evidence == DispatchEvidence.PossiblyDispatched ? new(SecretErrorCode.Unknown) :
        context?.DefinitiveStatus is { } observed ? new(AzureFailureClassification.Code(observed)) :
        exception is ObjectDisposedException ? new(SecretErrorCode.Invalid) : Error(exception);
}
