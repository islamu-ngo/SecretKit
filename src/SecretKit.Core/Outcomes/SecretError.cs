using System.Text.Json.Serialization;

namespace SecretKit.Core;

/// <summary>Defines the stable identity of a secret operation failure.</summary>
public enum SecretErrorCode
{
    /// <summary>The selected resource was confirmed absent.</summary>
    Absent = 1,
    /// <summary>The operation was rate-limited.</summary>
    Throttled = 2,
    /// <summary>The operation deadline elapsed without an uncertain dispatch.</summary>
    DeadlineExceeded = 3,
    /// <summary>The deadline elapsed without establishing the effect of a possible dispatch.</summary>
    DispatchDeadlineExceeded = 4,
    /// <summary>The selected dependency was unavailable without finer evidence.</summary>
    Unavailable = 5,
    /// <summary>Access or material visibility was denied without finer evidence.</summary>
    Denied = 6,
    /// <summary>Input, scope or returned evidence violated the contract without finer evidence.</summary>
    Invalid = 7,
    /// <summary>The available evidence did not establish a safe result or effect.</summary>
    Unknown = 8,
    /// <summary>The operation conflicted with provider state.</summary>
    Conflict = 9,
    /// <summary>The requested operation could not complete because an effect is still pending.</summary>
    Pending = 10,
    /// <summary>The selected operation or variant is unsupported.</summary>
    Unsupported = 11,
    /// <summary>The required programmable contract is not established.</summary>
    ContractNotEstablished = 12,
    /// <summary>The current lifecycle requires explicit recovery.</summary>
    RecoveryRequired = 13,
    /// <summary>The relevant lifetime has ended.</summary>
    Expired = 14,
    /// <summary>The selected transport could not complete without an uncertain dispatch.</summary>
    TransportFailure = 15,
    /// <summary>A transport failure left the effect of a possible dispatch unknown.</summary>
    DispatchTransportFailure = 16,
    /// <summary>A successful response exceeded the admitted response budget.</summary>
    ResponseTooLarge = 17,
    /// <summary>A response exceeded its budget and did not establish a safe result or effect.</summary>
    UncertainResponseTooLarge = 18,
    /// <summary>Returned evidence violated the selected response contract.</summary>
    InvalidResponse = 19,
    /// <summary>Invalid returned evidence did not establish a safe result or effect.</summary>
    UncertainResponse = 20,
    /// <summary>The requested reference belongs to another authority.</summary>
    AuthorityMismatch = 21,
    /// <summary>The encoded request exceeded its admitted budget.</summary>
    RequestTooLarge = 22,
    /// <summary>The resource may be missing or concealed by access policy.</summary>
    NotFoundOrInaccessible = 23,
    /// <summary>The provider rejected validation or semantic constraints.</summary>
    ValidationFailed = 24,
    /// <summary>The provider rejected the selected authentication credential.</summary>
    AuthenticationRejected = 25,
    /// <summary>The provider reported insufficient permission for the operation.</summary>
    PermissionDenied = 26,
    /// <summary>No usable credential was available for the selected operation.</summary>
    CredentialUnavailable = 27,
    /// <summary>The selected credential's lifetime ended.</summary>
    CredentialExpired = 28,
    /// <summary>The selected collection exceeded an admitted input or material limit.</summary>
    CollectionLimitExceeded = 29,
    /// <summary>A collection limit prevented establishing a complete result.</summary>
    CollectionResultUnknown = 30,
    /// <summary>Local collection capacity was exhausted.</summary>
    CollectionCapacityUnavailable = 31,
    /// <summary>The requested contract is not supported.</summary>
    UnsupportedContract = 32,
    /// <summary>The required provider entitlement is unavailable.</summary>
    EntitlementUnavailable = 33
}

/// <summary>The broad classification of a secret operation failure.</summary>
public enum SecretErrorCategory
{
    /// <summary>The selected resource was confirmed absent.</summary>
    Absent = 1,
    /// <summary>Access or material visibility was denied.</summary>
    Denied = 2,
    /// <summary>The operation could not complete.</summary>
    Unavailable = 3,
    /// <summary>The operation did not satisfy its contract.</summary>
    Invalid = 4,
    /// <summary>The operation was rate-limited.</summary>
    Throttled = 5,
    /// <summary>The operation conflicted with provider state.</summary>
    Conflict = 6,
    /// <summary>The requested effect is not established as applied because a step is pending.</summary>
    Pending = 7,
    /// <summary>The available evidence does not establish a safe result or effect.</summary>
    Unknown = 8,
    /// <summary>The selected operation or variant is unsupported.</summary>
    Unsupported = 9,
    /// <summary>The required programmable contract is not established.</summary>
    ContractNotEstablished = 10,
    /// <summary>The required provider entitlement is unavailable.</summary>
    EntitlementUnavailable = 11,
    /// <summary>The current lifecycle requires explicit recovery.</summary>
    RecoveryRequired = 12,
    /// <summary>The relevant lifetime has ended.</summary>
    Expired = 13
}

/// <summary>Bounded failure evidence without provider payload or coordinates.</summary>
public sealed class SecretError
{
    /// <summary>Creates bounded failure evidence for a defined code.</summary>
    /// <param name="code">A defined failure code, which determines category and retryability.</param>
    /// <param name="retryAfter">Optional nonnegative advice for a retryable classification.</param>
    /// <param name="correlationId">Optional protected correlation evidence.</param>
    /// <exception cref="ArgumentOutOfRangeException">The code is not defined.</exception>
    /// <exception cref="ArgumentException">The timing is negative or the code does not admit advice.</exception>
    public SecretError(SecretErrorCode code, TimeSpan? retryAfter = null, SecretCorrelationId? correlationId = null)
    {
        Category = code switch
        {
            SecretErrorCode.Absent => SecretErrorCategory.Absent,
            SecretErrorCode.Throttled => SecretErrorCategory.Throttled,
            SecretErrorCode.Unavailable or SecretErrorCode.DeadlineExceeded or SecretErrorCode.TransportFailure or
                SecretErrorCode.CollectionCapacityUnavailable => SecretErrorCategory.Unavailable,
            SecretErrorCode.Unknown or SecretErrorCode.DispatchDeadlineExceeded or SecretErrorCode.DispatchTransportFailure or
                SecretErrorCode.UncertainResponseTooLarge or SecretErrorCode.UncertainResponse or
                SecretErrorCode.NotFoundOrInaccessible or SecretErrorCode.CollectionResultUnknown => SecretErrorCategory.Unknown,
            SecretErrorCode.Denied or SecretErrorCode.AuthenticationRejected or SecretErrorCode.PermissionDenied => SecretErrorCategory.Denied,
            SecretErrorCode.Invalid or SecretErrorCode.ResponseTooLarge or SecretErrorCode.InvalidResponse or
                SecretErrorCode.AuthorityMismatch or SecretErrorCode.RequestTooLarge or SecretErrorCode.ValidationFailed or
                SecretErrorCode.CredentialUnavailable or SecretErrorCode.CollectionLimitExceeded => SecretErrorCategory.Invalid,
            SecretErrorCode.Conflict => SecretErrorCategory.Conflict,
            SecretErrorCode.Pending => SecretErrorCategory.Pending,
            SecretErrorCode.Unsupported or SecretErrorCode.UnsupportedContract => SecretErrorCategory.Unsupported,
            SecretErrorCode.ContractNotEstablished => SecretErrorCategory.ContractNotEstablished,
            SecretErrorCode.EntitlementUnavailable => SecretErrorCategory.EntitlementUnavailable,
            SecretErrorCode.RecoveryRequired => SecretErrorCategory.RecoveryRequired,
            SecretErrorCode.Expired or SecretErrorCode.CredentialExpired => SecretErrorCategory.Expired,
            _ => throw new ArgumentOutOfRangeException(paramName: nameof(code), message: "A defined failure code is required.")
        };
        if (retryAfter is not null && (!IsRetryable || retryAfter < TimeSpan.Zero))
        {
            throw new ArgumentException("Retry advice requires a retryable classification and nonnegative timing.", nameof(retryAfter));
        }

        Code = code;
        RetryAfter = retryAfter;
        CorrelationId = correlationId;
    }

    private SecretError(SecretError rejection)
        : this(rejection.Code, rejection.RetryAfter, rejection.CorrelationId)
    {
        ResponseDetailLimitExceeded = true;
    }

    /// <summary>Gets the stable failure identity.</summary>
    public SecretErrorCode Code { get; }
    /// <summary>Gets the code's category.</summary>
    public SecretErrorCategory Category { get; }
    /// <summary>Gets the code's retry classification, not authorization to retry.</summary>
    public bool IsRetryable => Category is SecretErrorCategory.Throttled or SecretErrorCategory.Unavailable;
    /// <summary>Gets optional timing advice.</summary>
    public TimeSpan? RetryAfter { get; }
    /// <summary>Gets optional protected correlation evidence.</summary>
    [JsonIgnore]
    public SecretCorrelationId? CorrelationId { get; }

    /// <summary>Gets whether inspection of optional rejection detail exceeded its admitted response budget.</summary>
    public bool ResponseDetailLimitExceeded { get; }

    /// <summary>Returns the same rejection classification with proven overflow of optional rejection detail recorded.</summary>
    /// <remarks>Call only with observed overflow while inspecting a rejected response. This does not classify
    /// a successful response body, establish a mutation effect, or authorize retry.</remarks>
    /// <exception cref="InvalidOperationException">The code does not admit optional rejection detail.</exception>
    public SecretError WithResponseDetailLimitExceeded()
    {
        if (Code is not (SecretErrorCode.Invalid or SecretErrorCode.Denied or SecretErrorCode.NotFoundOrInaccessible or
            SecretErrorCode.Conflict or SecretErrorCode.Throttled or SecretErrorCode.Unavailable or SecretErrorCode.Unknown))
        {
            throw new InvalidOperationException("The error code does not admit optional rejection detail.");
        }

        return ResponseDetailLimitExceeded ? this : new SecretError(this);
    }

}
