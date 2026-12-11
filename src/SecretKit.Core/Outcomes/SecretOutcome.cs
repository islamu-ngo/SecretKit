using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;

namespace SecretKit.Core;

/// <summary>A bounded outcome with no provider payload, exception or implicit successful value.</summary>
/// <typeparam name="T">The non-null successful result type.</typeparam>
/// <remarks>The outcome does not dispose its value. Callers retain responsibility for any owned result.</remarks>
public sealed class SecretOutcome<T> where T : notnull
{
    private readonly T? _value;

    private SecretOutcome(T? value, SecretError? error)
    {
        _value = value;
        Error = error;
    }

    /// <summary>Gets the closed failure evidence, or null on success.</summary>
    public SecretError? Error { get; }

    /// <summary>Gets whether this outcome contains a successful value.</summary>
    [MemberNotNullWhen(false, nameof(Error))]
    public bool IsSuccess => Error is null;

    /// <summary>Gets the successful value without copying it or transferring it to a new owner.</summary>
    /// <exception cref="InvalidOperationException">This is a non-success outcome.</exception>
    [JsonIgnore]
    public T Value => IsSuccess ? _value! : throw new InvalidOperationException("Outcome has no successful value.");

    /// <summary>Projects the successful value without copying or disposing it.</summary>
    public bool TryGetValue([MaybeNullWhen(false)] out T value)
    {
        value = _value!;
        return IsSuccess;
    }

    /// <summary>Gets the existing value or throws a bounded exception retaining the same closed error.</summary>
    public T GetValueOrThrow() => Error is { } error ? throw new SecretUnavailableException(error) : _value!;

    /// <summary>Preserves the same closed error while changing the successful value type.</summary>
    /// <exception cref="InvalidOperationException">This outcome is successful.</exception>
    public SecretOutcome<TResult> ConvertFailure<TResult>() where TResult : notnull =>
        Error is { } error ? SecretOutcome<TResult>.Failure(error) :
            throw new InvalidOperationException("A successful outcome cannot be converted as a failure.");

    /// <summary>Projects the existing value or the same closed error through the selected callback.</summary>
    public TResult Match<TResult>(Func<T, TResult> onSuccess, Func<SecretError, TResult> onFailure)
    {
        ArgumentNullException.ThrowIfNull(onSuccess);
        ArgumentNullException.ThrowIfNull(onFailure);
        return Error is { } error ? onFailure(error) : onSuccess(_value!);
    }

    /// <summary>Wraps a non-null successful result without copying it.</summary>
    public static SecretOutcome<T> Success(T value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(value, null);
    }

    /// <summary>Creates a failure retaining the supplied closed error.</summary>
    public static SecretOutcome<T> Failure(SecretError error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new(default, error);
    }

    /// <summary>Returns the outcome category without formatting successful material or correlation.</summary>
    public override string ToString() => $"[SecretOutcome:{Error?.Category.ToString() ?? "Success"}]";
}
