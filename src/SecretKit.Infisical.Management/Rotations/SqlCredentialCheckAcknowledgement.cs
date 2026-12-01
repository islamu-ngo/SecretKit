using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native 204 credential-check acknowledgement only; no material or convergence result.</summary>
public sealed class SqlCredentialCheckAcknowledgement
{
    internal SqlCredentialCheckAcknowledgement() { }
    /// <summary>Returns a marker without claiming database convergence or credential material.</summary>
    public override string ToString() => "[SqlCredentialCheckAcknowledgement]";
}
