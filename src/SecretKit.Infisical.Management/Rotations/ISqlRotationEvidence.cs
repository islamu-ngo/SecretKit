using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Rotations;

internal interface ISqlRotationEvidence : IWireResponse
{
    SqlRotationWire Body { get; }
}
