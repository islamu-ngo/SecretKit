#!/usr/bin/env dotnet
#:property PublishAot=false
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

// Compare the descriptor with the original compiled public factory, not with
// the grant's C# expression or with an already migrated factory.
const string ns = "SecretKit.Infisical.Management.";
const string id = "10000000-0000-4000-8000-000000000001";
if (args.Length != 2)
    throw new ArgumentException("Supply the approved matrix and the archived pre-integration Management DLL.");
byte[] bytes = File.ReadAllBytes(args[0]);
if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != "648cefb57b258a15cc359e8ad28de0ae823b4d02e54d28d7d683a31405b4bfef")
    throw new InvalidDataException("Expected the archived pre-integration factory matrix.");
var original = Load(args[1]);
if (original.GetType(ns + "ManagementDescriptors") is not null)
    throw new ArgumentException("Expected a pre-integration factory assembly.");

using var matrix = JsonDocument.Parse(bytes);
int observed = 0;
int literal = 0;
var grants = new SortedDictionary<string, (string Grant, string Origin)>(StringComparer.Ordinal);
foreach (var member in matrix.RootElement.GetProperty("members").EnumerateArray())
{
    if (member.GetProperty("kind").GetString() != "factory") continue;
    var branch = member.GetProperty("branches")[0];
    string key = member.GetProperty("key").GetString()!;
    string expression = branch.GetProperty("grantOperation").GetString()!;
    if (Regex.IsMatch(expression, "^\"infisical\\.[A-Za-z0-9.]+\"\\z"))
    {
        grants.Add(key, (expression[1..^1], "reviewed-literal"));
        literal++;
        continue;
    }
    string qualified = key[..key.IndexOf('(')];
    string method = qualified[(qualified.LastIndexOf('.') + 1)..];
    string owner = qualified[ns.Length..qualified.LastIndexOf('.')];
    var factory = original.GetType(ns + owner, true)!.GetMethod(method)!;
    var owned = new List<IDisposable>();
    try
    {
        using var request = (IDisposable)factory.Invoke(null,
            factory.GetParameters().Select(Fixture).ToArray())!;
        string actual = (string)request.GetType().GetProperty("OperationId")!.GetValue(request)!;
        grants.Add(key, (actual, "compiled-request"));
        observed++;
    }
    catch (TargetInvocationException error)
    {
        throw new InvalidDataException($"Unable to invoke the baseline {owner}.{method} witness.", error.InnerException);
    }
    finally
    {
        foreach (var item in Enumerable.Reverse(owned)) item.Dispose();
    }

    object? Fixture(ParameterInfo parameter)
    {
        Type type = parameter.ParameterType;
        if (type == typeof(string))
            return parameter.Name switch
            {
                "secretPath" => "/",
                "role" when !parameter.HasDefaultValue => "member",
                _ => parameter.HasDefaultValue && parameter.Name != "name" ? parameter.DefaultValue : id
            };
        object? value = type.Name switch
        {
            "InfisicalRotationAddress" => Activator.CreateInstance(type, id, "fixture", "/",
                Enum.Parse(type.GetConstructors().Single().GetParameters()[3].ParameterType, owner switch
                {
                    "MsSqlSecretRotationOperations" => "MssqlCredentials",
                    "MySqlSecretRotationOperations" => "MysqlCredentials",
                    "PostgresSecretRotationOperations" => "PostgresCredentials",
                    _ => throw new InvalidDataException("Unrecognized SQL fixture owner.")
                }), id),
            "SqlSecretRotationMove" => Construct(type, ("destinationEnvironment", "destination"), ("destinationSecretPath", "/other")),
            "SqlSecretRotationUpdate" => Construct(type, ("name", "fixture")),
            "LegacyPrivilegeSelection" => Activator.CreateInstance(type, id, id, "project", id, id),
            "ProjectPrivilegeChange" => Privilege(type),
            "AliCloudAuthConfigurationInput" => Construct(type, ("allowedArns", "fixture")),
            "AzureAuthConfigurationInput" => Construct(type, ("tenantId", id), ("resource", "fixture")),
            "GcpAuthConfigurationInput" => Construct(type, ("type", Enum.Parse(original.GetType(ns + "GcpAuthConfigurationType")!, "Iam"))),
            "KubernetesAuthConfigurationInput" => Construct(type, ("allowedNames", "fixture"), ("allowedNamespaces", "fixture")),
            "LdapAuthConfigurationInput" => method.StartsWith("Attach", StringComparison.Ordinal)
                ? Static(type, "FromTemplate", id, null, null) : Static(type, "Patch", id, null, null, null, null, null),
            "OciAuthConfigurationInput" => Construct(type, ("tenancyOcid", "ocid1.tenancy.oc1..fixture")),
            "SpiffeAuthConfigurationInput" => Construct(type, ("trustDomain", "fixture.invalid"), ("allowedSpiffeIds", "spiffe://fixture.invalid/test"),
                ("allowedAudiences", "fixture"), ("trustBundleDistribution", Own(Static(original.GetType(ns + "SpiffeTrustBundleInput")!,
                    "HttpsWebBundle", "https://fixture.invalid/bundle", null, null)))),
            "TlsCertAuthConfigurationInput" => Construct(type, ("caCertificate", Own(typeof(SyntheticMaterial)
                .GetMethod(nameof(SyntheticMaterial.Create))!
                .MakeGenericMethod(type.GetConstructors().Single().GetParameters()[0].ParameterType)
                .Invoke(null, null)))),
            "JwtAuthConfigurationInput" => Construct(type, ("configurationType", Enum.Parse(original.GetType(ns + "JwtAuthConfigurationType")!, "Jwks")),
                ("jwksUrl", "https://fixture.invalid/jwks"), ("boundClaims", new Dictionary<string, string>())),
            "OidcAuthConfigurationInput" => Construct(type, ("boundClaims", new Dictionary<string, string>())),
            _ when parameter.HasDefaultValue => parameter.DefaultValue,
            _ => Construct(type)
        };
        return Own(value);
    }

    object? Own(object? value)
    {
        if (value is IDisposable resource) owned.Add(resource);
        return value;
    }

    object? Privilege(Type type)
    {
        Type permission = original.GetType(ns + "ProjectRolePermission")!;
        Array permissions = Array.CreateInstance(permission, 1);
        permissions.SetValue(Construct(permission, ("subject", Enum.Parse(original.GetType(ns + "ProjectRoleSubject")!, "Secrets")),
            ("action", Enum.Parse(original.GetType(ns + "ProjectRoleAction")!, "Read"))), 0);
        return Construct(type, ("permissions", permissions), ("lifetime", Static(original.GetType(ns + "PrivilegeLifetime")!, "Permanent")),
            ("slug", "fixture"));
    }
}
if (observed != 89 || literal != 145)
    throw new InvalidDataException($"Incomplete grant evidence: {observed} compiled and {literal} literal.");
Console.Write("factoryKey\tgrantOperationId\tprovenance\n");
foreach (var (key, (grant, origin)) in grants)
    Console.Write($"{key}\t{grant}\t{origin}\n");

static Assembly Load(string path)
{
    path = Path.GetFullPath(path);
    string directory = Path.GetDirectoryName(path)!;
    var context = new AssemblyLoadContext(path);
    context.Resolving += (c, name) =>
    {
        string dependency = Path.Combine(directory, name.Name + ".dll");
        return File.Exists(dependency) ? c.LoadFromAssemblyPath(dependency) : null;
    };
    return context.LoadFromAssemblyPath(path);
}

static object? Static(Type type, string name, params object?[] values) =>
    type.GetMethod(name, BindingFlags.Static | BindingFlags.Public)!.Invoke(null, values);

static object? Construct(Type type, params (string Name, object? Value)[] values)
{
    var constructor = type.GetConstructors().Single();
    var supplied = values.ToDictionary();
    return constructor.Invoke(constructor.GetParameters().Select(parameter =>
        supplied.TryGetValue(parameter.Name!, out var value) ? value : parameter.HasDefaultValue ? parameter.DefaultValue :
            throw new InvalidDataException($"No fixture for {type.Name}.{parameter.Name}.")).ToArray());
}

internal static class SyntheticMaterial
{
    private delegate T FromText<T>(ReadOnlySpan<char> value);

    public static T Create<T>() =>
        typeof(T).GetMethod("FromText")!.CreateDelegate<FromText<T>>()("synthetic-ca");
}
