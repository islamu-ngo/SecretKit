#!/usr/bin/env dotnet
#:property PublishAot=false
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;

const BindingFlags properties = BindingFlags.Static | BindingFlags.Instance | BindingFlags.NonPublic;
const string prefix = "SecretKit.Infisical.Management.";
const string expectedDigest = "40d84bd6bc8e83a09007f575751f09f0ef070113066bcf4272275139cc22f803";
if (args.Length != 1)
    throw new ArgumentException("Supply the built Management assembly.");
string assemblyPath = Path.GetFullPath(args[0]);
string directory = Path.GetDirectoryName(assemblyPath)!;
AssemblyLoadContext.Default.Resolving += (context, name) =>
{
    string dependency = Path.Combine(directory, name.Name + ".dll");
    return File.Exists(dependency) ? context.LoadFromAssemblyPath(dependency) : null;
};
Assembly assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(assemblyPath);
Type registry = assembly.GetType(prefix + "ManagementDescriptors", throwOnError: true)!;
if (assembly.GetExportedTypes().Any(t => t.Name.StartsWith("ManagementDescriptor", StringComparison.Ordinal)))
    throw new InvalidDataException("A generated descriptor escaped the internal surface.");
Type descriptorType = assembly.GetType(prefix + "ManagementDescriptor`2", throwOnError: true)!;
if (descriptorType.GetMethods(properties | BindingFlags.Public).Any(method => method.Name == "CreateReader"))
    throw new InvalidDataException("The compiled descriptor must not construct configured readers.");

var descriptors = registry.GetNestedTypes(BindingFlags.NonPublic).SelectMany(owner =>
    owner.GetProperties(BindingFlags.Static | BindingFlags.NonPublic).Select(property => (owner, property)))
    .ToDictionary(entry => prefix + entry.owner.Name + "." + entry.property.Name, StringComparer.Ordinal);
Type requestType = assembly.GetType(prefix + "ManagementRequest`1", throwOnError: true)!;
var pairs = new SortedDictionary<string, string>(StringComparer.Ordinal);
var migrations = ApprovedSignatureChanges();
foreach (MethodInfo method in assembly.GetExportedTypes().SelectMany(type =>
    type.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly)))
{
    if (!method.ReturnType.IsGenericType || method.ReturnType.GetGenericTypeDefinition() != requestType)
        continue;
    string name = method.DeclaringType!.FullName + "." + method.Name;
    string key = name + "(" + string.Join(",", method.GetParameters()
        .Select(parameter => ClrName(parameter.ParameterType))) + ")";
    if (!descriptors.Remove(name, out var entry))
        throw new InvalidDataException($"Missing or duplicate descriptor: {key}.");
    object descriptor = entry.property.GetValue(null) ?? throw new InvalidDataException($"Missing compiled descriptor: {key}.");
    if (descriptor.GetType().GetProperty("GrantOperationId", properties)?.GetValue(descriptor) is not string grant ||
        string.IsNullOrEmpty(grant) || grant.Any(c => c is '\t' or '\r' or '\n') || key.Any(c => c is '\t' or '\r' or '\n'))
        throw new InvalidDataException($"Invalid compiled key or grant: {key}.");
    string capturedKey = migrations.Remove(key, out string? historical) ? historical : key;
    if (!pairs.TryAdd(capturedKey, grant))
        throw new InvalidDataException($"Duplicate compiled factory key: {key}.");
}
if (migrations.Count != 0)
    throw new InvalidDataException($"Missing approved factory signatures: {string.Join(", ", migrations.Keys)}.");
if (pairs.Count != 234 || descriptors.Count != 0)
    throw new InvalidDataException($"Incomplete compiled grant coverage: {pairs.Count} distinct factory keys; " +
        $"{descriptors.Count} unmatched descriptors ({string.Join(", ", descriptors.Keys.Order(StringComparer.Ordinal))}).");

string canonical = string.Concat(pairs.Select(pair => $"{pair.Key}\t{pair.Value}\n"));
string actualDigest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
if (actualDigest != expectedDigest)
{
    Console.Error.WriteLine($"Independent grant digest mismatch for {pairs.Count} compiled factory pairs: " +
        $"expected {expectedDigest}, actual {actualDigest}.");
    return 1;
}
Console.WriteLine($"Verified {pairs.Count} compiled factory grants against independent digest {actualDigest}.");
return 0;

// Only these five exact replacements may use historical capture keys. Each must occur once.
static Dictionary<string, string> ApprovedSignatureChanges()
{
    const string create = prefix + "ProjectOperations.CreateProject(System.String,";
    const string update = prefix + "ProjectOperations.UpdateProject(System.String,System.String,";
    const string flag = "System.Nullable<System.Boolean>";
    const string limit = "System.Nullable<System.Int32>";
    var changes = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        { create + prefix + "ProjectCreation)", create + "System.String,System.String,System.String,System.Boolean,System.Boolean,System.String,System.String)" },
        { update + prefix + "ProjectUpdate)", update + $"System.String,System.String,System.String,{flag},{limit},{flag},{flag},{flag},{limit},{flag},System.Collections.Generic.IReadOnlyList<System.String>)" }
    };
    foreach (string dialect in new[] { "MsSql", "MySql", "Postgres" })
    {
        string delete = prefix + dialect + "SecretRotationOperations.Delete(System.String,SecretKit.Infisical.InfisicalRotationAddress,";
        changes.Add(delete + prefix + "SqlRotationDeletion)", delete + $"{flag},{flag})");
    }
    return changes;
}

static string ClrName(Type type)
{
    if (type.IsArray) return ClrName(type.GetElementType()!) + "[]";
    if (!type.IsGenericType) return type.FullName!;
    return type.GetGenericTypeDefinition().FullName!.Split('`')[0] + "<" +
        string.Join(",", type.GetGenericArguments().Select(ClrName)) + ">";
}
