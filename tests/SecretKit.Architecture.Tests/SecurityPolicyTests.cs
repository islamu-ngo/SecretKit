using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace SecretKit.Architecture.Tests;

public sealed class SecurityPolicyTests
{
    private static readonly string Root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
    private static readonly HashSet<string> Bans = ReadBans();

    [Test]
    public async Task ShippedAssembliesUseOnlyReviewedSecurityPrimitives()
    {
        List<string> failures = [];
        foreach (string project in Directory.EnumerateDirectories(Path.Combine(Root, "src"))
            .SelectMany(directory => Directory.EnumerateFiles(path: directory, searchPattern: "*.csproj")))
        {
            string package = Path.GetFileNameWithoutExtension(project);
            using PEReader image = CompiledAssembly.Open(package);
            failures.AddRange(Violations(image.GetMetadataReader()).Select(symbol => $"{package}: {symbol}"));
        }

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    [Test]
    [Arguments("System.Runtime.Serialization.Formatters.Binary", "BinaryFormatter")]
    [Arguments("System.Security.Permissions", "SecurityPermission")]
    [Arguments("System.Runtime.Remoting.Channels", "IChannel")]
    [Arguments("System.Security.Cryptography", "HMACSHA256")]
    public async Task LegacyAndUnreviewedCryptoTypesAreRejected(string ns, string name)
    {
        await Assert.That(ForbiddenType(ns, name)).IsTrue();
    }

    [Test]
    public async Task CompiledGuardRejectsAliasesGenericActivationAndComButAllowsOrdinaryCoordinateEquality()
    {
        SyntaxTree source = CSharpSyntaxTree.ParseText("""
            using Factory = System.Activator;
            using Weak = System.Random;
            class Fixture
            {
                static object Probe(System.Guid id, string left, string right)
                {
                    if (left == right) return Factory.CreateInstance<Weak>();
                    return System.Type.GetTypeFromCLSID(id);
                }
            }
            """);
        var compilation = CSharpCompilation.Create("PolicyProbe", [source],
            [MetadataReference.CreateFromFile(typeof(object).Assembly.Location)],
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var stream = new MemoryStream();
        var result = compilation.Emit(stream);
        await Assert.That(result.Success).IsTrue().Because(string.Join(Environment.NewLine, result.Diagnostics));
        stream.Position = 0;
        using var image = new PEReader(stream);
        await Assert.That(string.Join('\n', Violations(image.GetMetadataReader()).Order(StringComparer.Ordinal)))
            .IsEqualTo("M:System.Activator.CreateInstance\nM:System.Type.GetTypeFromCLSID\nT:System.Random");
    }

    private static IEnumerable<string> Violations(MetadataReader reader)
    {
        foreach (TypeReferenceHandle handle in reader.TypeReferences)
        {
            TypeReference type = reader.GetTypeReference(handle);
            string ns = reader.GetString(type.Namespace);
            string name = reader.GetString(type.Name);
            if (ForbiddenType(ns, name)) yield return $"T:{ns}.{name}";
        }

        foreach (MemberReferenceHandle handle in reader.MemberReferences)
        {
            MemberReference member = reader.GetMemberReference(handle);
            if (member.Parent.Kind != HandleKind.TypeReference) continue;
            TypeReference owner = reader.GetTypeReference((TypeReferenceHandle)member.Parent);
            string ns = reader.GetString(owner.Namespace);
            string method = $"{reader.GetString(owner.Name)}.{reader.GetString(member.Name)}";
            string symbol = $"M:{ns}.{method}";
            if (Bans.Contains(symbol) || !ReviewedCryptoCall(ns, method)) yield return symbol;
        }
    }

    private static bool ForbiddenType(string ns, string name)
    {
        // New credential verification, key generation or encryption needs an explicit ownership review.
        if (ns == "System.Security.Cryptography.X509Certificates")
            return name is not ("X509Certificate" or "X509Certificate2" or "X509Certificate2Collection" or
                "X509ChainPolicy" or "X509ChainTrustMode" or "X509RevocationMode" or "X509ContentType" or
                "X509CertificateLoader");
        if (ns.StartsWith("System.Security.Cryptography.", StringComparison.Ordinal)) return true;
        if (ns == "System.Security.Cryptography" &&
            name is not ("CryptographicOperations" or "IncrementalHash" or "HashAlgorithmName" or "SHA256"))
            return true;
        if (Bans.Contains($"T:{ns}.{name}")) return true;
        while (ns.Length > 0)
        {
            if (Bans.Contains("N:" + ns)) return true;
            int separator = ns.LastIndexOf('.');
            if (separator < 0) break;
            ns = ns[..separator];
        }
        return false;
    }

    private static bool ReviewedCryptoCall(string ns, string method) => ns switch
    {
        "System.Security.Cryptography" => method is
            "CryptographicOperations.ZeroMemory" or "SHA256.HashData" or "HashAlgorithmName.get_SHA256" or
            "IncrementalHash.CreateHash" or "IncrementalHash.AppendData" or "IncrementalHash.GetHashAndReset",
        // Infisical's optional private trust roots use the platform certificate loader and chain policy.
        "System.Security.Cryptography.X509Certificates" => method is
            "X509Certificate.Export" or "X509Certificate.Dispose" or "X509CertificateLoader.LoadCertificate" or
            "X509ChainPolicy..ctor" or "X509ChainPolicy.set_TrustMode" or "X509ChainPolicy.set_RevocationMode" or
            "X509ChainPolicy.get_CustomTrustStore" or "X509Certificate2Collection.AddRange",
        _ => true,
    };

    private static HashSet<string> ReadBans()
    {
        HashSet<string> result = new(StringComparer.Ordinal);
        foreach (string line in File.ReadLines(Path.Combine(Root, "BannedSymbols.txt")))
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            string[] parts = line.Split(';', 2, StringSplitOptions.TrimEntries);
            if (parts.Length != 2 || parts[0] is not ['N' or 'T' or 'M', ':', _, ..] ||
                parts[1].Length == 0 || !result.Add(parts[0]))
                throw new InvalidDataException($"Malformed or duplicate security policy: {line}");
        }
        return result;
    }
}
