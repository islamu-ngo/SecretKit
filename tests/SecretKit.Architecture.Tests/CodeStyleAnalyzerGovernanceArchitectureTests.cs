using System.Reflection;

namespace SecretKit.Architecture.Tests;

public sealed class CodeStyleAnalyzerGovernanceArchitectureTests
{
    [Test]
    [Arguments("tests/SecretKit.Core.Tests", true)]
    [Arguments("tests/SecretKit.Infisical.Conformance.Tests", true)]
    [Arguments("tests/SecretKit.AzureKeyVault.Conformance.Tests", true)]
    [Arguments("tests/fixtures/SecretKit.PackageConsumer", false)]
    [Arguments("tests/fixtures/SecretKit.InfisicalConsumer", false)]
    public async Task EvaluatedTestHostsLoadOnlyTheCompilerAnalyzer(string directory, bool expected)
    {
        string project = $"{directory}/{Path.GetFileName(directory)}.csproj";
        using var evaluation = await ProjectEvaluation.Items(project, item: "ProjectReference");
        var tools = evaluation.RootElement.GetProperty("Items").GetProperty("ProjectReference").EnumerateArray()
            .Where(item => item.GetProperty("Filename").GetString()!.StartsWith("SecretKit.CodeStyle.", StringComparison.Ordinal))
            .ToArray();
        await Assert.That(tools.Length).IsEqualTo(expected ? 1 : 0);
        if (!expected) return;
        var analyzer = tools.Single();
        await Assert.That(analyzer.GetProperty("Filename").GetString()).IsEqualTo("SecretKit.CodeStyle.Analyzers");
        await Assert.That(analyzer.GetProperty("OutputItemType").GetString()).IsEqualTo("Analyzer");
        await Assert.That(analyzer.GetProperty("ReferenceOutputAssembly").GetString()).IsEqualTo("false");
        await Assert.That(analyzer.GetProperty("PrivateAssets").GetString()).IsEqualTo("all");
    }

    [Test]
    public async Task ShippedAssembliesStayIndependentOfCompilerAndWorkspaceTooling()
    {
        var violations = Packages().SelectMany(assembly => assembly.GetReferencedAssemblies()
            .Where(reference => reference.Name!.StartsWith("Microsoft.CodeAnalysis", StringComparison.Ordinal)
                || reference.Name.StartsWith("SecretKit.CodeStyle.", StringComparison.Ordinal))
            .Select(reference => $"{assembly.GetName().Name} -> {reference.Name}"));
        await Assert.That(string.Join(Environment.NewLine, violations)).IsEqualTo("");
    }

    [Test]
    public async Task PublicConcreteClassesAreSealedAndSdkCancellationIsOptionalAndLast()
    {
        var failures = new List<string>();
        foreach (Type type in Packages().SelectMany(assembly => assembly.GetExportedTypes()))
        {
            if (type.IsClass && !type.IsAbstract && !type.IsSealed)
                failures.Add(type.FullName!);

            foreach (MethodInfo method in type.GetMethods(BindingFlags.DeclaredOnly | BindingFlags.Public
                         | BindingFlags.Instance | BindingFlags.Static))
            {
                var parameters = method.GetParameters();
                foreach (ParameterInfo token in parameters.Where(p => p.ParameterType == typeof(CancellationToken)))
                {
                    // IHostedService requires a token for startup and shutdown.
                    if (type == typeof(Extensions.Hosting.Infisical.InfisicalAuthenticationMaintenance)
                        && method.Name is "StartAsync" or "StopAsync")
                        continue;
                    if (token.Position != parameters.Length - 1 || !token.HasDefaultValue)
                        failures.Add($"{type.FullName}.{method.Name}");
                }
            }
        }
        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    private static IEnumerable<Assembly> Packages()
    {
        string source = Path.GetFullPath(path: "../../../../../src", basePath: AppContext.BaseDirectory);
        foreach (string project in Directory.EnumerateDirectories(source)
                     .SelectMany(directory => Directory.EnumerateFiles(path: directory, searchPattern: "*.csproj")))
        {
            string path = Path.Combine(AppContext.BaseDirectory, Path.GetFileNameWithoutExtension(project) + ".dll");
            yield return System.Reflection.Assembly.LoadFrom(path);
        }
    }
}
