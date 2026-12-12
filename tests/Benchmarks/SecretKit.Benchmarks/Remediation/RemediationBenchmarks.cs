using System.Net;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Running;
using SecretKit.Core;
using SecretKit.Extensions.Configuration;
using SecretKit.Infisical;

namespace SecretKit.Benchmarks;

[InProcess, WarmupCount(2), IterationCount(3), IterationTime(400)]
[MemoryDiagnoser, OperationsPerSecond]
public class RemediationBenchmarks
{
    private const int WireLimit = 2 * 1024 * 1024;
    private Wire _wire = null!;
    private InfisicalConnection _connection = null!;
    private InfisicalSecretClient _client = null!;
    private InfisicalInventoryClient _inventory = null!;
    private InfisicalInventorySelection _selection = null!;
    private SecretReference _target = null!;
    private SecretMaterial _material = null!;
    private SecretSnapshotLoader _loader = null!;

    public static IEnumerable<int> Sizes => [1024, 100 * 1024, 1024 * 1024];

    [ParamsSource(nameof(Sizes))]
    public int Bytes { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        string payload = new('x', Bytes);
        _wire = new Wire(payload);
        _connection = new(new Uri("https://benchmark.invalid"), _wire, new InfisicalNetworkOptions
        {
            Transport = InfisicalTransportOptions.HostControlled(_wire),
            MaximumRequestBytes = WireLimit,
            MaximumResponseBytes = WireLimit
        });
        _client = new(_connection);
        _inventory = new(_connection);
        _selection = new(_connection.Authority, "project", "test", "/", maximumResponseBytes: WireLimit);
        _target = new(_connection.Authority, new InfisicalSecretAddress("project", "test", "/", "key"));
        _material = SecretMaterial.FromText(payload);
        _loader = new([new SecretSelection("key", _client, _target)]);
    }

    [GlobalCleanup]
    public async Task Cleanup()
    {
        _loader.Dispose();
        _material.Dispose();
        await _connection.DisposeAsync();
        _wire.Dispose();
    }

    [Benchmark]
    public async Task Read()
    {
        using SecretRead read = (await _client.ReadAsync(_target)).Value;
        Require(read.Material.GetUtf8ByteCount() == Bytes);
    }

    [Benchmark]
    public async Task Inventory()
    {
        InfisicalInventory inventory = (await _inventory.InspectNativeAsync(_selection)).Value;
        Require(inventory.IsComplete && inventory.Entries.Count == 1);
    }

    [Benchmark]
    public async Task Snapshot()
    {
        long generation = (await _loader.RefreshAsync()).Value;
        using SecretSnapshotHandle handle = _loader.Acquire();
        using SecretRead read = handle.Read("key");
        Require(handle.Generation == generation && read.Material.GetUtf8ByteCount() == Bytes);
    }

    [Benchmark]
    public async Task Mutation()
    {
        MutationReceipt receipt = _connection.CreateReceipt(_target);
        var result = await _client.UpdateValueAsync(_target, _material, receipt);
        Require(result.IsSuccess && receipt.Evidence == DispatchEvidence.Applied);
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Offline benchmark invariant failed.");
    }

    private sealed class Wire(string payload) : HttpMessageHandler, IInfisicalTokenSource
    {
        private readonly byte[] _read = JsonSerializer.SerializeToUtf8Bytes(new { secret = Row(payload, "") });
        private readonly byte[] _inventory = JsonSerializer.SerializeToUtf8Bytes(new { secrets = new[] { Row("", payload) } });
        private readonly byte[] _ack = """{"secret":{"secretKey":"key","workspace":"project","environment":"test","version":2}}"""u8.ToArray();

        private static object Row(string value, string comment) => new
        {
            id = "resource",
            _id = "resource",
            workspace = "project",
            environment = "test",
            secretPath = "/",
            type = "shared",
            secretKey = "key",
            version = 1,
            secretValue = value,
            secretValueHidden = false,
            secretComment = comment,
            createdAt = "2026-01-01T00:00:00Z",
            updatedAt = "2026-01-01T00:00:00Z"
        };

        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("fixture"))));
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            byte[] body = (request.Method.Method, request.RequestUri!.AbsolutePath) switch
            {
                ("GET", "/api/v4/secrets/key") => _read,
                ("GET", "/api/v4/secrets") => _inventory,
                ("PATCH", "/api/v4/secrets/key") when request.Content!.Headers.ContentLength > payload.Length => _ack,
                _ => throw new InvalidOperationException("Unexpected benchmark request.")
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) });
        }
    }

    public static async Task<int> Main()
    {
        // Force collection only in the separate probe, outside the timed benchmark.
        foreach (int bytes in Sizes)
        {
            var suite = new RemediationBenchmarks { Bytes = bytes };
            foreach (Func<Task> operation in new Func<Task>[] { suite.Read, suite.Inventory, suite.Snapshot, suite.Mutation })
            {
                suite.Setup();
                try
                {
                    await operation();
                    GC.Collect();
                    await operation();
                    GC.Collect();
                    GCGenerationInfo poh = GC.GetGCMemoryInfo(GCKind.FullBlocking).GenerationInfo[4];
                    Console.WriteLine($"POH {operation.Method.Name} payload={bytes} beforeGC={poh.SizeBeforeBytes} afterGC={poh.SizeAfterBytes}");
                }
                finally { await suite.Cleanup(); }
            }
        }
        var summary = BenchmarkRunner.Run<RemediationBenchmarks>(
            DefaultConfig.Instance.WithArtifactsPath(Path.GetFullPath("artifacts/benchmarks")));
        return summary.Reports.Length == 12 && summary.Reports.All(report => report.Success) ? 0 : 1;
    }
}
