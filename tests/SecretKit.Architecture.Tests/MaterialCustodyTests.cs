using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace SecretKit.Architecture.Tests;

public sealed class MaterialCustodyTests
{
    [Test]
    public async Task CompiledMaterialPinsTransferredStorageAndClearsOwnedAndBorrowedBuffers()
    {
        // Prefetch the whole image, not just metadata: the witness reads method bodies.
        using var image = new PEReader(File.OpenRead(Path.Combine(AppContext.BaseDirectory, "SecretKit.Core.dll")),
            PEStreamOptions.PrefetchEntireImage);
        await Assert.That(string.Join(", ", new Custody(image).Violations())).IsEqualTo("");
    }

    [Test]
    [Arguments("intact", "")]
    [Arguments("rebound-array", "constructor: bind owned field to input array")]
    [Arguments("addressed-array", "constructor: bind owned field to input array")]
    [Arguments("unpinned", "FromText: pinned ownership transfer")]
    [Arguments("skip", "Dispose: clear owned field before detaching")]
    [Arguments("wrong-buffer", "Dispose: clear owned field before detaching")]
    [Arguments("wrong-snapshot", "UseUtf8: clear callback span in finally")]
    public async Task CompiledCustodyDistinguishesRealOperandsAndBypassedClears(string variant, string expected)
    {
        using PEReader image = SyntheticImage(variant);
        await Assert.That(string.Join(", ", new Custody(image).Violations())).IsEqualTo(expected);
    }

    private static PEReader SyntheticImage(string variant)
    {
        // Only compiled, never loaded or executed. All buffers are synthetic.
        string pinned = variant == "unpinned" ? "false" : "true";
        string constructorRebind = variant switch
        {
            "rebound-array" => "if (value.Length != 0) value = (byte[])value.Clone();",
            "addressed-array" => "CloneInto(ref value);",
            _ => ""
        };
        string ownedClear = variant switch
        {
            "skip" => "if (buffer.Length > 1) CryptographicOperations.ZeroMemory(buffer);",
            "wrong-buffer" => "CryptographicOperations.ZeroMemory(new byte[buffer.Length]);",
            _ => "CryptographicOperations.ZeroMemory(buffer);"
        };
        string byteClear = variant == "wrong-snapshot" ? "default" : "snapshot";
        var source = CSharpSyntaxTree.ParseText($$"""
            using System;
            using System.Threading;
            using System.Runtime.InteropServices;
            using System.Security.Cryptography;
            namespace SecretKit.Core;
            sealed class SecretMaterial
            {
                private readonly Lock gate = new();
                private byte[]? buffer;
                private SecretMaterial(byte[] value)
                {
                    {{constructorRebind}}
                    buffer = value;
                }
                private static void CloneInto(ref byte[] value) => value = (byte[])value.Clone();
                public static SecretMaterial FromText(int count) => new(GC.AllocateArray<byte>(count, {{pinned}}));
                public static SecretMaterial FromUtf8(int count) => new(GC.AllocateArray<byte>(count, true));
                public SecretMaterial Copy() => new(GC.AllocateArray<byte>(buffer!.Length, true));
                public void Dispose()
                {
                    lock (gate)
                    {
                        if (buffer is null) return;
                        {{ownedClear}}
                        buffer = null;
                    }
                }
                public delegate TResult Callback<T, TState, TResult>(ReadOnlySpan<T> span, TState state);
                public TResult Use<TState, TResult>(TState state, Callback<char, TState, TResult> callback)
                {
                    Span<char> snapshot = stackalloc char[32];
                    try { return callback(snapshot, state); }
                    finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(snapshot)); }
                }
                public TResult UseUtf8<TState, TResult>(TState state, Callback<byte, TState, TResult> callback)
                {
                    Span<byte> snapshot = stackalloc byte[32];
                    try { return callback(snapshot, state); }
                    finally { CryptographicOperations.ZeroMemory({{byteClear}}); }
                }
            }
            """);
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
            .Select(path => MetadataReference.CreateFromFile(path));
        var compilation = CSharpCompilation.Create("MaterialCustodyProbe", [source], references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, optimizationLevel: OptimizationLevel.Release,
                nullableContextOptions: NullableContextOptions.Enable));
        var stream = new MemoryStream();
        var result = compilation.Emit(stream);
        if (!result.Success)
        {
            stream.Dispose();
            throw new InvalidOperationException(string.Join(Environment.NewLine, result.Diagnostics));
        }
        stream.Position = 0;
        return new PEReader(stream, PEStreamOptions.PrefetchEntireImage);
    }

    // Narrow Release IL witness, not a general verifier. Unknown custody lowerings require review.
    private sealed class Custody(PEReader image)
    {
        private readonly MetadataReader metadata = image.GetMetadataReader();

        internal IEnumerable<string> Violations()
        {
            var type = metadata.TypeDefinitions.Select(metadata.GetTypeDefinition).Single(t =>
                metadata.GetString(t.Namespace) == "SecretKit.Core" && metadata.GetString(t.Name) == "SecretMaterial");
            var ctor = type.GetMethods().Single(h => metadata.GetString(metadata.GetMethodDefinition(h).Name) == ".ctor");
            var constructor = Read(Body(ctor));
            if (constructor.Length < 4 || constructor[^4].Op != "ldarg.0" || constructor[^3].Op != "ldarg.1" ||
                constructor[^2].Op != "stfld" || constructor[^1].Op != "ret" ||
                constructor[..^4].Any(i => i.Operand == 1 &&
                    i.Op is "starg" or "starg.s" or "ldarga" or "ldarga.s"))
            {
                yield return "constructor: bind owned field to input array";
                yield break;
            }

            foreach (string factory in new[] { "FromText", "FromUtf8", "Copy" })
                if (!TransfersPinned(Read(Method(factory)), MetadataTokens.GetToken(ctor)))
                    yield return $"{factory}: pinned ownership transfer";

            if (!ClearsOwned(Read(Method("Dispose")), constructor[^2].Operand))
                yield return "Dispose: clear owned field before detaching";
            foreach (string method in new[] { "Use", "UseUtf8" })
                if (!ClearsSnapshot(Method(method, 2), method == "Use"))
                    yield return $"{method}: clear callback span in finally";

            MethodBodyBlock Method(string name, int arity = 0) => Body(type.GetMethods()
                .Single(h => metadata.GetString(metadata.GetMethodDefinition(h).Name) == name &&
                    metadata.GetMethodDefinition(h).GetGenericParameters().Count == arity));
        }

        private MethodBodyBlock Body(MethodDefinitionHandle handle) =>
            image.GetMethodBody(metadata.GetMethodDefinition(handle).RelativeVirtualAddress);

        private bool TransfersPinned(Instruction[] il, int ctor)
        {
            int transfer = Array.FindIndex(il, i => i.Is("newobj", ctor));
            int allocate = Array.FindIndex(il, IsByteAllocation);
            if (allocate < 1 || transfer <= allocate || il[allocate - 1].Op != "ldc.i4.1" ||
                il.Count(i => i.Op == "ret") != 1 || il.Count(i => i.Is("newobj", ctor)) != 1) return false;
            if (il[..allocate].Any(i => i.Jump && i.Operand >= il[allocate].Offset &&
                i.Operand <= il[transfer].Offset)) return false;
            if (transfer == allocate + 1) return il[transfer + 1].Op == "ret";
            int local = il[allocate + 1].Local("stloc");
            if (local < 0 || il[transfer - 1].Local("ldloc") != local ||
                il[(allocate + 2)..transfer].Any(i => i.Local("stloc") == local ||
                    i.Local("ldloca") == local || i.Branch)) return false;
            // Return the newly constructed owner even though the source local is nulled
            // before the failure-cleanup finally observes it.
            var tail = il[(transfer + 1)..];
            if (tail.Length < 6) return false;
            int returned = tail[^2].Local("ldloc");
            return returned >= 0 && tail[0].Op == "ldnull" &&
                tail[1].Local("stloc") == local && tail[2].Local("stloc") == returned &&
                tail[3].Op is "leave" or "leave.s" && tail[3].Operand == tail[^2].Offset &&
                tail[4..^2].All(i => i.Local("stloc") != returned && i.Local("ldloca") != returned) &&
                tail[^1].Op == "ret";
        }

        private bool IsByteAllocation(Instruction i)
        {
            if (i.Op != "call" || MetadataTokens.EntityHandle(i.Operand).Kind != HandleKind.MethodSpecification)
                return false;
            var method = metadata.GetMethodSpecification((MethodSpecificationHandle)MetadataTokens.EntityHandle(i.Operand));
            return Calls(new("call", MetadataTokens.GetToken(method.Method), 0), "AllocateArray", "System.GC") &&
                metadata.GetBlobBytes(method.Signature).AsSpan().SequenceEqual(new byte[] { 0x0a, 1, 0x05 }); // <byte>
        }

        private bool ClearsOwned(Instruction[] il, int field)
        {
            int read = Array.FindIndex(il, i => i.Is("ldfld", field));
            if (read < 1 || read + 10 >= il.Length || il[..(read - 1)].Any(i => i.Branch) ||
                il.Count(i => i.Is("stfld", field)) != 1 || il.Count(i => i.Op == "ret") != 1) return false;
            var live = il[(read + 1)..];
            return il[read - 1].Op == "ldarg.0" && live[0].Op is "brtrue" or "brtrue.s" &&
                live[0].Operand == live[2].Offset && live[1].Op is "leave" or "leave.s" &&
                live[1].Operand == il[^1].Offset &&
                live[2].Op == "ldarg.0" && live[3].Is("ldfld", field) && Calls(live[4], "op_Implicit") &&
                Zero(live[5]) && live[6].Op == "ldarg.0" && live[7].Op == "ldnull" &&
                live[8].Is("stfld", field) && il[^1].Op == "ret";
        }

        private bool ClearsSnapshot(MethodBodyBlock body, bool chars)
        {
            var il = Read(body);
            int invoke = Array.FindIndex(il, i => Calls(i, "Invoke"));
            if (invoke < 4 || il.Count(i => Calls(i, "Invoke")) != 1 || il[invoke - 4].Op != "ldarg.2" ||
                !Calls(il[invoke - 2], "op_Implicit") || il[invoke - 1].Op != "ldarg.1") return false;
            int snapshot = il[invoke - 3].Local("ldloc");
            if (snapshot < 0 || invoke + 2 >= il.Length || il[invoke + 2].Op is not ("leave" or "leave.s"))
                return false;
            return body.ExceptionRegions.Any(region =>
            {
                if (region.Kind != ExceptionRegionKind.Finally || il[invoke - 4].Offset < region.TryOffset ||
                    il[invoke + 2].Offset != region.TryOffset + region.TryLength -
                        (il[invoke + 2].Op == "leave.s" ? 2 : 5) ||
                    il[invoke + 2].Operand < region.HandlerOffset + region.HandlerLength) return false;
                var handler = il.Where(i => i.Offset >= region.HandlerOffset &&
                    i.Offset < region.HandlerOffset + region.HandlerLength).ToArray();
                return handler.Length == (chars ? 4 : 3) && handler[0].Local("ldloc") == snapshot &&
                    (!chars || Calls(handler[1], "AsBytes", "System.Runtime.InteropServices.MemoryMarshal")) &&
                    Zero(handler[^2]) && handler[^1].Op == "endfinally";
            });
        }

        private bool Zero(Instruction i) => Calls(i, "ZeroMemory", "System.Security.Cryptography.CryptographicOperations");

        private bool Calls(Instruction i, string name, string? owner = null)
        {
            if (i.Op is not ("call" or "callvirt")) return false;
            var target = MetadataTokens.EntityHandle(i.Operand);
            if (target.Kind == HandleKind.MethodSpecification)
                target = metadata.GetMethodSpecification((MethodSpecificationHandle)target).Method;
            if (target.Kind != HandleKind.MemberReference) return false;
            var member = metadata.GetMemberReference((MemberReferenceHandle)target);
            if (metadata.GetString(member.Name) != name) return false;
            if (owner is null) return member.Parent.Kind == HandleKind.TypeSpecification;
            if (member.Parent.Kind != HandleKind.TypeReference) return false;
            var type = metadata.GetTypeReference((TypeReferenceHandle)member.Parent);
            return metadata.GetString(type.Namespace) + "." + metadata.GetString(type.Name) == owner;
        }
    }

    private readonly record struct Instruction(string Op, int Operand, int Offset)
    {
        internal bool Is(string op, int operand) => Op == op && Operand == operand;
        internal bool Jump => Op.StartsWith("b", StringComparison.Ordinal) || Op.StartsWith("leave", StringComparison.Ordinal);
        internal bool Branch => Jump || Op is "switch" or "ret" or "throw" or "rethrow";
        internal int Local(string op) => Op == op || Op == op + ".s" ? Operand :
            Op.Length == op.Length + 2 && Op.StartsWith(op + ".", StringComparison.Ordinal) && char.IsAsciiDigit(Op[^1])
                ? Op[^1] - '0' : -1;
    }

    private static readonly Dictionary<ushort, OpCode> Opcodes = typeof(OpCodes).GetFields()
        .Where(f => f.FieldType == typeof(OpCode)).Select(f => (OpCode)f.GetValue(null)!)
        .ToDictionary(op => unchecked((ushort)op.Value));

    private static Instruction[] Read(MethodBodyBlock body)
    {
        var il = body.GetILReader();
        List<Instruction> result = [];
        while (il.RemainingBytes > 0)
        {
            int offset = il.Offset;
            ushort opcode = il.ReadByte();
            if (opcode == 0xfe) opcode = (ushort)(0xfe00 | il.ReadByte());
            var op = Opcodes[opcode];
            int argument = op.OperandType switch
            {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget => il.ReadSByte() + il.Offset,
                OperandType.InlineBrTarget => il.ReadInt32() + il.Offset,
                OperandType.ShortInlineI or OperandType.ShortInlineVar => il.ReadByte(),
                OperandType.InlineVar => il.ReadUInt16(),
                OperandType.InlineSwitch => Skip(checked(il.ReadInt32() * 4)),
                OperandType.InlineI8 or OperandType.InlineR => Skip(8),
                _ => il.ReadInt32()
            };
            result.Add(new(op.Name!, argument, offset));
        }
        return [.. result];

        int Skip(int bytes) { il.Offset += bytes; return 0; }
    }
}
