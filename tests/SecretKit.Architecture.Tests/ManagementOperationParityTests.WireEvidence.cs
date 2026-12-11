using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace SecretKit.Architecture.Tests;

public sealed partial class ManagementOperationParityTests
{
    // Follow local call and delegate targets from each public factory to the
    // generated request builders. No factory invocation or private reflection.
    private sealed class CompiledWireEvidence : IDisposable
    {
        private readonly PEReader _image;
        private readonly MetadataReader _metadata;
        private readonly TypeDefinitionHandle _builders;
        private readonly Dictionary<MethodDefinitionHandle, MethodDefinitionHandle[]> _calls = [];

        private static readonly Dictionary<ushort, OperandType> Operands = typeof(OpCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Select(field => (OpCode)field.GetValue(null)!)
            .ToDictionary(op => unchecked((ushort)op.Value), op => op.OperandType);

        internal CompiledWireEvidence(string assembly)
        {
            _image = new(File.OpenRead(assembly), PEStreamOptions.PrefetchEntireImage);
            _metadata = _image.GetMetadataReader();
            _builders = _metadata.TypeDefinitions.Single(handle =>
            {
                var type = _metadata.GetTypeDefinition(handle);
                return _metadata.StringComparer.Equals(type.Namespace, "SecretKit.Infisical.Wire") &&
                    _metadata.StringComparer.Equals(type.Name, "ManagementWire");
            });
        }

        internal string[] Builders(MethodInfo factory) => Reachable(factory, (owner, name) =>
            owner == _builders ? name : null);

        internal string[] RepeatKeys(MethodInfo factory)
        {
            TypeDefinitionHandle group = _metadata.TypeDefinitions.Single(handle =>
                _metadata.StringComparer.Equals(_metadata.GetTypeDefinition(handle).Name,
                    factory.DeclaringType!.Name) && IsDescriptorGroup(handle));
            string[] bindings = Reachable(factory, (owner, name) =>
                IsDescriptorGroup(owner) && name.StartsWith("get_", StringComparison.Ordinal)
                    ? _metadata.GetString(_metadata.GetTypeDefinition(owner).Name) + "." + name[4..] : null);
            string expected = factory.DeclaringType!.Name + "." + factory.Name;
            Require(bindings.Contains(expected, StringComparer.Ordinal),
                $"compiled descriptor binding: {expected}: {string.Join(", ", bindings)}");
            // Some factories share a helper with multiple statically reachable
            // arms. The existing dispatch witness disambiguates their routes;
            // none of those arms permits repeats.
            if (bindings.Length > 1)
                foreach (string binding in bindings)
                    Require(InitializerKeys(group, binding[(binding.IndexOf('.') + 1)..]).Length == 0,
                        $"compiled ambiguous descriptor permits repeats: {binding}");
            return InitializerKeys(group, factory.Name);
        }

        private string[] InitializerKeys(TypeDefinitionHandle group, string factory)
        {
            var initializer = _metadata.GetTypeDefinition(group).GetMethods()
                .Select(_metadata.GetMethodDefinition)
                .Single(method => _metadata.StringComparer.Equals(method.Name, ".cctor"));
            string field = "<" + factory + ">k__BackingField";
            var keys = new List<string>();
            string? literal = null;
            foreach (var (opcode, operand) in Instructions(initializer))
            {
                if (opcode == OpCodes.Ldstr.Value)
                    literal = _metadata.GetUserString(MetadataTokens.UserStringHandle(operand & 0xFFFFFF));
                if (opcode == OpCodes.Stelem_Ref.Value)
                {
                    Require(literal is not null, $"compiled repeat key is not a literal: {factory}");
                    keys.Add(literal!);
                    literal = null;
                }
                if (opcode != OpCodes.Stsfld.Value)
                    continue;
                EntityHandle handle = MetadataTokens.EntityHandle(operand);
                if (handle.Kind == HandleKind.FieldDefinition &&
                    _metadata.StringComparer.Equals(_metadata.GetFieldDefinition((FieldDefinitionHandle)handle).Name, field))
                    return keys.ToArray();
                keys.Clear();
                literal = null;
            }
            throw new InvalidDataException($"Missing compiled descriptor initializer: {factory}");
        }

        private bool IsDescriptorGroup(TypeDefinitionHandle owner)
        {
            TypeDefinitionHandle parent = _metadata.GetTypeDefinition(owner).GetDeclaringType();
            return !parent.IsNil && _metadata.StringComparer.Equals(_metadata.GetTypeDefinition(parent).Name,
                "ManagementDescriptors");
        }

        internal void RequireRepeatEnforcement()
        {
            TypeDefinition transport = _metadata.TypeDefinitions.Select(_metadata.GetTypeDefinition)
                .Single(type => _metadata.StringComparer.Equals(type.Name, "ManagementTransport"));
            MethodDefinition build = transport.GetNestedTypes().Select(_metadata.GetTypeDefinition)
                .Single(type => _metadata.GetString(type.Name).StartsWith("<BuildAsync>", StringComparison.Ordinal))
                .GetMethods().Select(_metadata.GetMethodDefinition)
                .Single(method => _metadata.StringComparer.Equals(method.Name, "MoveNext"));
            string[] calls = CalledMembers(build).ToArray();
            Require(calls.Count(name => name == "get_RepeatedQueryKeys") == 2 &&
                calls.Count(name => name == "Query") == 2 &&
                calls.Contains("SequenceEqual", StringComparer.Ordinal) &&
                calls.Contains("Any", StringComparer.Ordinal) &&
                Instructions(build).Any(instruction => instruction.Opcode == OpCodes.Throw.Value),
                "transport must enforce both checked and built query values before sending");

            MethodDefinition query = transport.GetMethods().Select(_metadata.GetMethodDefinition)
                .Single(method => _metadata.StringComparer.Equals(method.Name, "Query"));
            string[] queryCalls = CalledMembers(query).ToArray();
            Require(queryCalls.Contains("TryGetValue", StringComparer.Ordinal) &&
                queryCalls.Contains("TryAdd", StringComparer.Ordinal) &&
                Instructions(query).Any(instruction => instruction.Opcode == OpCodes.Throw.Value),
                "transport must reject duplicate query keys outside the bound allowance");
        }

        private IEnumerable<string> CalledMembers(MethodDefinition method)
        {
            foreach (var (opcode, operand) in Instructions(method))
            {
                if (opcode != OpCodes.Call.Value && opcode != OpCodes.Callvirt.Value)
                    continue;
                EntityHandle handle = MetadataTokens.EntityHandle(operand);
                if (handle.Kind == HandleKind.MethodSpecification)
                    handle = _metadata.GetMethodSpecification((MethodSpecificationHandle)handle).Method;
                if (handle.Kind == HandleKind.MemberReference)
                    yield return _metadata.GetString(_metadata.GetMemberReference((MemberReferenceHandle)handle).Name);
                else if (handle.Kind == HandleKind.MethodDefinition)
                    yield return _metadata.GetString(_metadata.GetMethodDefinition((MethodDefinitionHandle)handle).Name);
            }
        }

        private string[] Reachable(MethodInfo factory, Func<TypeDefinitionHandle, string, string?> select)
        {
            var pending = new Stack<MethodDefinitionHandle>();
            pending.Push((MethodDefinitionHandle)MetadataTokens.EntityHandle(factory.MetadataToken));
            var visited = new HashSet<MethodDefinitionHandle>();
            var builders = new HashSet<string>(StringComparer.Ordinal);
            while (pending.TryPop(out var handle))
            {
                if (!visited.Add(handle))
                    continue;
                MethodDefinition method = _metadata.GetMethodDefinition(handle);
                if (select(method.GetDeclaringType(), _metadata.GetString(method.Name)) is { } selected)
                {
                    builders.Add(selected);
                    continue;
                }
                if (method.GetDeclaringType() == _builders || IsDescriptorGroup(method.GetDeclaringType()))
                    continue;

                if (!_calls.TryGetValue(handle, out var calls))
                    _calls.Add(handle, calls = Targets(method).ToArray());
                foreach (var target in calls)
                    pending.Push(target);
            }

            return builders.ToArray();
        }

        private IEnumerable<MethodDefinitionHandle> Targets(MethodDefinition method)
        {
            foreach (var (opcode, operand) in Instructions(method))
            {
                if (Operands[(ushort)opcode] != OperandType.InlineMethod)
                    continue;
                EntityHandle target = MetadataTokens.EntityHandle(operand);
                if (target.Kind == HandleKind.MethodSpecification)
                    target = _metadata.GetMethodSpecification((MethodSpecificationHandle)target).Method;
                if (target.Kind == HandleKind.MethodDefinition)
                    yield return (MethodDefinitionHandle)target;
            }
        }

        private IEnumerable<(int Opcode, int Operand)> Instructions(MethodDefinition method)
        {
            if (method.RelativeVirtualAddress == 0)
                yield break;
            BlobReader il = _image.GetMethodBody(method.RelativeVirtualAddress).GetILReader();
            while (il.RemainingBytes > 0)
            {
                int op = il.ReadByte();
                if (op == 0xFE)
                    op = 0xFE00 | il.ReadByte();
                OperandType operand = Operands[(ushort)op];
                if (operand is OperandType.InlineMethod or OperandType.InlineString or OperandType.InlineField)
                {
                    yield return (op, il.ReadInt32());
                    continue;
                }

                int size = operand switch
                {
                    OperandType.InlineNone => 0,
                    OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                    OperandType.InlineVar => 2,
                    OperandType.InlineI8 or OperandType.InlineR => 8,
                    OperandType.InlineSwitch => checked(il.ReadInt32() * 4),
                    OperandType.InlineBrTarget or OperandType.InlineI or
                        OperandType.InlineSig or OperandType.InlineTok or
                        OperandType.InlineType or OperandType.ShortInlineR => 4,
                    _ => throw new InvalidDataException($"Unsupported IL operand {operand}.")
                };
                il.Offset += size;
                yield return (op, 0);
            }
        }

        public void Dispose() => _image.Dispose();
    }
}
