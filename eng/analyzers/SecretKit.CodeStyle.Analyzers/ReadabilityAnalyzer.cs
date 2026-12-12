using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace SecretKit.CodeStyle;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class ReadabilityAnalyzer : DiagnosticAnalyzer
{
    private static readonly DiagnosticDescriptor Boolean = Rule("SK0001", "Name a Boolean literal");
    private static readonly DiagnosticDescriptor Placeholder = Rule("SK0002", "Name consecutive null or default arguments");
    private static readonly DiagnosticDescriptor Adjacent = Rule("SK0003", "Name ambiguous adjacent arguments of the same type");
    private static readonly DiagnosticDescriptor Redundant = Rule("SK0004", "Remove the repeated argument name");
    private static readonly DiagnosticDescriptor Record = Rule("SK0005", "Use a nominal record for a long or ambiguous parameter list");
    private static readonly DiagnosticDescriptor Swap = Rule("SK0006", "Check the apparent reversal of two arguments", DiagnosticSeverity.Warning);

    private static DiagnosticDescriptor Rule(string id, string title, DiagnosticSeverity severity = DiagnosticSeverity.Info) =>
        new(id, title, title, "Readability", severity, isEnabledByDefault: true);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics =>
        [Boolean, Placeholder, Adjacent, Redundant, Record, Swap];

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(AnalyzeCall, OperationKind.Invocation, OperationKind.ObjectCreation);
        context.RegisterSyntaxNodeAction(AnalyzeRecord, SyntaxKind.RecordDeclaration, SyntaxKind.RecordStructDeclaration);
    }

    private static void AnalyzeCall(OperationAnalysisContext context)
    {
        var (method, arguments) = context.Operation switch
        {
            IInvocationOperation call => (call.TargetMethod, call.Arguments),
            IObjectCreationOperation creation => (creation.Constructor, creation.Arguments),
            _ => default
        };
        if (context.Operation.Syntax is ConstructorInitializerSyntax)
        {
            ReportSwaps(context, arguments);
            return;
        }
        if (method is null || context.Operation.IsImplicit ||
            context.Operation.Syntax is not (InvocationExpressionSyntax or BaseObjectCreationExpressionSyntax))
            return;

        // Even when naming is illegal, the fixed parameters may still be reversed.
        if (ReportSwaps(context, arguments) || InExpressionTree(context.Operation) ||
            arguments.Any(a => a.ArgumentKind is ArgumentKind.ParamArray or ArgumentKind.ParamCollection)) return;
        AnalyzeNames(context, method, arguments);
    }

    private static void AnalyzeNames(OperationAnalysisContext context, IMethodSymbol method,
        ImmutableArray<IArgumentOperation> arguments)
    {
        bool? removable = null;
        for (int i = 0; i < arguments.Length; i++)
        {
            if (arguments[i] is not { IsImplicit: false, Parameter: { } parameter, Syntax: ArgumentSyntax syntax })
                continue;

            DiagnosticDescriptor? rule = syntax.NameColon is null
                ? PositionalRule(context.Compilation, method, arguments, i, syntax.Expression, parameter)
                : IsRepetition(syntax, parameter) && (removable ??= CanRemoveNames(context, arguments)) ? Redundant : null;

            if (rule is not null) context.ReportDiagnostic(Diagnostic.Create(rule, syntax.GetLocation()));
        }
    }

    private static DiagnosticDescriptor? PositionalRule(Compilation compilation, IMethodSymbol method,
        ImmutableArray<IArgumentOperation> arguments, int i, ExpressionSyntax expression, IParameterSymbol parameter)
    {
        if (HasMultipleParameters(method, arguments) &&
            expression.Kind() is SyntaxKind.TrueLiteralExpression or SyntaxKind.FalseLiteralExpression)
            return Boolean;

        var previous = i > 0 ? arguments[i - 1] : null;
        var next = i + 1 < arguments.Length ? arguments[i + 1] : null;
        if (IsPlaceholder(expression))
            return IsPlaceholderArgument(previous) || IsPlaceholderArgument(next) ? Placeholder : null;

        return !MatchesName(expression, parameter) &&
            (IsSameTypeArgument(previous, parameter) || IsSameTypeArgument(next, parameter)) &&
            !HasConventionalOrder(compilation, method, arguments) ? Adjacent : null;
    }

    private static bool HasMultipleParameters(IMethodSymbol method, ImmutableArray<IArgumentOperation> arguments) =>
        method.Parameters.Length > (method.IsExtensionMethod && !arguments.IsEmpty && arguments[0].IsImplicit ? 2 : 1);

    // This exemption only covers SK0003. Reversed identifiers still require review.
    private static bool HasConventionalOrder(Compilation compilation, IMethodSymbol method,
        ImmutableArray<IArgumentOperation> arguments)
    {
        var type = method.ContainingType;
        if (SymbolEqualityComparer.Default.Equals(type.ContainingAssembly, compilation.Assembly)) return false;
        return (type.Name, method.Name) switch
        {
            ("String", "Equals" or "Concat") => type.SpecialType == SpecialType.System_String,
            ("Object", "Equals" or "ReferenceEquals") => type.SpecialType == SpecialType.System_Object,
            ("StringComparer", "Equals") => IsFrameworkType(compilation, type, "System.StringComparer"),
            ("Path", "Combine" or "Join") => IsFrameworkType(compilation, type, "System.IO.Path"),
            ("ArgumentException", ".ctor") => IsFrameworkType(compilation, type, "System.ArgumentException") &&
                arguments.Any(arg => arg is { Parameter.Name: "paramName", Value: INameOfOperation }),
            _ => false
        };
    }

    private static bool IsFrameworkType(Compilation compilation, INamedTypeSymbol type, string metadataName) =>
        SymbolEqualityComparer.Default.Equals(type, compilation.GetTypeByMetadataName(metadataName));

    private static bool IsRepetition(ArgumentSyntax syntax, IParameterSymbol parameter) =>
        !parameter.IsParams && syntax.NameColon is not null &&
        syntax.Expression is IdentifierNameSyntax name && name.Identifier.ValueText == parameter.Name;

    private static bool CanRemoveNames(OperationAnalysisContext context, ImmutableArray<IArgumentOperation> arguments)
    {
        var call = (ExpressionSyntax)context.Operation.Syntax;
        if (context.Operation.SemanticModel is not { } model) return false;
        var labels = new List<ArgumentSyntax>();
        for (int i = 0; i < arguments.Length; i++)
        {
            if (arguments[i] is not { IsImplicit: false, Parameter: { } parameter, Syntax: ArgumentSyntax syntax })
                continue;
            if (i != parameter.Ordinal) return false;
            if (IsRepetition(syntax, parameter)) labels.Add(syntax);
        }

        // Two individually safe deletions can jointly make a different overload applicable in Fix All.
        var rewritten = call.ReplaceNodes(labels, static (_, arg) => arg.WithNameColon(null));
        return ArgumentBinding.Preserved(model, call, rewritten, context.CancellationToken);
    }

    private static bool IsSameTypeArgument(IArgumentOperation? argument, IParameterSymbol parameter) =>
        argument is { IsImplicit: false } && SameType(parameter, argument.Parameter);

    private static bool IsPlaceholderArgument(IArgumentOperation? argument) =>
        argument is { IsImplicit: false, Syntax: ArgumentSyntax syntax } && IsPlaceholder(syntax.Expression);

    private static bool IsPlaceholder(ExpressionSyntax expression) =>
        expression.Kind() is SyntaxKind.NullLiteralExpression or SyntaxKind.DefaultLiteralExpression or SyntaxKind.DefaultExpression;

    private static bool SameType(IParameterSymbol first, IParameterSymbol? second) =>
        second is not null && SymbolEqualityComparer.Default.Equals(first.Type, second.Type);

    private static bool MatchesName(ExpressionSyntax value, IParameterSymbol parameter)
    {
        string? name = value switch
        {
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            MemberAccessExpressionSyntax access => access.Name.Identifier.ValueText,
            _ => null
        };
        return string.Equals(name, parameter.Name, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ReportSwaps(OperationAnalysisContext context, ImmutableArray<IArgumentOperation> arguments)
    {
        bool reported = false;
        for (int i = 0; i < arguments.Length; i++)
        {
            if (SwapArgument(arguments[i], context.Operation) is not { } a || MatchesName(a.Value, a.Parameter))
                continue;
            for (int j = i + 1; j < arguments.Length; j++)
            {
                if (SwapArgument(arguments[j], context.Operation) is not { } b ||
                    !SameType(a.Parameter, b.Parameter) || !MatchesName(a.Value, b.Parameter) || !MatchesName(b.Value, a.Parameter))
                    continue;

                context.ReportDiagnostic(Diagnostic.Create(Swap, a.Syntax.GetLocation(),
                    additionalLocations: [b.Syntax.GetLocation()], properties: null));
                reported = true;
            }
        }
        return reported;
    }

    private static (IParameterSymbol Parameter, ArgumentSyntax Syntax, ExpressionSyntax Value)? SwapArgument(
        IArgumentOperation argument, IOperation call)
    {
        // Roslyn can mark wrapped arguments implicit and attach their syntax to the inner value.
        if (argument.ArgumentKind != ArgumentKind.Explicit || argument.Parameter is not { } parameter) return null;
        var syntax = argument.Syntax as ArgumentSyntax ?? argument.Syntax.FirstAncestorOrSelf<ArgumentSyntax>();
        return syntax?.Parent?.Parent == call.Syntax ? (parameter, syntax, Unwrap(syntax.Expression)) : null;
    }

    private static ExpressionSyntax Unwrap(ExpressionSyntax value)
    {
        while (true)
        {
            if (value is ParenthesizedExpressionSyntax parentheses) value = parentheses.Expression;
            else if (value is PostfixUnaryExpressionSyntax postfix && postfix.IsKind(SyntaxKind.SuppressNullableWarningExpression))
                value = postfix.Operand;
            else return value;
        }
    }

    private static bool InExpressionTree(IOperation operation)
    {
        for (IOperation? current = operation.Parent; current is not null; current = current.Parent)
            if (current is IConversionOperation { Type: INamedTypeSymbol { Name: "Expression", Arity: 1 } type } &&
                type.ContainingNamespace.ToDisplayString() == "System.Linq.Expressions")
                return true;
        return false;
    }

    private static void AnalyzeRecord(SyntaxNodeAnalysisContext context)
    {
        var record = (RecordDeclarationSyntax)context.Node;
        if (record.ParameterList is not { } list) return;
        int flags = 0;
        int optional = 0;
        foreach (ParameterSyntax parameter in list.Parameters)
        {
            if (context.SemanticModel.GetDeclaredSymbol(parameter, context.CancellationToken) is not IParameterSymbol symbol)
                return;
            var (isBoolean, optionalPrimitive) = ClassifyParameter(symbol);
            if (isBoolean) flags++;
            optional = optionalPrimitive ? optional + 1 : 0;
            if (list.Parameters.Count < 5 && flags < 3 && optional < 3) continue;
            context.ReportDiagnostic(Diagnostic.Create(Record, record.Identifier.GetLocation()));
            return;
        }
    }

    private static (bool IsBoolean, bool OptionalPrimitive) ClassifyParameter(IParameterSymbol symbol)
    {
        ITypeSymbol type = symbol.Type;
        bool nullable = type.NullableAnnotation == NullableAnnotation.Annotated;
        if (type is INamedTypeSymbol { OriginalDefinition.SpecialType: SpecialType.System_Nullable_T } wrapper)
        {
            type = wrapper.TypeArguments[0];
            nullable = true;
        }

        bool primitive = type.SpecialType is >= SpecialType.System_Boolean and <= SpecialType.System_String;
        return (type.SpecialType == SpecialType.System_Boolean, primitive && (symbol.IsOptional || nullable));
    }
}
