using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecretKit.CodeStyle;

internal static class ArgumentBinding
{
    public static bool Preserved(SemanticModel model, ExpressionSyntax original, ExpressionSyntax rewritten, CancellationToken token)
    {
        if (model.IsSpeculativeSemanticModel || model.GetSymbolInfo(original, token).Symbol is not IMethodSymbol method)
            return false;

        if (original.FirstAncestorOrSelf<ConditionalAccessExpressionSyntax>() is not null)
            return PreservedInContext(model, original, rewritten, method, token);

        if (rewritten is ImplicitObjectCreationExpressionSyntax creation)
        {
            // Speculative binding has no target type for new().
            var type = SyntaxFactory.ParseTypeName(method.ContainingType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat));
            rewritten = SyntaxFactory.ObjectCreationExpression(type, creation.ArgumentList, creation.Initializer);
        }

        var candidate = model.GetSpeculativeSymbolInfo(original.SpanStart, rewritten, SpeculativeBindingOption.BindAsExpression);
        return SymbolEqualityComparer.Default.Equals(method, candidate.Symbol);
    }

    // A detached member binding such as ?.Replace has no receiver for the speculative binder.
    private static bool PreservedInContext(SemanticModel model, ExpressionSyntax original, ExpressionSyntax rewritten,
        IMethodSymbol method, CancellationToken token)
    {
        var scope = original.Ancestors().FirstOrDefault(n => n is StatementSyntax or ArrowExpressionClauseSyntax)
            ?? original.FirstAncestorOrSelf<EqualsValueClauseSyntax>();
        if (scope is null) return false;

        var marker = new SyntaxAnnotation();
        var changed = scope.ReplaceNode(original, rewritten.WithAdditionalAnnotations(marker));
        SemanticModel? candidate = changed switch
        {
            StatementSyntax statement when model.TryGetSpeculativeSemanticModel(scope.SpanStart, statement, out var bound) => bound,
            ArrowExpressionClauseSyntax arrow when model.TryGetSpeculativeSemanticModel(scope.SpanStart, arrow, out var bound) => bound,
            EqualsValueClauseSyntax value when model.TryGetSpeculativeSemanticModel(scope.SpanStart, value, out var bound) => bound,
            _ => null
        };
        if (candidate is null) return false;
        var call = candidate.SyntaxTree.GetRoot(token).GetAnnotatedNodes(marker).SingleOrDefault();
        return call is ExpressionSyntax expression &&
            SymbolEqualityComparer.Default.Equals(method, candidate.GetSymbolInfo(expression, token).Symbol);
    }
}
