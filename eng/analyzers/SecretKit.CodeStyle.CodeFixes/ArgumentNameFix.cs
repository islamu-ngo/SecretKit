using System.Collections.Immutable;
using System.Composition;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CodeActions;
using Microsoft.CodeAnalysis.CodeFixes;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace SecretKit.CodeStyle;

[ExportCodeFixProvider(LanguageNames.CSharp), Shared]
public sealed class ArgumentNameFix : CodeFixProvider
{
    public override ImmutableArray<string> FixableDiagnosticIds => ["SK0001", "SK0002", "SK0003", "SK0004"];

    public override FixAllProvider GetFixAllProvider() => WellKnownFixAllProviders.BatchFixer;

    public override async Task RegisterCodeFixesAsync(CodeFixContext context)
    {
        Diagnostic diagnostic = context.Diagnostics[0];
        if (!FixableDiagnosticIds.Contains(diagnostic.Id)) return;
        var root = await context.Document.GetSyntaxRootAsync(context.CancellationToken).ConfigureAwait(false);
        var argument = root?.FindNode(context.Span).FirstAncestorOrSelf<ArgumentSyntax>();
        if (argument?.Parent?.Parent is not ExpressionSyntax call) return;

        var model = await context.Document.GetSemanticModelAsync(context.CancellationToken).ConfigureAwait(false);
        if (model?.GetOperation(argument, context.CancellationToken) is not IArgumentOperation { Parameter: { } parameter })
            return;

        bool remove = diagnostic.Id == "SK0004";
        var replacement = Rewrite(argument, parameter.Name, remove);
        if (replacement is null ||
            !ArgumentBinding.Preserved(model, call, call.ReplaceNode(argument, replacement), context.CancellationToken)) return;

        context.RegisterCodeFix(CodeAction.Create(remove ? "Remove argument name" : "Name argument",
            _ => Task.FromResult(context.Document.WithSyntaxRoot(root!.ReplaceNode(argument, replacement))),
            diagnostic.Id), diagnostic);
    }

    internal static ArgumentSyntax? Rewrite(ArgumentSyntax argument, string name, bool remove)
    {
        if (remove) return argument.NameColon is null ? null : RemoveName(argument);
        if (argument.NameColon is not null || !SyntaxFacts.IsValidIdentifier(name)) return null;
        string spelling = SyntaxFacts.GetKeywordKind(name) == SyntaxKind.None ? name : "@" + name;
        var label = SyntaxFactory.NameColon((IdentifierNameSyntax)SyntaxFactory.ParseName(spelling))
            .WithTrailingTrivia(SyntaxFactory.Space);
        return argument.WithoutLeadingTrivia().WithNameColon(label).WithLeadingTrivia(argument.GetLeadingTrivia());
    }

    private static ArgumentSyntax RemoveName(ArgumentSyntax argument)
    {
        NameColonSyntax name = argument.NameColon!;
        var trivia = name.GetLeadingTrivia().AddRange(name.WithoutLeadingTrivia().DescendantTrivia()
            .SkipWhile(item => item.IsKind(SyntaxKind.WhitespaceTrivia)));
        var unnamed = argument.WithNameColon(null);
        return unnamed.WithLeadingTrivia(trivia.AddRange(unnamed.GetLeadingTrivia()));
    }
}
