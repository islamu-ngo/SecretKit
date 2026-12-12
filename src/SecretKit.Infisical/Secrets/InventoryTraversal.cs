using SecretKit.Core;

namespace SecretKit.Infisical.Internal.Secrets;

internal sealed record InventoryFolder(SecretLocation Location, Guid? Id, int Depth)
{
    public override string ToString() => "[InventoryFolder]";
}

internal sealed class InventoryTraversal
{
    private readonly InfisicalInventoryContext _context;
    private readonly HashSet<string> _paths = new(StringComparer.Ordinal);
    private readonly HashSet<Guid> _ids = [];
    internal Queue<InventoryFolder> Pending { get; } = new();

    internal InventoryTraversal(InfisicalInventoryContext context)
    {
        _context = context;
        _paths.Add(context.Selection.Folder);
        Pending.Enqueue(new(context.Selection.Location, null, 0));
    }

    internal bool PageFailed(InventoryFolder folder, SecretError error)
    {
        if (_context.ByteLimitExceeded || error.Code == SecretErrorCode.ResponseTooLarge)
            _context.Reasons.Add(InfisicalInventoryIncompleteReason.ByteLimit);
        else if (error.Code == SecretErrorCode.UncertainResponse ||
            folder.Depth == 0 && !_context.Reasons.Contains(InfisicalInventoryIncompleteReason.RequestLimit))
            return true;
        else
            _context.Reasons.Add(InfisicalInventoryIncompleteReason.FolderFailure);
        return false;
    }

    internal SecretError? VisitChildren(InventoryFolder parent, SecretOutcome<IReadOnlyList<InfisicalFolder>> children)
    {
        if (!children.IsSuccess)
        {
            Pending.Clear();
            return ChildrenFailed(children.Error) ? children.Error : null;
        }
        if (!QueueChildren(parent, children.Value))
            return new SecretError(SecretErrorCode.InvalidResponse);
        if (_context.Reasons.Contains(InfisicalInventoryIncompleteReason.FolderLimit))
            Pending.Clear();
        return null;
    }

    private bool ChildrenFailed(SecretError error)
    {
        if (_context.ByteLimitExceeded || error.Code == SecretErrorCode.ResponseTooLarge)
            _context.Reasons.Add(InfisicalInventoryIncompleteReason.ByteLimit);
        else if (error.Category == SecretErrorCategory.Invalid)
            return true;
        else
            _context.Reasons.Add(InfisicalInventoryIncompleteReason.FolderFailure);
        return false;
    }

    private bool QueueChildren(InventoryFolder parent, IReadOnlyList<InfisicalFolder> children)
    {
        SecretLocation location = parent.Location;
        foreach (InfisicalFolder child in children)
        {
            _context.Budget.Check();
            string expected = location.Folder == "/" ? "/" + child.Name : location.Folder + "/" + child.Name;
            if (!Consistent(parent, child, expected)) return false;
            if (!HasAncestry(parent, child))
            {
                _context.Reasons.Add(InfisicalInventoryIncompleteReason.AncestryUnestablished);
                continue;
            }

            Guid id = Guid.Parse(child.Id);
            if (!_ids.Add(id) || !_paths.Add(expected)) return false;
            if (parent.Depth == _context.Selection.MaximumDepth)
            {
                _context.Reasons.Add(InfisicalInventoryIncompleteReason.DepthLimit);
                continue;
            }
            if (_paths.Count > _context.Selection.MaximumFolders)
            {
                _context.Reasons.Add(InfisicalInventoryIncompleteReason.FolderLimit);
                break;
            }
            Pending.Enqueue(new(new(location.ProjectId, location.Environment, folder: expected), id, parent.Depth + 1));
        }
        return true;
    }

    private static bool HasAncestry(InventoryFolder parent, InfisicalFolder child) =>
        child.Path is not null || parent.Id is not null && child.ParentId is not null;

    private static bool Consistent(InventoryFolder parent, InfisicalFolder child, string expected) =>
        SecretLocation.Segment(child.Name) && SecretLocation.CanonicalPath(expected) &&
        (child.Path is null || child.Path == expected) &&
        (child.ParentId is null || Guid.TryParse(child.ParentId, out Guid returned) &&
            (parent.Id is null || parent.Id == returned));
}
