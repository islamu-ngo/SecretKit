namespace SecretKit.Infisical.Internal.Dynamic.Profiles;

internal static class DynamicSelection
{
    internal static T[] Snapshot<T>(IReadOnlyList<T> items, int minimum = 0) where T : class
    {
        ArgumentNullException.ThrowIfNull(items);
        int count = items.Count;
        if (count < minimum || count > 128)
            throw new ArgumentException("Invalid native selection size.");

        var snapshot = new T[count];
        int index = 0;
        foreach (T item in items)
        {
            if (item is null || index == count)
                throw new ArgumentException("Invalid native selection.");
            snapshot[index++] = item;
        }
        if (index != count)
            throw new ArgumentException("Incomplete native selection.");
        return snapshot;
    }
}
