using System.Security.Cryptography;

namespace FastACME.Collector;

// 1.4 reads the original JSON files strictly. Keep that view as the commit point and
// store richer state beside it. Writers already hold the corresponding state lock.
// An older writer replaces the JSON, invalidating the companion even on a downgrade.
internal static class CompatibleState
{
    private const string First = ".details", Second = ".next-details";

    public static byte[] Read(StateFiles files, string name)
    {
        byte[] view = files.Read(name);
        if (!HasDetails(view))
            return view;

        byte[] key = SHA256.HashData(view);
        foreach (string suffix in new[] { First, Second })
        {
            byte[]? entry = ReadOptional(files, name + suffix);
            if (Matches(entry, key))
                return entry![key.Length..];
        }

        // The view is complete on its own. This also covers a backup made by an older version.
        return view;
    }

    public static void Write(StateFiles files, string name, byte[] legacy, byte[] current)
    {
        if (legacy.AsSpan().SequenceEqual(current))
        {
            files.Write(name, legacy);
            Discard(files, name + First);
            Discard(files, name + Second);
            return;
        }

        // End the JSON with a newline. A compact 1.4 rewrite drops it, including when
        // disabling and re-enabling a setting returns to the same apparent values.
        byte[] view = [.. legacy, (byte)'\n'];
        byte[] key = SHA256.HashData(view);
        string a = name + First, b = name + Second;
        byte[]? first = ReadOptional(files, a);
        if (first != null && !Matches(first, key))
        {
            // Never overwrite the companion for the visible snapshot before committing
            // the new one. A previous interruption may have left both slots in use.
            if (!files.Exists(b) ||
                ReadOptional(files, name) is { } previous && Matches(first, SHA256.HashData(previous)))
                (a, b) = (b, a);
        }
        files.Write(a, [.. key, .. current]);
        files.Write(name, view);
        Discard(files, b);
    }

    public static void Delete(StateFiles files, string name)
    {
        files.Delete(name + First);
        files.Delete(name + Second);
        files.Delete(name);
    }

    private static bool HasDetails(byte[] view) => view.Length != 0 && view[^1] == (byte)'\n';

    private static bool Matches(byte[]? entry, byte[] key) =>
        entry != null && entry.Length > key.Length && entry.AsSpan(0, key.Length).SequenceEqual(key);

    private static byte[]? ReadOptional(StateFiles files, string name)
    {
        if (!files.Exists(name))
            return null;
        try { return files.Read(name); }
        catch (FileNotFoundException) { return null; }
    }

    // Cleanup cannot turn a committed write into a reported failure. The next write
    // reuses the spare slot. Explicit removal above still requires both files to go.
    private static void Discard(StateFiles files, string name)
    {
        try { files.Delete(name); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
