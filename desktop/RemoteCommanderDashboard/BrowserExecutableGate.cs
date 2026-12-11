namespace RemoteCommander;

// Browser deployment intentionally uses a "current" version junction.
// Resolve that single approved junction and refuse an escape from the
// owner-selected application's install root before starting a process.
internal static class BrowserExecutableGate
{
    internal static string? Select(string localAppData)
    {
        if (string.IsNullOrWhiteSpace(localAppData) ||
            !Path.IsPathFullyQualified(localAppData))
            return null;
        try
        {
            var programs = new DirectoryInfo(Path.Combine(localAppData, "Programs"));
            var root = new DirectoryInfo(Path.Combine(programs.FullName, "Remote Commander Browser"));
            if (!programs.Exists || !root.Exists ||
                programs.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                root.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return null;

            var current = new DirectoryInfo(Path.Combine(root.FullName, "current"));
            if (!current.Exists) return null;
            var active = current.Attributes.HasFlag(FileAttributes.ReparsePoint)
                ? current.ResolveLinkTarget(true) as DirectoryInfo
                : current;
            if (active is null || !active.Exists) return null;

            var rootPrefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root.FullName))
                + Path.DirectorySeparatorChar;
            var activePath = Path.GetFullPath(active.FullName);
            if (!activePath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                return null;

            foreach (var name in new[] { "chatgpt-cef-v2.exe", "RemoteCommanderBrowser.exe" })
            {
                var binary = new FileInfo(Path.Combine(activePath, name));
                if (binary.Exists && binary.Length > 0 &&
                    !binary.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    return binary.FullName;
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (ArgumentException) { }
        catch (NotSupportedException) { }
        return null;
    }
}
