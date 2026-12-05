using System;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace RemoteCommander;

// Routing metadata is read-only and must remain inside the ordinary Core
// state/routing tree. The OS may legitimately store a profile's project files
// elsewhere; this guard applies only to Core's own routing control files.
internal static class DashboardRoutingFiles
{
    private const long MaxMetadataBytes = 256 * 1024;

    private static bool OrdinaryDirectory(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            return false;
        for (DirectoryInfo? info = new DirectoryInfo(Path.GetFullPath(path));
             info is not null; info = info.Parent)
        {
            if (!info.Exists || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
        }
        return true;
    }

    internal static string? VerifiedRoutingDirectory(string stateRoot)
    {
        try
        {
            if (!OrdinaryDirectory(stateRoot)) return null;
            var routing = Path.Combine(stateRoot, "routing");
            return OrdinaryDirectory(routing) ? routing : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException
                                  or ArgumentException or NotSupportedException) { return null; }
    }


    // The onboarding request is only a bounded notification, never an
    // arbitrary path or authority to enroll a profile.  Deny linked
    // directories/files and revalidate the path after opening one handle.
    internal static bool HasPendingOnboardingRequest(string stateRoot)
    {
        const long maxRequestBytes = 32 * 1024;
        try
        {
            if (!OrdinaryDirectory(stateRoot)) return false;
            var directory = Path.Combine(stateRoot, "onboarding");
            if (!OrdinaryDirectory(directory)) return false;
            var queue = Path.Combine(directory, "requested-profiles.txt");
            var info = new FileInfo(queue);
            if (!info.Exists || info.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                info.Length is < 1 or > maxRequestBytes) return false;
            using var stream = new FileStream(info.FullName, FileMode.Open,
                                               FileAccess.Read, FileShare.Read);
            info.Refresh();
            if (!OrdinaryDirectory(directory) || !info.Exists ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                stream.Length != info.Length || stream.Length is < 1 or > maxRequestBytes)
                return false;
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd().Any(ch => !char.IsWhiteSpace(ch));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException
                                  or ArgumentException or NotSupportedException)
        { return false; }
    }

    internal static JsonDocument? ReadJson(string directory, string file, long maxBytes = MaxMetadataBytes)
    {
        try
        {
            if (!OrdinaryDirectory(directory) || maxBytes is < 2 or > MaxMetadataBytes) return null;
            if (!Path.IsPathFullyQualified(file)) return null;
            var parent = Path.GetDirectoryName(Path.GetFullPath(file));
            if (!string.Equals(Path.GetFullPath(directory), parent,
                               OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) return null;
            var info = new FileInfo(Path.GetFullPath(file));
            if (!info.Exists || info.Attributes.HasFlag(FileAttributes.ReparsePoint)
                || (info.Length < 2 || info.Length > maxBytes)) return null;
            using var stream = new FileStream(info.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
            info.Refresh();
            if (!OrdinaryDirectory(directory) || !info.Exists ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                stream.Length != info.Length || (stream.Length < 2 || stream.Length > maxBytes))
                return null;
            return JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 32 });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException
                                  or ArgumentException or NotSupportedException or JsonException)
        { return null; }
    }
}
