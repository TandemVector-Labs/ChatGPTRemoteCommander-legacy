using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteCommander;

var temp = Path.Combine(Path.GetTempPath(), "rc-iso-inventory-fixture-" + Guid.NewGuid().ToString("N"));
var dir = Path.Combine(temp, "instances", "MMZ");
Directory.CreateDirectory(dir);
var config = Path.Combine(dir, "config.json");
var record = Path.Combine(dir, "instance.json");
try
{
    var bytes = Encoding.UTF8.GetBytes("""{"port":47836,"instance":{"profile":"MMZ","isolated":true}}""");
    // The fixture carries no Runtime API Key, tunnel data or private files.
    File.WriteAllBytes(config, bytes);
    var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    void WriteRecord(int port, string id, string hash, bool isolated = true)
       => File.WriteAllText(record, JsonSerializer.Serialize(new {
           schema=1, profile=id, isolated, enabled=true, mcpPort=port,
           configPath=config, configSha256=hash
       }));
    void Require(bool assertion, string name) {
        if (!assertion) throw new Exception("FAIL: " + name);
        Console.WriteLine("PASS " + name);
    }
    WriteRecord(47836, "MMZ", sha);
    Require(IsolatedProfileInventory.Discover(temp).Any(x => x.Name == "MMZ" && x.Port == 47836), "valid isolated instance");
    WriteRecord(47836, "MMZ", new string('0',64));
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "forged config SHA denied");
    WriteRecord(47836, "OTHER", sha);
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "wrong profile identity denied");
    WriteRecord(47831, "MMZ", sha);
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "primary shared port denied");
    WriteRecord(47836, "MMZ", sha, false);
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "non-isolated record denied");
    WriteRecord(47836, "MMZ", sha);
    File.AppendAllText(config, " ");
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "changed config bytes denied");
    // A junction in the *instances parent* cannot be detected by checking
    // the profile leaf alone. Prove the payload is otherwise valid and
    // refuse its redirected parent before any inventory JSON is read.
    File.WriteAllBytes(config, bytes);
    WriteRecord(47836, "MMZ", sha);
    var instances = Path.Combine(temp, "instances");
    var outside = Path.Combine(temp, "synthetic-external");
    Directory.Move(instances, outside);
    try
    {
        Directory.CreateSymbolicLink(instances, outside);
        Require(File.Exists(record), "synthetic aliased record is reachable");
        Require(IsolatedProfileInventory.Discover(temp).Count == 0,
            "junctioned instances root denied");
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP junction test: OS symbolic-link privilege unavailable");
    }
    // Control Center routing metadata never comes from a redirected subtree.
    var routing = Path.Combine(temp, "routing");
    Directory.CreateDirectory(routing);
    var route = Path.Combine(routing, "MMZ.runtime.json");
    File.WriteAllText(route, """{"profile":"MMZ","port":47836}""");
    Require(DashboardRoutingFiles.VerifiedRoutingDirectory(temp) == routing,
        "normal Core routing directory admitted");
    using (var json = DashboardRoutingFiles.ReadJson(routing, route))
        Require(json?.RootElement.GetProperty("profile").GetString() == "MMZ",
            "ordinary bounded routing JSON admitted");
    File.WriteAllText(route, "{\"padding\":\"" + new string('x', 32769) + "\"}");
    Require(DashboardRoutingFiles.ReadJson(routing, route, 32768) is null,
        "labels' previous 32 KiB metadata limit remains enforced");
    using (var largeButWithinRouterBudget = DashboardRoutingFiles.ReadJson(routing, route))
        Require(largeButWithinRouterBudget is not null,
            "valid larger routing metadata uses separate 256 KiB bound");
    File.WriteAllText(route, new string('x', 262145));
    Require(DashboardRoutingFiles.ReadJson(routing, route) is null,
        "oversized routing JSON rejected before parsing");
    try
    {
        var externalFile = Path.Combine(temp, "routing-external.json");
        File.WriteAllText(externalFile, """{"profile":"FORGED"}""");
        var aliasFile = Path.Combine(routing, "aliased.runtime.json");
        File.CreateSymbolicLink(aliasFile, externalFile);
        Require(DashboardRoutingFiles.ReadJson(routing, aliasFile) is null,
            "routing leaf symlink to external owner data denied");
        File.Delete(aliasFile); // Remove only this disposable fixture link.
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP routing leaf symlink: OS privilege unavailable");
    }
    try
    {
        var external = Path.Combine(temp, "routing-elsewhere");
        Directory.CreateDirectory(external);
        File.WriteAllText(Path.Combine(external, "MMZ.runtime.json"), "{}");
        File.Delete(route);
        Directory.Delete(routing);
        Directory.CreateSymbolicLink(routing, external);
        Require(File.Exists(Path.Combine(routing, "MMZ.runtime.json")),
            "synthetic routing Junction points outside Core state");
        Require(DashboardRoutingFiles.VerifiedRoutingDirectory(temp) is null,
            "external routing Junction rejected before enumeration");
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP routing Junction test: OS symbolic-link privilege unavailable");
    }
    // A regular state/routing leaf must not hide an aliased ancestor.
    var dashboardReal = Path.Combine(temp, "dashboard-real");
    var dashboardAlias = Path.Combine(temp, "dashboard-alias");
    var dashboardState = Path.Combine(dashboardReal, "state");
    var dashboardRouting = Path.Combine(dashboardState, "routing");
    Directory.CreateDirectory(dashboardRouting);
    var dashboardFile = Path.Combine(dashboardRouting, "test.json");
    File.WriteAllText(dashboardFile, "{}");
    Require(DashboardRoutingFiles.VerifiedRoutingDirectory(dashboardState) == dashboardRouting,
        "ordinary dashboard state admitted");
    try
    {
        Directory.CreateSymbolicLink(dashboardAlias, dashboardReal);
        var aliasedState = Path.Combine(dashboardAlias, "state");
        var aliasedRouting = Path.Combine(aliasedState, "routing");
        Require(DashboardRoutingFiles.VerifiedRoutingDirectory(aliasedState) is null,
            "dashboard routing ancestor alias denied");
        Require(DashboardRoutingFiles.ReadJson(aliasedRouting, Path.Combine(aliasedRouting, "test.json")) is null,
            "dashboard JSON ancestor alias denied");
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP dashboard ancestor alias: OS symbolic-link privilege unavailable");
    }
    finally
    {
        if (Directory.Exists(dashboardAlias)) Directory.Delete(dashboardAlias);
    }
    // Notion import must use the installed owner-local script, not a link
    // to an external script that would receive the credential on stdin.
    var notionLocal = Path.Combine(temp, "notion-local");
    var notionRoot = Path.Combine(notionLocal, "ChatGPTRemoteCommander");
    var notionApp = Path.Combine(notionRoot, "app");
    var notionTools = Path.Combine(notionApp, "tools");
    var notionImporter = Path.Combine(notionTools, "notion-pat-import.mjs");
    Directory.CreateDirectory(notionTools);
    Require(NotionImporterGate.Select("relative") is null,
        "relative Notion install root denied");
    Require(NotionImporterGate.Select(notionLocal) is null,
        "missing Notion importer denied");
    File.WriteAllText(notionImporter, "");
    Require(NotionImporterGate.Select(notionLocal) is null,
        "empty Notion importer denied");
    File.WriteAllText(notionImporter, "// disposable fixture");
    Require(NotionImporterGate.Select(notionLocal) == notionImporter,
        "ordinary installed Notion importer admitted");
    // The LocalApplicationData directory itself may appear ordinary while
    // an ancestor above it is a directory symlink or Windows junction.
    var notionAncestorReal = Path.Combine(temp, "notion-ancestor-real");
    var notionAncestorLink = Path.Combine(temp, "notion-ancestor-link");
    var notionAncestorLocal = Path.Combine(notionAncestorReal, "Local");
    var notionAncestorTools = Path.Combine(notionAncestorLocal,
        "ChatGPTRemoteCommander", "app", "tools");
    Directory.CreateDirectory(notionAncestorTools);
    var notionAncestorImporter = Path.Combine(notionAncestorTools, "notion-pat-import.mjs");
    File.WriteAllText(notionAncestorImporter, "// disposable fixture");
    Require(NotionImporterGate.Select(notionAncestorLocal) == notionAncestorImporter,
        "ordinary importer under ordinary ancestors admitted");
    if (OperatingSystem.IsWindows())
    {
        // Microsoft's built-in Junction is available without Developer Mode.
        // Pass synthetic paths as environment data, never command fragments.
        var trustedShell = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe");
        var link = new System.Diagnostics.ProcessStartInfo(trustedShell)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        link.ArgumentList.Add("-NoLogo");
        link.ArgumentList.Add("-NoProfile");
        link.ArgumentList.Add("-NonInteractive");
        link.ArgumentList.Add("-Command");
        link.ArgumentList.Add(
            "New-Item -ItemType Junction -Path $env:RC_NOTION_QA_LINK -Target $env:RC_NOTION_QA_TARGET -ErrorAction Stop | Out-Null");
        link.Environment["RC_NOTION_QA_LINK"] = notionAncestorLink;
        link.Environment["RC_NOTION_QA_TARGET"] = notionAncestorReal;
        using var nativeJunction = System.Diagnostics.Process.Start(link)
            ?? throw new Exception("FAIL: Windows junction fixture failed to launch");
        if (!nativeJunction.WaitForExit(15000))
        {
            nativeJunction.Kill(entireProcessTree: true);
            throw new Exception("FAIL: Windows junction fixture timed out");
        }
        Require(nativeJunction.ExitCode == 0, "Windows native junction fixture created");
    }
    else
    {
        Directory.CreateSymbolicLink(notionAncestorLink, notionAncestorReal);
    }
    var notionLinkedLocal = Path.Combine(notionAncestorLink, "Local");
    Require(File.Exists(Path.Combine(notionLinkedLocal,
        "ChatGPTRemoteCommander", "app", "tools", "notion-pat-import.mjs")),
        "ordinary importer reachable through aliased parent");
    Require(NotionImporterGate.Select(notionLinkedLocal) is null,
        "ancestor alias above LocalApplicationData denied");
    Directory.Delete(notionAncestorLink);

    var externalImporter = Path.Combine(temp, "external-importer.mjs");
    File.WriteAllText(externalImporter, "// disposable external fixture");
    File.Delete(notionImporter);
    try
    {
        File.CreateSymbolicLink(notionImporter, externalImporter);
        Require(File.Exists(notionImporter), "synthetic Notion importer link reachable");
        Require(NotionImporterGate.Select(notionLocal) is null,
            "redirected Notion importer leaf denied");
        File.Delete(notionImporter);
        File.WriteAllText(notionImporter, "// disposable fixture");
        foreach (var component in new[] { notionTools, notionApp, notionRoot, notionLocal })
        {
            var moved = component + "-outside";
            Directory.Move(component, moved);
            Directory.CreateSymbolicLink(component, moved);
            Require(File.Exists(notionImporter), "synthetic redirected install component reachable");
            Require(NotionImporterGate.Select(notionLocal) is null,
                "redirected Notion install component denied: " + Path.GetFileName(component));
            Directory.Delete(component);
            Directory.Move(moved, component);
        }
        Require(NotionImporterGate.Select(notionLocal) == notionImporter,
            "restored ordinary Notion importer admitted");
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP Notion symlink fixture: OS symbolic-link privilege unavailable");
    }
    var live = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ChatGPTRemoteCommander");
    var liveRecord = Path.Combine(live,"instances","MMZ","instance.json");
    if (File.Exists(liveRecord))
        Require(IsolatedProfileInventory.Discover(live).Any(x => x.Name == "MMZ" && x.Port == 47836),
            "live MMZ inventory recognized");
    Console.WriteLine("ISOLATED_PROFILE_INVENTORY_TEST_PASS");
}
finally
{
    if (Directory.Exists(temp)) Directory.Delete(temp, true);
}