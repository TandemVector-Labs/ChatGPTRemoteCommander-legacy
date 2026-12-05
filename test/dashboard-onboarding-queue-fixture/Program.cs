using RemoteCommander;

int pass = 0, skip = 0;
void Check(bool expected, string label)
{
    if (!expected) throw new InvalidOperationException("FAIL " + label);
    pass++;
    Console.WriteLine("PASS " + label);
}

var tempDirectory = Directory.CreateTempSubdirectory("rc012-queue-fixture-");
var root = tempDirectory.FullName;
var onboarding = Path.Combine(root, "onboarding");
var queue = Path.Combine(onboarding, "requested-profiles.txt");
try
{
    Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "missing directory");
    Directory.CreateDirectory(onboarding);
    Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "missing queue");
    File.WriteAllText(queue, "");
    Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "empty queue");
    File.WriteAllText(queue, "  \r\n\t ");
    Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "whitespace-only queue");
    File.WriteAllText(queue, "MMZ\n");
    Check(DashboardRoutingFiles.HasPendingOnboardingRequest(root), "bounded valid request");
    File.WriteAllText(queue, new string('X', 32 * 1024));
    Check(DashboardRoutingFiles.HasPendingOnboardingRequest(root), "exact maximum accepted");
    File.WriteAllText(queue, new string('X', 32 * 1024 + 1));
    Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "oversized queue denied");
    File.Delete(queue);
    var target = Path.Combine(root, "target.txt");
    File.WriteAllText(target, "MMZ");
    try
    {
        File.CreateSymbolicLink(queue, target);
        Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "linked queue denied");
        File.Delete(queue);
    }
    catch (Exception e) when (e is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
    {
        skip++;
        Console.WriteLine("SKIP linked queue unavailable on this host");
        if (File.Exists(queue)) File.Delete(queue);
    }
    Directory.Delete(onboarding);
    var sibling = Path.Combine(root, "outside-onboarding");
    Directory.CreateDirectory(sibling);
    File.WriteAllText(Path.Combine(sibling, "requested-profiles.txt"), "MMZ");
    try
    {
        Directory.CreateSymbolicLink(onboarding, sibling);
        Check(!DashboardRoutingFiles.HasPendingOnboardingRequest(root), "linked directory denied");
        Directory.Delete(onboarding);
    }
    catch (Exception e) when (e is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
    {
        skip++;
        Console.WriteLine("SKIP linked directory unavailable on this host");
        if (Directory.Exists(onboarding)) Directory.Delete(onboarding);
    }
}
finally
{
    if (Directory.Exists(onboarding) &&
        new DirectoryInfo(onboarding).Attributes.HasFlag(FileAttributes.ReparsePoint))
        Directory.Delete(onboarding);
    tempDirectory.Delete(recursive: true);
}
Console.WriteLine($"RC012_ONBOARDING_QUEUE_QA_PASS={pass} SKIP={skip}");
