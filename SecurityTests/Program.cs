using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using pylorak.TinyWall;
using pylorak.Utilities;

internal static class Program
{
    private static int Main()
    {
        try
        {
            PasswordHashesUseCurrentKdfAndRejectMalformedInput();
            LegacyPasswordHashesRemainVerifiable();
            ConfigurationRoundTripsThroughDpapi();
            ConfigurationValidationRejectsUnsafeValues();
            ExecutableIdentityPinsDetectReplacement();
            VersionedPathRefreshRulesAreConstrained();
            UnsignedExecutablesCannotAutoRefreshPaths();
            SignedExecutablePathsRefreshWithinTrustedVersionRoot();
            PackageRulesUseStableAppContainerIdentity();
            IdentityRefreshMessagesRoundTrip();
            MessageSizeLimitIsBounded();
            Console.WriteLine("Security regression tests passed.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private static void PasswordHashesUseCurrentKdfAndRejectMalformedInput()
    {
        string stored = Pbkdf2.GetHashForStorage("correct horse battery staple");
        Assert(Pbkdf2.CompareHash(stored, "correct horse battery staple", out bool needsRehash), "Current password hash did not verify.");
        Assert(!needsRehash, "Fresh password hash unexpectedly needs rehashing.");
        Assert(!Pbkdf2.CompareHash(stored, "wrong", out _), "Wrong password verified.");
        Assert(!Pbkdf2.CompareHash("Pbkdf2Sha256;999999999;bad;bad", "x", out _), "Malformed password hash verified.");
    }

    private static void LegacyPasswordHashesRemainVerifiable()
    {
        const string salt = "12345678";
        const int iterations = 150000;
        const int bytes = 16;
        string legacyInput = Hasher.HashString("legacy password");
        using var derive = new Rfc2898DeriveBytes(legacyInput, Encoding.UTF8.GetBytes(salt), iterations);
        string legacy = $"Rfc2898;{salt};{iterations};{bytes};{Convert.ToBase64String(derive.GetBytes(bytes))}";
        Assert(Pbkdf2.CompareLegacyHash(legacy, legacyInput), "Legacy password hash did not verify.");
        Assert(!Pbkdf2.CompareLegacyHash(legacy, Hasher.HashString("wrong")), "Wrong legacy password verified.");
    }

    private static void ConfigurationRoundTripsThroughDpapi()
    {
        string path = Path.Combine(Path.GetTempPath(), $"tinywall-security-{Guid.NewGuid():N}.cfg");
        try
        {
            var config = CreateValidConfiguration();
            var executable = new ExecutableSubject(typeof(Program).Assembly.Location);
            executable.CaptureCurrentIdentity();
            config.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(executable, new TcpUdpPolicy(true)));
            config.Save(path);
            byte[] raw = File.ReadAllBytes(path);
            Assert(raw.Length > 7 && Encoding.ASCII.GetString(raw, 0, 7) == "TWCFG2\0", "Protected config header missing.");
            Assert(Encoding.UTF8.GetString(raw).IndexOf("SecurityTest", StringComparison.Ordinal) < 0, "Config contains readable plaintext.");
            ServerConfiguration loaded = ServerConfiguration.Load(path);
            loaded.ValidateForService();
            Assert(loaded.ActiveProfileName == "SecurityTest", "Protected config round-trip failed.");
            var loadedExecutable = (ExecutableSubject)loaded.ActiveProfile.AppExceptions[0].Subject;
            Assert(!string.IsNullOrEmpty(loadedExecutable.ExpectedSha256) || !string.IsNullOrEmpty(loadedExecutable.ExpectedPublisherKeySha256), "Executable identity pin was not serialized.");
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static void ConfigurationValidationRejectsUnsafeValues()
    {
        Assert(TinyWallServer.IsOperationalMode(FirewallMode.Normal), "Normal mode rejected.");
        Assert(!TinyWallServer.IsOperationalMode(FirewallMode.Unknown), "Unknown mode accepted.");
        Assert(!TinyWallServer.IsOperationalMode((FirewallMode)999), "Undefined mode accepted.");
        Assert(!TinyWallServer.IsSafeStartupMode(FirewallMode.Disabled), "Disabled mode accepted as startup mode.");

        ServerConfiguration config = CreateValidConfiguration();
        config.StartupMode = (FirewallMode)999;
        AssertThrows<InvalidDataException>(() => config.ValidateForService(), "Invalid startup mode passed validation.");

        ServerConfiguration wildcardConfig = CreateValidConfiguration();
        var wildcardSubject = new ExecutableSubject(@"C:\Apps\app-1.0\app.exe", null, new string('A', 64),
            @"C:\Apps", "app-*", string.Empty, "app.exe", "app.exe", "1.0");
        wildcardConfig.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(wildcardSubject, new TcpUdpPolicy(true)));
        AssertThrows<InvalidDataException>(() => wildcardConfig.ValidateForService(), "Wildcard refresh metadata passed validation.");
    }

    private static void ExecutableIdentityPinsDetectReplacement()
    {
        string path = Path.Combine(Path.GetTempPath(), $"tinywall-identity-{Guid.NewGuid():N}.exe");
        try
        {
            File.WriteAllText(path, "first", Encoding.UTF8);
            var subject = new ExecutableSubject(path);
            Assert(subject.CaptureCurrentIdentity(), "Executable identity was not captured.");
            Assert(subject.MatchesCapturedIdentity(), "Fresh executable identity did not match.");
            File.WriteAllText(path, "second", Encoding.UTF8);
            Assert(!subject.MatchesCapturedIdentity(), "Changed executable identity still matched.");
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static void VersionedPathRefreshRulesAreConstrained()
    {
        Assert(ExecutableSubject.TrySplitVersionedDirectoryName("app-1.2.3", out string prefix, out string suffix, out Version version),
            "Versioned application directory was not recognized.");
        Assert(prefix == "app-" && suffix == string.Empty && version == new Version(1, 2, 3),
            "Versioned application directory was parsed incorrectly.");
        Assert(ExecutableSubject.TrySplitVersionedDirectoryName("anthropic.claude-code-2.1.221-win32-x64",
            out prefix, out suffix, out version), "Embedded version directory was not recognized.");
        Assert(prefix == "anthropic.claude-code-" && suffix == "-win32-x64" && version == new Version(2, 1, 221),
            "Embedded version directory boundaries were parsed incorrectly.");
        Assert(!ExecutableSubject.TrySplitVersionedDirectoryName("app-*", out _, out _, out _),
            "Wildcard directory was accepted as a versioned directory.");

        string root = Path.Combine(Path.GetTempPath(), "tinywall-root");
        Assert(ExecutableSubject.IsPathWithinRoot(Path.Combine(root, "app-2.0", "app.exe"), root),
            "Valid child path rejected.");
        Assert(!ExecutableSubject.IsPathWithinRoot(Path.Combine(root + "-sibling", "app.exe"), root),
            "Sibling path accepted as child path.");
    }

    private static void UnsignedExecutablesCannotAutoRefreshPaths()
    {
        string root = Path.Combine(Path.GetTempPath(), $"tinywall-refresh-{Guid.NewGuid():N}");
        string oldDir = Path.Combine(root, "app-1.0.0");
        string newDir = Path.Combine(root, "app-2.0.0");
        try
        {
            Directory.CreateDirectory(oldDir);
            Directory.CreateDirectory(newDir);
            string oldPath = Path.Combine(oldDir, "sample.exe");
            string newPath = Path.Combine(newDir, "sample.exe");
            File.WriteAllText(oldPath, "old unsigned executable", Encoding.UTF8);
            File.WriteAllText(newPath, "new unsigned executable", Encoding.UTF8);

            var subject = new ExecutableSubject(oldPath);
            Assert(subject.CaptureCurrentIdentity(), "Unsigned executable identity was not captured.");
            Assert(!string.IsNullOrEmpty(subject.ExpectedSha256), "Unsigned executable was not SHA-256 pinned.");
            Assert(string.IsNullOrEmpty(subject.TrustedPathRoot), "Unsigned executable received an automatic refresh root.");
            Assert(!subject.TryRefreshVersionedPath(), "Unsigned executable path was automatically refreshed.");
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    private static void SignedExecutablePathsRefreshWithinTrustedVersionRoot()
    {
        string signedSource = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        string root = Path.Combine(Path.GetTempPath(), $"tinywall-signed-refresh-{Guid.NewGuid():N}");
        string oldDir = Path.Combine(root, "app-1.0.0");
        string newDir = Path.Combine(root, "app-2.0.0");
        try
        {
            Directory.CreateDirectory(oldDir);
            Directory.CreateDirectory(newDir);
            string oldPath = Path.Combine(oldDir, "explorer.exe");
            string newPath = Path.Combine(newDir, "explorer.exe");
            File.Copy(signedSource, oldPath);
            File.Copy(signedSource, newPath);

            var subject = new ExecutableSubject(oldPath);
            Assert(subject.CaptureCurrentIdentity(), "Signed executable identity was not captured.");
            Assert(!string.IsNullOrEmpty(subject.ExpectedPublisherKeySha256), "Signed executable was not publisher-pinned.");
            Assert(string.Equals(subject.TrustedPathRoot, root, StringComparison.OrdinalIgnoreCase),
                "Signed executable received an unexpected refresh root.");

            File.Delete(oldPath);
            Assert(subject.TryRefreshVersionedPath(), "Signed executable path was not refreshed.");
            Assert(string.Equals(subject.ExecutablePath, newPath, StringComparison.OrdinalIgnoreCase),
                "Signed executable refreshed outside expected version directory.");
            Assert(subject.MatchesCapturedIdentity(), "Refreshed executable no longer matches publisher identity.");
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    private static void PackageRulesUseStableAppContainerIdentity()
    {
        const string sid = "S-1-15-2-123456789-111111111-222222222-333333333-444444444-555555555-666666666";
        Assert(UwpPackageList.IsAppContainerSid(sid), "Valid AppContainer SID rejected.");
        Assert(!UwpPackageList.IsAppContainerSid("S-1-5-18"), "SYSTEM SID accepted as AppContainer SID.");
        Assert(UwpPackageList.TryParsePackageFamilyName("Claude_1.24012.1.0_x64__pzs8sxrjxfjjc",
            out string packageName, out string publisherId, out string familyName), "Versioned package folder was not parsed.");
        Assert(packageName == "Claude" && publisherId == "pzs8sxrjxfjjc" && familyName == "Claude_pzs8sxrjxfjjc",
            "Package family was derived incorrectly.");
        Assert(!UwpPackageList.TryParsePackageFamilyName("Claude_*_pzs8sxrjxfjjc", out _, out _, out _),
            "Wildcard package folder was accepted.");
        Assert(UwpPackageList.TryDeriveAppContainerSid(familyName, out string derivedSid)
            && UwpPackageList.IsAppContainerSid(derivedSid), "AppContainer SID derivation failed.");
        Assert(ApplicationIdentityManager.TryCreateAppContainerSubject(derivedSid, null, out AppContainerSubject? learnedSubject)
            && learnedSubject is not null && learnedSubject.Sid == derivedSid,
            "Learning mode did not prefer stable package identity.");

        string programFiles = Environment.GetEnvironmentVariable("ProgramW6432")
            ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string packageRoot = Path.Combine(programFiles, "WindowsApps", "Contoso.App_2.0.0.0_x64__publisherid");
        string executablePath = Path.Combine(packageRoot, "app", "Contoso.exe");
        var package = new UwpPackageList.Package("Contoso.App", "CN=Contoso", "publisherid",
            "Contoso.App_publisherid", packageRoot, sid, UwpPackageList.TamperedState.No);
        var packageList = new UwpPackageList(new[] { package });
        ServerConfiguration config = CreateValidConfiguration();
        config.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(executablePath), new TcpUdpPolicy(true)));

        IdentityRefreshResult result = ApplicationIdentityManager.Refresh(config, false, packageList);
        Assert(result.MigratedPackageRules == 1, "Packaged executable rule was not migrated.");
        Assert(config.ActiveProfile.AppExceptions[0].Subject is AppContainerSubject appContainer && appContainer.Sid == sid,
            "Migrated package rule does not use stable AppContainer SID.");

        var tamperedPackage = new UwpPackageList.Package("Contoso.App", "CN=Contoso", "publisherid",
            "Contoso.App_publisherid", packageRoot, sid, UwpPackageList.TamperedState.Yes);
        ServerConfiguration tamperedConfig = CreateValidConfiguration();
        tamperedConfig.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(executablePath), new TcpUdpPolicy(true)));
        IdentityRefreshResult tamperedResult = ApplicationIdentityManager.Refresh(tamperedConfig, false,
            new UwpPackageList(new[] { tamperedPackage }));
        Assert(tamperedResult.MigratedPackageRules == 0
            && tamperedConfig.ActiveProfile.AppExceptions[0].Subject is ExecutableSubject,
            "Tampered package was migrated to a trusted AppContainer rule.");

        ServerConfiguration fallbackConfig = CreateValidConfiguration();
        string fallbackPath = Path.Combine(programFiles, "WindowsApps", "Claude_1.24012.1.0_x64__pzs8sxrjxfjjc", "app", "Claude.exe");
        fallbackConfig.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(fallbackPath), new TcpUdpPolicy(true)));
        IdentityRefreshResult fallbackResult = ApplicationIdentityManager.Refresh(fallbackConfig, false,
            new UwpPackageList(Array.Empty<UwpPackageList.Package>()));
        Assert(fallbackResult.MigratedPackageRules == 1
            && fallbackConfig.ActiveProfile.AppExceptions[0].Subject is AppContainerSubject fallbackSubject
            && UwpPackageList.IsAppContainerSid(fallbackSubject.Sid),
            "Package-family fallback did not create a stable AppContainer rule.");
    }

    private static void IdentityRefreshMessagesRoundTrip()
    {
        TwMessage message = new TwMessageIdentityRefresh(2, 3, 4);
        byte[] serialized = SerializationHelper.Serialize(message);
        TwMessage roundTrip = SerializationHelper.Deserialize<TwMessage>(serialized, TwMessageError.Instance);
        Assert(roundTrip is TwMessageIdentityRefresh result
            && result.MigratedPackageRules == 2
            && result.RefreshedExecutablePaths == 3
            && result.UnresolvedRules == 4,
            "Identity refresh message did not round-trip.");
    }

    private static void MessageSizeLimitIsBounded()
    {
        Assert(SerializationHelper.MaxPipeMessageBytes == 1024 * 1024, "Unexpected pipe message limit.");
    }

    private static ServerConfiguration CreateValidConfiguration()
    {
        var config = new ServerConfiguration
        {
            ActiveProfileName = "SecurityTest",
            StartupMode = FirewallMode.Normal,
            Profiles = new List<ServerProfileConfiguration>
            {
                new ServerProfileConfiguration("SecurityTest")
            }
        };
        config.ValidateForService();
        return config;
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void AssertThrows<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException(message);
    }
}
