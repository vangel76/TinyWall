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
