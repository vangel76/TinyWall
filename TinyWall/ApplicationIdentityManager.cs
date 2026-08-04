using System;

namespace pylorak.TinyWall
{
    internal readonly struct IdentityRefreshResult
    {
        internal int MigratedPackageRules { get; }
        internal int RefreshedExecutablePaths { get; }
        internal int UnresolvedRules { get; }

        internal bool Changed => MigratedPackageRules != 0 || RefreshedExecutablePaths != 0;

        internal IdentityRefreshResult(int migratedPackageRules, int refreshedExecutablePaths, int unresolvedRules)
        {
            MigratedPackageRules = migratedPackageRules;
            RefreshedExecutablePaths = refreshedExecutablePaths;
            UnresolvedRules = unresolvedRules;
        }
    }

    internal static class ApplicationIdentityManager
    {
        internal static IdentityRefreshResult Refresh(ServerConfiguration configuration, bool refreshSignedPaths,
            UwpPackageList? knownPackages = null)
        {
            if (configuration is null)
                throw new ArgumentNullException(nameof(configuration));

            int migratedPackages = 0;
            int refreshedPaths = 0;
            int unresolved = 0;
            UwpPackageList? packages = knownPackages;

            foreach (ServerProfileConfiguration profile in configuration.Profiles)
            {
                bool profileMigrated = false;
                foreach (FirewallExceptionV3 exception in profile.AppExceptions)
                {
                    // Services have a separate stable identity and must never be converted
                    // merely because their executable happens to live in a package folder.
                    if (exception.Subject?.GetType() != typeof(ExecutableSubject))
                        continue;

                    var executable = (ExecutableSubject)exception.Subject;
                    packages ??= new UwpPackageList();
                    AppContainerSubject? packageSubject = packages.FindSubjectForExecutablePath(executable.ExecutablePath);
                    if (packageSubject is not null)
                    {
                        exception.Subject = packageSubject;
                        ++migratedPackages;
                        profileMigrated = true;
                    }
                }

                if (profileMigrated)
                    profile.Normalize();
            }

            foreach (ServerProfileConfiguration profile in configuration.Profiles)
            {
                foreach (FirewallExceptionV3 exception in profile.AppExceptions)
                {
                    if (exception.Subject?.GetType() != typeof(ExecutableSubject))
                        continue;

                    var executable = (ExecutableSubject)exception.Subject;
                    if (executable.MatchesCapturedIdentity())
                        continue;

                    if (refreshSignedPaths && executable.TryRefreshVersionedPath()
                        && executable.MatchesCapturedIdentity())
                    {
                        ++refreshedPaths;
                    }
                    else
                    {
                        ++unresolved;
                    }
                }
            }

            return new IdentityRefreshResult(migratedPackages, refreshedPaths, unresolved);
        }

        internal static bool TryCreateAppContainerSubject(string? packageSid, string? executablePath, out AppContainerSubject? subject)
        {
            subject = null;
            if (!UwpPackageList.IsAppContainerSid(packageSid))
                return false;

            var packages = new UwpPackageList();
            UwpPackageList.Package? package = packages.FindPackage(packageSid);
            if (package.HasValue && package.Value.Tampered == UwpPackageList.TamperedState.No)
            {
                subject = new AppContainerSubject(package.Value);
                return true;
            }

            // Package SID comes from the Windows Filtering Platform audit event. It is
            // derived from package family + publisher and remains a stronger identity
            // than a versioned executable path even when package metadata is unavailable.
            string displayName = string.IsNullOrWhiteSpace(executablePath)
                ? "Packaged application"
                : System.IO.Path.GetFileNameWithoutExtension(executablePath);
            subject = new AppContainerSubject(packageSid!, displayName, string.Empty, string.Empty);
            return true;
        }
    }
}
