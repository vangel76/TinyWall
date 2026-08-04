using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security;
using Windows.Management.Deployment;
using pylorak.Windows;
using System.Collections;
using System.Collections.ObjectModel;
using System.IO;
using System.Security.Principal;

namespace pylorak.TinyWall
{
    public class UwpPackageList : IReadOnlyList<UwpPackageList.Package>
    {
        public enum TamperedState
        {
            Unknown,
            No,
            Yes
        }

        public readonly struct Package : IEquatable<Package>
        {
            [SuppressUnmanagedCodeSecurity]
            internal static class NativeMethods
            {
                [DllImport("Userenv", CharSet = CharSet.Unicode)]
                public static extern int DeriveAppContainerSidFromAppContainerName(string pszAppContainerName, out SafeSidHandle ppsidAppContainerSid);
            }

            public readonly string Name;
            public readonly string Publisher;
            public readonly string PublisherId;
            public readonly string FamilyName;
            public readonly string InstallLocation;
            public readonly string Sid;
            public readonly TamperedState Tampered;

            public Package(global::Windows.ApplicationModel.Package p)
            {
                Name = p.Id.Name;
                Publisher = p.Id.Publisher;
                PublisherId = p.Id.PublisherId;
                FamilyName = p.Id.FamilyName;
                InstallLocation = p.InstalledLocation?.Path ?? string.Empty;
                Tampered = p.Status.Tampered ? TamperedState.Yes : TamperedState.No;

                SafeSidHandle? pSid = null;
                try
                {
                    if (0 != NativeMethods.DeriveAppContainerSidFromAppContainerName(p.Id.FamilyName, out pSid))
                        throw new ArgumentException("Cannot determine package SID.");

                    Sid = pSid.GetStringSid() ?? string.Empty;
                }
                finally
                {
                    pSid?.Dispose();
                }
            }

            internal Package(string name, string publisher, string publisherId, string familyName,
                string installLocation, string sid, TamperedState tampered)
            {
                Name = name;
                Publisher = publisher;
                PublisherId = publisherId;
                FamilyName = familyName;
                InstallLocation = installLocation;
                Sid = sid;
                Tampered = tampered;
            }

            public override int GetHashCode()
            {
                return Name.GetHashCode()
                    ^ Publisher.GetHashCode()
                    ^ PublisherId.GetHashCode()
                    ^ FamilyName.GetHashCode()
                    ^ Sid.GetHashCode()
                    ^ Tampered.GetHashCode();
            }

            public override bool Equals(object? obj)
            {
                return obj is Package other && Equals(other);
            }
            
            public bool Equals(Package other)
            {
                return
                    (Name == other.Name)
                    && (Publisher == other.Publisher)
                    && (PublisherId == other.PublisherId)
                    && (FamilyName == other.FamilyName)
                    && (Sid == other.Sid)
                    && (Tampered == other.Tampered);
            }

            public static bool operator ==(Package o1, Package o2)
            {
                return o1.Equals(o2);
            }

            public static bool operator !=(Package o1, Package o2)
            {
                return !o1.Equals(o2);
            }
        }

        private List<Package>? _Packages;

        public UwpPackageList()
        { }

        internal UwpPackageList(IEnumerable<Package> packages)
        {
            _Packages = new List<Package>(packages);
        }
        private List<Package> Packages
        {
            get
            {
                if (_Packages is null)
                {
                    try
                    {
                        _Packages = CreatePackageList();
                    }
                    catch
                    {
                        // Return an empty list if we cannot enumerate the packages on the system.
                        // This happens for exmaple when the AppXSVC service is disabled.
                        _Packages = new List<Package>();
                    }
                }
                return _Packages;
            }
        }

        public int Count => ((IReadOnlyCollection<Package>)Packages).Count;

        public Package this[int index] => ((IReadOnlyList<Package>)Packages)[index];

        private static List<Package> CreatePackageList()
        {
            var pm = new PackageManager();
            var resultList = new List<Package>();
            var seenSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddPackages(IEnumerable<global::Windows.ApplicationModel.Package> packages)
            {
                foreach (var p in packages)
                {
                    try
                    {
                        var package = new Package(p);
                        if (seenSids.Add(package.Sid))
                            resultList.Add(package);
                    }
                    catch { }
                }
            }

            AddPackages(pm.FindPackagesForUser(string.Empty));

            // The service runs as SYSTEM. Enumerating all registered packages lets it
            // migrate rules belonging to interactive users. Non-admin controllers may
            // not have this permission, so failure here is intentionally non-fatal.
            try { AddPackages(pm.FindPackages()); }
            catch { }

            return resultList;
        }

        public Package? FindPackage(string? sid)
        {
            if (string.IsNullOrEmpty(sid))
                return null;

            foreach (var package in Packages)
            {
                if (package.Sid.Equals(sid))
                    return package;
            }

            return null;
        }

        public Package? FindPackageForProcess(uint pid)
        {
            return FindPackage(ProcessManager.GetAppContainerSid(pid));
        }

        internal Package? FindPackageForExecutablePath(string? executablePath)
        {
            return FindPackageForExecutablePath(executablePath, out _);
        }

        private Package? FindPackageForExecutablePath(string? executablePath, out bool matchedTamperedPackage)
        {
            matchedTamperedPackage = false;
            if (!TryGetPackageFolderName(executablePath, out string packageFolder))
                return null;

            foreach (var package in Packages)
            {
                bool pathMatches = (!string.IsNullOrEmpty(package.InstallLocation)
                        && ExecutableSubject.IsPathWithinRoot(executablePath!, package.InstallLocation))
                    || string.Equals(packageFolder, package.FamilyName, StringComparison.OrdinalIgnoreCase)
                    || (packageFolder.StartsWith(package.Name + "_", StringComparison.OrdinalIgnoreCase)
                        && packageFolder.EndsWith("__" + package.PublisherId, StringComparison.OrdinalIgnoreCase));
                if (!pathMatches)
                    continue;

                if (package.Tampered == TamperedState.No)
                    return package;
                matchedTamperedPackage = true;
                return null;
            }

            return null;
        }

        internal AppContainerSubject? FindSubjectForExecutablePath(string? executablePath)
        {
            Package? package = FindPackageForExecutablePath(executablePath, out bool matchedTamperedPackage);
            if (package.HasValue)
                return new AppContainerSubject(package.Value);
            if (matchedTamperedPackage)
                return null;

            if (!TryGetPackageFolderName(executablePath, out string packageFolder)
                || !TryParsePackageFamilyName(packageFolder, out string packageName, out string publisherId, out string familyName)
                || !TryDeriveAppContainerSid(familyName, out string sid))
                return null;

            return new AppContainerSubject(sid, packageName, string.Empty, publisherId);
        }

        internal static bool TryDeriveAppContainerSid(string familyName, out string sid)
        {
            sid = string.Empty;
            if (string.IsNullOrWhiteSpace(familyName) || familyName.Length > 255)
                return false;

            SafeSidHandle? sidHandle = null;
            try
            {
                if (0 != Package.NativeMethods.DeriveAppContainerSidFromAppContainerName(familyName, out sidHandle))
                    return false;
                sid = sidHandle.GetStringSid() ?? string.Empty;
                return IsAppContainerSid(sid);
            }
            catch { return false; }
            finally { sidHandle?.Dispose(); }
        }

        internal static bool TryParsePackageFamilyName(string packageFolder, out string packageName,
            out string publisherId, out string familyName)
        {
            packageName = string.Empty;
            publisherId = string.Empty;
            familyName = string.Empty;
            if (string.IsNullOrWhiteSpace(packageFolder) || packageFolder.IndexOfAny(new[] { '*', '?', '\\', '/' }) >= 0)
                return false;

            int versionSeparator = -1;
            int searchFrom = 0;
            while ((searchFrom = packageFolder.IndexOf('_', searchFrom)) >= 0)
            {
                int tokenStart = searchFrom + 1;
                int tokenEnd = packageFolder.IndexOf('_', tokenStart);
                if (tokenEnd > tokenStart
                    && Version.TryParse(packageFolder.Substring(tokenStart, tokenEnd - tokenStart), out _))
                {
                    versionSeparator = searchFrom;
                    break;
                }
                ++searchFrom;
            }

            int publisherSeparator = packageFolder.LastIndexOf('_');
            if (publisherSeparator <= 0 || publisherSeparator == packageFolder.Length - 1)
                return false;

            packageName = versionSeparator > 0
                ? packageFolder.Substring(0, versionSeparator)
                : packageFolder.Substring(0, publisherSeparator);
            publisherId = packageFolder.Substring(publisherSeparator + 1);
            if (!IsPackageIdentityPart(packageName, 50) || !IsPackageIdentityPart(publisherId, 32))
                return false;

            familyName = packageName + "_" + publisherId;
            return true;
        }

        private static bool IsPackageIdentityPart(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength)
                return false;
            foreach (char c in value)
            {
                if (!char.IsLetterOrDigit(c) && c != '.' && c != '-')
                    return false;
            }
            return true;
        }

        internal static bool IsAppContainerSid(string? sid)
        {
            if (string.IsNullOrWhiteSpace(sid) || !sid!.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase))
                return false;

            try { return new SecurityIdentifier(sid).Value.Equals(sid, StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }

        private static bool TryGetPackageFolderName(string? executablePath, out string packageFolder)
        {
            packageFolder = string.Empty;
            if (string.IsNullOrWhiteSpace(executablePath) || NetworkPath.IsNetworkPath(executablePath!))
                return false;

            try
            {
                string programFiles = Environment.GetEnvironmentVariable("ProgramW6432")
                    ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string[] roots =
                {
                    Path.Combine(programFiles, "WindowsApps"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SystemApps")
                };

                string fullPath = Path.GetFullPath(executablePath);
                foreach (string root in roots)
                {
                    string fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
                    if (!ExecutableSubject.IsPathWithinRoot(fullPath, fullRoot))
                        continue;

                    string relative = fullPath.Substring(fullRoot.Length).TrimStart(Path.DirectorySeparatorChar);
                    int separator = relative.IndexOf(Path.DirectorySeparatorChar);
                    packageFolder = separator < 0 ? relative : relative.Substring(0, separator);
                    return !string.IsNullOrWhiteSpace(packageFolder);
                }
            }
            catch { }

            return false;
        }

        public IEnumerator<Package> GetEnumerator()
        {
            return ((IEnumerable<Package>)Packages).GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator()
        {
            return ((IEnumerable)Packages).GetEnumerator();
        }
    }
}
