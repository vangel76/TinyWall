using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.Serialization;
using System.Text.Json;
using System.Text.Json.Serialization;
using pylorak.Windows;
using pylorak.TinyWall.Parser;

namespace pylorak.TinyWall
{
    public class ExceptionSubjectConverter : PolymorphicJsonConverter<ExceptionSubject>
    {
        public override string DiscriminatorPropertyName => "SubjectType";

        public override ExceptionSubject? DeserializeDerived(ref Utf8JsonReader reader, int discriminator)
        {
            var ret = (SubjectType)discriminator switch
            {
                SubjectType.Global => (ExceptionSubject?)JsonSerializer.Deserialize<GlobalSubject>(ref reader, SourceGenerationContext.Default.GlobalSubject),
                SubjectType.AppContainer => (ExceptionSubject?)JsonSerializer.Deserialize<AppContainerSubject>(ref reader, SourceGenerationContext.Default.AppContainerSubject),
                SubjectType.Executable => (ExceptionSubject?)JsonSerializer.Deserialize<ExecutableSubject>(ref reader, SourceGenerationContext.Default.ExecutableSubject),
                SubjectType.Service => (ExceptionSubject?)JsonSerializer.Deserialize<ServiceSubject>(ref reader, SourceGenerationContext.Default.ServiceSubject),
                _ => throw new JsonException($"Tried to deserialize unsupported type with discriminator {(SubjectType)discriminator}."),
            };
            return ret;
        }

        public override void SerializeDerived(Utf8JsonWriter writer, ExceptionSubject value, JsonSerializerOptions options)
        {
            switch (value)
            {
                case GlobalSubject typedVal:
                    JsonSerializer.Serialize<GlobalSubject>(writer, typedVal, SourceGenerationContext.Default.GlobalSubject); break;
                case AppContainerSubject typedVal:
                    JsonSerializer.Serialize<AppContainerSubject>(writer, typedVal, SourceGenerationContext.Default.AppContainerSubject); break;
                case ServiceSubject typedVal:
                    JsonSerializer.Serialize<ServiceSubject>(writer, typedVal, SourceGenerationContext.Default.ServiceSubject); break;
                case ExecutableSubject typedVal:
                    JsonSerializer.Serialize<ExecutableSubject>(writer, typedVal, SourceGenerationContext.Default.ExecutableSubject); break;
                default:
                    throw new JsonException($"Tried to serialize unsupported type {value.GetType()}.");
            }
        }
    }

    public enum SubjectType
    {
        Invalid,
        Global,
        Executable,
        Service,
        AppContainer
    }

    // -----------------------------------------------------------------------

    [JsonConverter(typeof(ExceptionSubjectConverter))]
    [DataContract(Namespace = "TinyWall")]
    public abstract class ExceptionSubject : IEquatable<ExceptionSubject>
    {
        [JsonPropertyOrder(-1)]
        public abstract SubjectType SubjectType { get; }

        public abstract bool Equals(ExceptionSubject other);

        public override bool Equals(object obj)
        {
            if (obj == null)
                return false;

            if (obj is ExceptionSubject other)
                return Equals(other);
            else
                return false;
        }

        public override int GetHashCode()
        {
            throw new NotImplementedException();
        }

        public static ExceptionSubject Construct(string arg1, string? arg2 = null)
        {
            if (string.IsNullOrEmpty(arg1))
                throw new ArgumentException($"Argument {nameof(arg1)} may not be null or empty.");

            // Try GlobalSubject
            if (arg1.Equals("*"))
            {
                if (!string.IsNullOrEmpty(arg2))
                    throw new ArgumentException($"Argument {nameof(arg2)} may not be null or empty if {nameof(arg1)} is a wildcard.");
                return GlobalSubject.Instance;
            }

            // Try ExecutableSubject
            if (string.IsNullOrEmpty(arg2))
            {
                return new ExecutableSubject(arg1);
            }

            // Try ServiceSubject
            return new ServiceSubject(arg1, arg2!);
        }
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "TinyWall")]
    public class InvalidSubject : ExceptionSubject
    {
        public static InvalidSubject Instance { get; } = new InvalidSubject();

        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Invalid;
            }
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            return (other is InvalidSubject);
        }

        public override int GetHashCode()
        {
            return this.GetType().GetHashCode();
        }

        public override string ToString()
        {
            return "Invalid";
        }
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "TinyWall")]
    public class GlobalSubject : ExceptionSubject
    {
        public static GlobalSubject Instance { get; } = new GlobalSubject();

        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Global;
            }
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            return (other is GlobalSubject);
        }

        public override int GetHashCode()
        {
            return this.GetType().GetHashCode();
        }

        public override string ToString()
        {
            return "Global";
        }
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "TinyWall")]
    public class ExecutableSubject : ExceptionSubject
    {
        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Executable;
            }
        }

        [DataMember(EmitDefaultValue = false)]
        public string ExecutablePath { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? ExpectedSha256 { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? ExpectedPublisherKeySha256 { get; private set; }

        // Signed applications sometimes install each release in a sibling directory
        // (for example app-1.2.3). These fields describe that layout without accepting
        // arbitrary wildcard paths. They are never populated for unsigned files.
        [DataMember(EmitDefaultValue = false)]
        public string? TrustedPathRoot { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? VersionDirectoryPrefix { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? VersionDirectorySuffix { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? RelativeExecutablePath { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? ExpectedOriginalFileName { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? MinimumTrustedVersion { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string? MinimumTrustedFileVersion { get; private set; }

        [JsonIgnore]
        public string ExecutableName
        {
            get { return System.IO.Path.GetFileName(ExecutablePath); }
        }

        [JsonConstructor]
        public ExecutableSubject(string executablePath, string? expectedSha256 = null, string? expectedPublisherKeySha256 = null,
            string? trustedPathRoot = null, string? versionDirectoryPrefix = null, string? versionDirectorySuffix = null,
            string? relativeExecutablePath = null, string? expectedOriginalFileName = null, string? minimumTrustedVersion = null,
            string? minimumTrustedFileVersion = null)
        {
            this.ExecutablePath = executablePath;
            ExpectedSha256 = expectedSha256;
            ExpectedPublisherKeySha256 = expectedPublisherKeySha256;
            TrustedPathRoot = trustedPathRoot;
            VersionDirectoryPrefix = versionDirectoryPrefix;
            VersionDirectorySuffix = versionDirectorySuffix;
            RelativeExecutablePath = relativeExecutablePath;
            ExpectedOriginalFileName = expectedOriginalFileName;
            MinimumTrustedVersion = minimumTrustedVersion;
            MinimumTrustedFileVersion = minimumTrustedFileVersion;
        }

        private string? _HashSha1;
        [JsonIgnore]
        public string HashSha1
        {
            get
            {
                _HashSha1 ??= Hasher.HashFileSha1(this.ExecutablePath);
                return _HashSha1;
            }
        }

        private string? _CertPublicKeySha256;
        [JsonIgnore]
        public string? CertPublicKeySha256
        {
            get
            {
                if (_CertPublicKeySha256 is null)
                {
                    try
                    {
                        using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(this.ExecutablePath));
                        _CertPublicKeySha256 = Hasher.HashBytes(cert.GetPublicKey());
                    }
                    catch { }
                }
                return _CertPublicKeySha256;
            }
        }

        public bool CaptureCurrentIdentity()
        {
            if (!string.IsNullOrEmpty(ExpectedSha256) || !string.IsNullOrEmpty(ExpectedPublisherKeySha256))
                return false;

            string resolvedPath = ResolvePath(ExecutablePath);
            if (!System.IO.File.Exists(resolvedPath))
                return false;

            var resolved = new ExecutableSubject(resolvedPath);
            if (resolved.IsSigned && resolved.CertValid && !string.IsNullOrEmpty(resolved.CertPublicKeySha256))
            {
                ExpectedPublisherKeySha256 = resolved.CertPublicKeySha256;
                CaptureSignedPathDescriptor(resolvedPath);
            }
            else
                ExpectedSha256 = Hasher.HashFile(resolvedPath);
            return true;
        }

        private void CaptureSignedPathDescriptor(string resolvedPath)
        {
            try
            {
                try
                {
                    FileVersionInfo versionInfo = FileVersionInfo.GetVersionInfo(resolvedPath);
                    ExpectedOriginalFileName = versionInfo.OriginalFilename;
                    if (Version.TryParse(versionInfo.FileVersion, out Version? fileVersion) && fileVersion is not null)
                        MinimumTrustedFileVersion = fileVersion.ToString();
                }
                catch { }

                DirectoryInfo? versionDir = Directory.GetParent(resolvedPath);
                for (int depth = 0; (depth < 4) && (versionDir?.Parent is not null); ++depth, versionDir = versionDir.Parent)
                {
                    if (!TrySplitVersionedDirectoryName(versionDir.Name, out string prefix, out string suffix, out Version version))
                        continue;

                    string root = Path.GetFullPath(versionDir.Parent.FullName).TrimEnd(Path.DirectorySeparatorChar);
                    string versionPath = Path.GetFullPath(versionDir.FullName).TrimEnd(Path.DirectorySeparatorChar);
                    if (!IsSafeRefreshRoot(root) || !IsPathWithinRoot(versionPath, root))
                        return;

                    string relative = resolvedPath.Substring(versionPath.Length).TrimStart(Path.DirectorySeparatorChar);
                    if (string.IsNullOrEmpty(relative) || Path.IsPathRooted(relative) || relative.Contains(".."))
                        return;

                    TrustedPathRoot = root;
                    VersionDirectoryPrefix = prefix;
                    VersionDirectorySuffix = suffix;
                    RelativeExecutablePath = relative;
                    MinimumTrustedVersion = version.ToString();
                    return;
                }
            }
            catch
            {
                // Identity pinning still succeeds. Only automatic path refresh is disabled.
            }
        }

        internal bool EnsureSignedPathDescriptor()
        {
            if (string.IsNullOrEmpty(ExpectedPublisherKeySha256)
                || !string.IsNullOrEmpty(TrustedPathRoot))
                return false;

            CaptureSignedPathDescriptor(ResolvePath(ExecutablePath));
            return !string.IsNullOrEmpty(TrustedPathRoot);
        }

        internal bool TryRefreshVersionedPath()
        {
            if (string.IsNullOrEmpty(ExpectedPublisherKeySha256)
                || string.IsNullOrEmpty(TrustedPathRoot)
                || VersionDirectoryPrefix is null
                || VersionDirectorySuffix is null
                || string.IsNullOrEmpty(RelativeExecutablePath)
                || !Version.TryParse(MinimumTrustedVersion, out Version minimumVersion))
                return false;

            string root;
            try { root = Path.GetFullPath(TrustedPathRoot).TrimEnd(Path.DirectorySeparatorChar); }
            catch { return false; }

            if (!IsSafeRefreshRoot(root) || !Directory.Exists(root) || HasReparsePoint(root))
                return false;

            var candidates = new List<(Version Version, string Path)>();
            try
            {
                int inspected = 0;
                foreach (string directory in Directory.EnumerateDirectories(root))
                {
                    if (++inspected > 512)
                        return false;

                    string directoryName = Path.GetFileName(directory);
                    if (!TrySplitVersionedDirectoryName(directoryName, out string prefix, out string suffix, out Version version)
                        || !string.Equals(prefix, VersionDirectoryPrefix, StringComparison.OrdinalIgnoreCase)
                        || !string.Equals(suffix, VersionDirectorySuffix, StringComparison.OrdinalIgnoreCase)
                        || version < minimumVersion
                        || HasReparsePoint(directory))
                        continue;

                    string candidate = Path.GetFullPath(Path.Combine(directory, RelativeExecutablePath));
                    if (!IsPathWithinRoot(candidate, directory)
                        || !File.Exists(candidate)
                        || HasReparsePointBetween(directory, candidate))
                        continue;

                    var identity = new ExecutableSubject(candidate);
                    if (!identity.IsSigned || !identity.CertValid
                        || !string.Equals(ExpectedPublisherKeySha256, identity.CertPublicKeySha256, StringComparison.OrdinalIgnoreCase))
                        continue;

                    string? originalName = null;
                    Version? candidateFileVersion = null;
                    try
                    {
                        FileVersionInfo versionInfo = FileVersionInfo.GetVersionInfo(candidate);
                        originalName = versionInfo.OriginalFilename;
                        Version.TryParse(versionInfo.FileVersion, out candidateFileVersion);
                    }
                    catch { }
                    if (!string.IsNullOrEmpty(ExpectedOriginalFileName)
                        && !string.Equals(ExpectedOriginalFileName, originalName, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (Version.TryParse(MinimumTrustedFileVersion, out Version? minimumFileVersion)
                        && minimumFileVersion is not null
                        && (candidateFileVersion is null || candidateFileVersion < minimumFileVersion))
                        continue;

                    candidates.Add((version, candidate));
                }
            }
            catch { return false; }

            if (candidates.Count == 0)
                return false;

            candidates.Sort((left, right) => right.Version.CompareTo(left.Version));
            string selectedPath = candidates[0].Path;
            if (string.Equals(Path.GetFullPath(ResolvePath(ExecutablePath)), selectedPath, StringComparison.OrdinalIgnoreCase))
                return false;

            ExecutablePath = selectedPath;
            MinimumTrustedVersion = candidates[0].Version.ToString();
            try
            {
                if (Version.TryParse(FileVersionInfo.GetVersionInfo(selectedPath).FileVersion, out Version? fileVersion)
                    && fileVersion is not null)
                    MinimumTrustedFileVersion = fileVersion.ToString();
            }
            catch { }
            _HashSha1 = null;
            _CertPublicKeySha256 = null;
            _CertSubject = null;
            _CertStatus = null;
            return true;
        }

        internal static bool TrySplitVersionedDirectoryName(string name, out string prefix, out string suffix, out Version version)
        {
            prefix = string.Empty;
            suffix = string.Empty;
            version = new Version(0, 0);

            for (int start = 0; start < name.Length; ++start)
            {
                if (!char.IsDigit(name[start]))
                    continue;

                int end = start;
                bool hasDot = false;
                while (end < name.Length && (char.IsDigit(name[end]) || name[end] == '.'))
                {
                    hasDot |= name[end] == '.';
                    ++end;
                }

                while ((end > start) && name[end - 1] == '.')
                    --end;

                string token = name.Substring(start, end - start);
                if (hasDot && Version.TryParse(token, out Version? parsed) && parsed is not null)
                {
                    prefix = name.Substring(0, start);
                    suffix = name.Substring(end);
                    version = parsed;
                    return true;
                }

                start = Math.Max(start, end - 1);
            }

            return false;
        }

        internal static bool IsPathWithinRoot(string path, string root)
        {
            try
            {
                string fullPath = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
                string fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
                return fullPath.Length > fullRoot.Length
                    && fullPath.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        internal void ValidateIdentityMetadata()
        {
            if (string.IsNullOrWhiteSpace(ExecutablePath) || ExecutablePath.Length > 32767)
                throw new InvalidDataException("Invalid executable path.");
            if (!IsOptionalSha256(ExpectedSha256) || !IsOptionalSha256(ExpectedPublisherKeySha256))
                throw new InvalidDataException("Invalid executable identity hash.");
            if (!string.IsNullOrEmpty(ExpectedSha256) && !string.IsNullOrEmpty(ExpectedPublisherKeySha256))
                throw new InvalidDataException("Executable identity has conflicting pins.");

            bool hasRefreshMetadata = !string.IsNullOrEmpty(TrustedPathRoot)
                || VersionDirectoryPrefix is not null
                || VersionDirectorySuffix is not null
                || !string.IsNullOrEmpty(RelativeExecutablePath)
                || !string.IsNullOrEmpty(MinimumTrustedVersion);
            if (!hasRefreshMetadata)
                return;

            if (string.IsNullOrEmpty(ExpectedPublisherKeySha256)
                || string.IsNullOrWhiteSpace(TrustedPathRoot)
                || VersionDirectoryPrefix is null
                || VersionDirectorySuffix is null
                || string.IsNullOrWhiteSpace(RelativeExecutablePath))
                throw new InvalidDataException("Incomplete executable path-refresh metadata.");

            string trustedRoot = TrustedPathRoot!;
            string directoryPrefix = VersionDirectoryPrefix;
            string directorySuffix = VersionDirectorySuffix;
            string relativePath = RelativeExecutablePath!;
            if (trustedRoot.Length > 32767
                || !IsSafeRefreshRoot(trustedRoot)
                || directoryPrefix.Length > 255
                || directorySuffix.Length > 255
                || relativePath.Length > 32767
                || Path.IsPathRooted(relativePath)
                || directoryPrefix.IndexOfAny(new[] { '*', '?', '\\', '/' }) >= 0
                || directorySuffix.IndexOfAny(new[] { '*', '?', '\\', '/' }) >= 0
                || relativePath.IndexOfAny(new[] { '*', '?' }) >= 0
                || HasParentTraversal(relativePath)
                || !Version.TryParse(MinimumTrustedVersion, out _)
                || (!string.IsNullOrEmpty(MinimumTrustedFileVersion) && !Version.TryParse(MinimumTrustedFileVersion, out _))
                || (!string.IsNullOrEmpty(ExpectedOriginalFileName)
                    && (ExpectedOriginalFileName!.Length > 255
                        || !string.Equals(Path.GetFileName(ExpectedOriginalFileName), ExpectedOriginalFileName, StringComparison.Ordinal))))
                throw new InvalidDataException("Invalid executable path-refresh metadata.");
        }

        private static bool IsOptionalSha256(string? value)
        {
            if (string.IsNullOrEmpty(value))
                return true;
            if (value!.Length != 64)
                return false;
            foreach (char c in value)
            {
                if (!Uri.IsHexDigit(c))
                    return false;
            }
            return true;
        }

        private static bool HasParentTraversal(string relativePath)
        {
            foreach (string part in relativePath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (part == "..")
                    return true;
            }
            return false;
        }

        private static bool IsSafeRefreshRoot(string root)
        {
            if (string.IsNullOrWhiteSpace(root) || NetworkPath.IsNetworkPath(root))
                return false;

            string? pathRoot = Path.GetPathRoot(root)?.TrimEnd(Path.DirectorySeparatorChar);
            return !string.IsNullOrEmpty(pathRoot)
                && !string.Equals(root.TrimEnd(Path.DirectorySeparatorChar), pathRoot, StringComparison.OrdinalIgnoreCase);
        }

        private static bool HasReparsePoint(string path)
        {
            try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
            catch { return true; }
        }

        private static bool HasReparsePointBetween(string root, string path)
        {
            if (!IsPathWithinRoot(path, root))
                return true;

            try
            {
                string current = Path.GetDirectoryName(path) ?? string.Empty;
                string fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
                while (current.Length >= fullRoot.Length)
                {
                    if (HasReparsePoint(current))
                        return true;
                    if (string.Equals(current.TrimEnd(Path.DirectorySeparatorChar), fullRoot, StringComparison.OrdinalIgnoreCase))
                        return false;
                    current = Directory.GetParent(current)?.FullName ?? string.Empty;
                }
            }
            catch { }
            return true;
        }

        public bool MatchesCapturedIdentity()
        {
            if (string.IsNullOrEmpty(ExpectedSha256) && string.IsNullOrEmpty(ExpectedPublisherKeySha256))
                return true;

            string resolvedPath = ResolvePath(ExecutablePath);
            if (!System.IO.File.Exists(resolvedPath))
                return false;

            if (!string.IsNullOrEmpty(ExpectedPublisherKeySha256))
            {
                var resolved = new ExecutableSubject(resolvedPath);
                return resolved.IsSigned && resolved.CertValid &&
                       string.Equals(ExpectedPublisherKeySha256, resolved.CertPublicKeySha256, StringComparison.OrdinalIgnoreCase);
            }

            return string.Equals(ExpectedSha256, Hasher.HashFile(resolvedPath), StringComparison.OrdinalIgnoreCase);
        }

        private string? _CertSubject;
        [JsonIgnore]
        public string? CertSubject
        {
            get
            {
                if (_CertSubject is null)
                {
                    try
                    {
                        X509Certificate cert = X509Certificate.CreateFromSignedFile(this.ExecutablePath);
                        _CertSubject = cert.Subject;
                    }
                    catch { }
                }
                return _CertSubject;
            }
        }

        private WinTrust.VerifyResult? _CertStatus;
        [JsonIgnore]
        public bool CertValid
        {
            get
            {
                if (!_CertStatus.HasValue)
                {
                    _CertStatus = WinTrust.VerifyFileAuthenticode(this.ExecutablePath);
                }
                return WinTrust.VerifyResult.SIGNATURE_VALID == _CertStatus;
            }
        }

        [JsonIgnore]
        public bool IsSigned
        {
            get
            {
                if (!_CertStatus.HasValue)
                {
                    _CertStatus = WinTrust.VerifyFileAuthenticode(this.ExecutablePath);
                }
                return WinTrust.VerifyResult.SIGNATURE_MISSING != _CertStatus;
            }
        }

        public static string ResolvePath(string path)
        {
            string ret = path;
            ret = Environment.ExpandEnvironmentVariables(RecursiveParser.ResolveString(ret));
            if (NetworkPath.IsNetworkPath(ret))
            {
                if (!NetworkPath.IsUncPath(ret))
                {
                    try
                    {
                        ret = NetworkPath.GetUncPath(ret);
                    }
                    catch { }
                }
            }

            return ret;
        }

        public virtual ExecutableSubject ToResolved()
        {
            return new ExecutableSubject(ResolvePath(ExecutablePath), ExpectedSha256, ExpectedPublisherKeySha256,
                TrustedPathRoot, VersionDirectoryPrefix, VersionDirectorySuffix, RelativeExecutablePath,
                ExpectedOriginalFileName, MinimumTrustedVersion, MinimumTrustedFileVersion);
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            if (other is ExecutableSubject o)
                return string.Equals(ExecutablePath, o.ExecutablePath, StringComparison.OrdinalIgnoreCase);
            else
                return false;
        }

        public override int GetHashCode()
        {
            unchecked
            {
                const int OFFSET_BASIS = unchecked((int)2166136261u);
                const int FNV_PRIME = 16777619;

                int hash = OFFSET_BASIS;
                if (null != ExecutablePath)
                    hash = (hash ^ ExecutablePath.GetHashCode()) * FNV_PRIME;

                return hash;
            }
        }

        public override string ToString()
        {
            return ExecutableName;
        }
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "TinyWall")]
    public class ServiceSubject : ExecutableSubject
    {
        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Service;
            }
        }

        [DataMember(EmitDefaultValue = false)]
        public string ServiceName { get; private set; }

        [JsonConstructor]
        public ServiceSubject(string executablePath, string serviceName, string? expectedSha256 = null, string? expectedPublisherKeySha256 = null) :
            base(executablePath, expectedSha256, expectedPublisherKeySha256)
        {
            if (string.IsNullOrEmpty(serviceName))
                throw new ArgumentException($"Argument {nameof(serviceName)} may not be null or empty.");

            this.ServiceName = serviceName;
        }

        public override ExecutableSubject ToResolved()
        {
            return new ServiceSubject(ResolvePath(ExecutablePath), ServiceName, ExpectedSha256, ExpectedPublisherKeySha256);
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            if (!base.Equals(other))
                return false;

            if (other is ServiceSubject o)
                return string.Equals(ServiceName, o.ServiceName, StringComparison.OrdinalIgnoreCase);
            else
                return false;
        }

        public override int GetHashCode()
        {
            unchecked
            {
                const int OFFSET_BASIS = unchecked((int)2166136261u);
                const int FNV_PRIME = 16777619;

                int hash = OFFSET_BASIS;
                if (null != ExecutablePath)
                    hash = (hash ^ ExecutablePath.GetHashCode()) * FNV_PRIME;
                if (null != ServiceName)
                    hash = (hash ^ ServiceName.GetHashCode()) * FNV_PRIME;

                return hash;
            }
        }

        public override string ToString()
        {
            return $"{ServiceName} ({ExecutableName})";
        }
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "TinyWall")]
    public class AppContainerSubject : ExceptionSubject
    {
        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.AppContainer;
            }
        }

        [DataMember(EmitDefaultValue = false)]
        public string Sid { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string DisplayName { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string Publisher { get; private set; }

        [DataMember(EmitDefaultValue = false)]
        public string PublisherId { get; private set; }

        [JsonConstructor]
        public AppContainerSubject(string sid, string displayName, string publisher, string publisherId)
        {
            this.Sid = sid;
            this.DisplayName = displayName;
            this.Publisher = publisher;
            this.PublisherId = publisherId;
        }

        public AppContainerSubject(UwpPackageList.Package package) :
            this(package.Sid, package.Name, package.Publisher, package.PublisherId)
        { }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            if (other is AppContainerSubject o)
                return string.Equals(Sid, o.Sid, StringComparison.OrdinalIgnoreCase);
            else
                return false;
        }

        public override int GetHashCode()
        {
            unchecked
            {
                const int OFFSET_BASIS = unchecked((int)2166136261u);
                const int FNV_PRIME = 16777619;

                int hash = OFFSET_BASIS;
                if (null != Sid)
                    hash = (hash ^ Sid.GetHashCode()) * FNV_PRIME;

                return hash;
            }
        }

        public override string ToString()
        {
            return DisplayName;
        }
    }

    // -----------------------------------------------------------------------
}
