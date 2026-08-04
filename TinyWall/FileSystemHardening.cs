using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace pylorak.TinyWall
{
    internal static class FileSystemHardening
    {
        private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
        private static readonly SecurityIdentifier AdministratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);

        internal static void SecureMachineDataDirectory()
        {
#if !DEBUG
            string root = Path.GetFullPath(Utils.AppDataPath);
            RejectReparsePoint(root);
            ApplyDirectoryAcl(root, allowUsersRead: true);

            var pending = new Stack<string>();
            pending.Push(root);
            while (pending.Count > 0)
            {
                string directory = pending.Pop();
                foreach (string entry in Directory.GetFileSystemEntries(directory))
                {
                    RejectReparsePoint(entry);
                    if ((File.GetAttributes(entry) & FileAttributes.Directory) != 0)
                    {
                        ApplyDirectoryAcl(entry, allowUsersRead: true);
                        pending.Push(entry);
                    }
                    else
                    {
                        ApplyFileAcl(entry, allowUsersRead: true);
                    }
                }
            }

            ApplyPrivateFileAclIfPresent(Path.Combine(root, "config"));
            ApplyPrivateFileAclIfPresent(Path.Combine(root, "pwd"));
#endif
        }

        internal static void ApplyPrivateFileAclIfPresent(string path)
        {
#if !DEBUG
            if (!File.Exists(path))
                return;
            string root = Path.GetFullPath(Utils.AppDataPath).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string fullPath = Path.GetFullPath(path);
            if (!fullPath.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                return;
            RejectReparsePoint(path);
            ApplyFileAcl(path, allowUsersRead: false);
#endif
        }

        private static void RejectReparsePoint(string path)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException($"Refusing reparse point in TinyWall machine-data path: {path}");
        }

        private static void ApplyDirectoryAcl(string path, bool allowUsersRead)
        {
            const InheritanceFlags inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var security = new DirectorySecurity();
            security.SetOwner(SystemSid);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(AdministratorsSid, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            if (allowUsersRead)
                security.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute, inheritance, PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(path, security);
        }

        private static void ApplyFileAcl(string path, bool allowUsersRead)
        {
            var security = new FileSecurity();
            security.SetOwner(SystemSid);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(AdministratorsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            if (allowUsersRead)
                security.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            File.SetAccessControl(path, security);
        }
    }
}
