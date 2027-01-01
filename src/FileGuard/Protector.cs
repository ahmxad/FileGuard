using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace FileGuard
{
    /// <summary>
    /// Puts protection on files and takes it off. Everything here is a permission change that
    /// Windows enforces by itself; no FileGuard process has to be running for it to hold.
    /// </summary>
    internal static class Protector
    {
        private const uint SetAccess = Native.ReadControl | Native.WriteDac | Native.WriteOwner | Native.SystemSecurity | Native.ReadAttributes;
        private const uint AllInfo = Native.OwnerInfo | Native.GroupInfo | Native.DaclInfo | Native.SaclInfo;
        private const uint LockInfo = Native.OwnerInfo | Native.DaclInfo | Native.SaclInfo;
        private const int DeleteChild = 0x40;

        // Each level holds a handle and a stack frame, so depth needs a bound.
        private const int MaxDepth = 400;

        // SYSTEM: full control. Users and Administrators: read and execute. Failed deletes are audited.
        private const string LockFormat = "O:SYD:P(A;{0};FA;;;SY)(A;{0};0x1200a9;;;BU)(A;{0};0x1200a9;;;BA)S:(AU;{0}FA;SD;;;WD)";
        private static readonly RawSecurityDescriptor FolderLock = new RawSecurityDescriptor(string.Format(LockFormat, "OICI"));
        private static readonly RawSecurityDescriptor FileLock = new RawSecurityDescriptor(string.Format(LockFormat, ""));

        private static readonly SecurityIdentifier Everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);

        private delegate void Visitor(string path, SafeFileHandle handle, Native.FileInfo info);

        /// <summary>
        /// Writes the current permissions of every item to <paramref name="backup"/>, changing nothing.
        /// Refuses hard links, because locking one would also lock the same file elsewhere.
        /// </summary>
        public static int Save(string root, TextWriter backup)
        {
            int count = 0;
            Walk(root, delegate (string path, SafeFileHandle handle, Native.FileInfo info)
            {
                count++;
                RawSecurityDescriptor security = Native.GetSecurity(handle, AllInfo, path);
                // A lock left by an earlier installation is not an original permission.
                if (IsSame(security, info.IsFolder ? FolderLock : FileLock)) return;
                CheckNotShared(path, info);
                // An empty audit list is written in a form that older Windows versions may not read back.
                AccessControlSections sections = security.SystemAcl == null ? AccessControlSections.All & ~AccessControlSections.Audit : AccessControlSections.All;
                backup.WriteLine(security.GetSddlForm(sections) + "\t" + path.Substring(root.Length));
            }, null);
            return count;
        }

        /// <summary>Locks the item and everything in it. Safe to repeat, so an interrupted run can be finished.</summary>
        public static void Lock(string root)
        {
            Walk(root, delegate (string path, SafeFileHandle handle, Native.FileInfo info)
            {
                RawSecurityDescriptor wanted = info.IsFolder ? FolderLock : FileLock;
                if (IsSame(Native.GetSecurity(handle, LockInfo, path), wanted)) return;
                CheckNotShared(path, info);
                Native.SetSecurity(handle, LockInfo, wanted, path);
            }, null);
        }

        public static bool IsLocked(string path)
        {
            using (SafeFileHandle handle = Native.Open(path, SetAccess, Native.ShareAll))
            {
                RawSecurityDescriptor wanted = Native.GetInfo(handle, path).IsFolder ? FolderLock : FileLock;
                return IsSame(Native.GetSecurity(handle, LockInfo, path), wanted);
            }
        }

        /// <summary>
        /// Puts the saved permissions back. Items added since then get what their folder gives new files.
        /// Works from the deepest item up, so users cannot swap anything in a folder still being restored.
        /// </summary>
        public static void Restore(string root, TextReader backup)
        {
            Dictionary<string, RawSecurityDescriptor> parsed = new Dictionary<string, RawSecurityDescriptor>();
            Dictionary<string, RawSecurityDescriptor> saved = new Dictionary<string, RawSecurityDescriptor>(StringComparer.OrdinalIgnoreCase);
            for (string line = backup.ReadLine(); line != null; line = backup.ReadLine())
            {
                int tab = line.IndexOf('\t');
                string sddl = line.Substring(0, tab);
                RawSecurityDescriptor security;
                if (!parsed.TryGetValue(sddl, out security)) parsed[sddl] = security = ForRestore(sddl);
                saved[line.Substring(tab + 1)] = security;
            }

            List<string> added = new List<string>();
            Walk(root, null, delegate (string path, SafeFileHandle handle, Native.FileInfo info)
            {
                RawSecurityDescriptor security;
                if (saved.TryGetValue(path.Substring(root.Length), out security)) Native.SetSecurity(handle, AllInfo, security, path);
                else added.Add(path);
            });

            SecurityIdentifier owner;
            using (SafeFileHandle handle = Native.Open(root, SetAccess, Native.ShareAll)) owner = Native.GetSecurity(handle, AllInfo, root).Owner;
            if (owner.IsWellKnown(WellKnownSidType.LocalSystemSid)) owner = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            added.Reverse();
            foreach (string path in added)
            {
                using (SafeFileHandle handle = Native.Open(path, SetAccess, Native.ShareAll)) Release(path, handle, Native.GetInfo(handle, path), owner);
            }
        }

        /// <summary>Gives an item that has left a protected folder normal permissions and a normal owner.</summary>
        public static void Release(string root, SecurityIdentifier owner)
        {
            Walk(root, delegate (string path, SafeFileHandle handle, Native.FileInfo info) { Release(path, handle, info, owner); }, null);
        }

        private static void Release(string path, SafeFileHandle handle, Native.FileInfo info, SecurityIdentifier owner)
        {
            CheckNotShared(path, info);
            RawSecurityDescriptor noAudit = new RawSecurityDescriptor("S:");
            Native.SetSecurity(handle, Native.SaclInfo, noAudit, path);
            byte[] sid = new byte[owner.BinaryLength];
            owner.GetBinaryForm(sid, 0);
            Native.InheritSecurity(handle, sid, path);
        }

        /// <summary>
        /// Holds the item open so that it, and every folder above it, cannot be renamed or deleted.
        /// This adds to the permissions; it ends when the handle closes.
        /// </summary>
        public static SafeFileHandle Pin(string path)
        {
            return Native.Open(path, Native.ReadData, Native.ShareRead | Native.ShareWrite);
        }

        /// <summary>
        /// "Delete child" on a folder allows deleting items whatever their own permissions say.
        /// Denying it on the parent leaves each item's own delete permission in charge.
        /// </summary>
        public static void GuardParent(string parent)
        {
            EditParent(parent, true);
        }

        public static void UnguardParent(string parent)
        {
            EditParent(parent, false);
        }

        private static void EditParent(string parent, bool guard)
        {
            using (SafeFileHandle handle = Native.Open(parent, Native.ReadControl | Native.WriteDac, Native.ShareAll))
            {
                RawSecurityDescriptor security = Native.GetSecurity(handle, Native.DaclInfo, parent);
                RawAcl acl = security.DiscretionaryAcl;
                if (acl == null)
                {
                    // No list at all means everyone may do everything. Say so explicitly before adding a denial.
                    acl = new RawAcl(GenericAcl.AclRevision, 2);
                    acl.InsertAce(0, new CommonAce(AceFlags.ContainerInherit | AceFlags.ObjectInherit, AceQualifier.AccessAllowed, 0x1F01FF, Everyone, false, null));
                }

                CommonAce rule = new CommonAce(AceFlags.None, AceQualifier.AccessDenied, DeleteChild, Everyone, false, null);
                int found = -1;
                for (int i = 0; i < acl.Count; i++) if (acl[i].Equals(rule)) found = i;
                if (guard == (found >= 0)) return;
                if (guard) acl.InsertAce(0, rule);
                else acl.RemoveAce(found);

                security.DiscretionaryAcl = acl;
                security.SetFlags(KeepInherited(security.ControlFlags | ControlFlags.DiscretionaryAclPresent));
                Native.SetSecurity(handle, Native.DaclInfo, security, parent);
            }
        }

        private static RawSecurityDescriptor ForRestore(string sddl)
        {
            RawSecurityDescriptor security = new RawSecurityDescriptor(sddl);
            security.SetFlags(KeepInherited(security.ControlFlags));
            return security;
        }

        // Windows keeps the "auto-inherited" mark only if the matching request bit is set as well.
        private static ControlFlags KeepInherited(ControlFlags flags)
        {
            if ((flags & ControlFlags.DiscretionaryAclAutoInherited) != 0) flags |= ControlFlags.DiscretionaryAclAutoInheritRequired;
            if ((flags & ControlFlags.SystemAclAutoInherited) != 0) flags |= ControlFlags.SystemAclAutoInheritRequired;
            return flags;
        }

        private static bool IsSame(RawSecurityDescriptor actual, RawSecurityDescriptor wanted)
        {
            return actual.Owner == wanted.Owner
                && (actual.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0
                && IsSame(actual.DiscretionaryAcl, wanted.DiscretionaryAcl)
                && IsSame(actual.SystemAcl, wanted.SystemAcl);
        }

        private static bool IsSame(RawAcl actual, RawAcl wanted)
        {
            if (actual == null || actual.Count != wanted.Count) return false;
            for (int i = 0; i < wanted.Count; i++) if (!actual[i].Equals(wanted[i])) return false;
            return true;
        }

        private static void CheckNotShared(string path, Native.FileInfo info)
        {
            if (info.Links > 1 && (info.Attributes & FileAttributes.Directory) == 0)
                throw new GuardException("This file also exists under another name (a hard link), so it cannot be handled safely: " + path);
        }

        /// <summary>
        /// Visits an item and everything below it. Links are visited but not followed. Each folder is held
        /// open while its contents are visited, so the path cannot be redirected on the way.
        /// </summary>
        private static void Walk(string path, Visitor before, Visitor after)
        {
            Walk(path, Native.GetInfo(path).IsFolder, before, after, 0);
        }

        private static void Walk(string path, bool isFolder, Visitor before, Visitor after, int depth)
        {
            if (depth > MaxDepth) throw new GuardException("Folders are nested too deeply here: " + path);

            uint access = SetAccess | (isFolder ? Native.ReadData : 0);
            uint share = isFolder ? Native.ShareRead | Native.ShareWrite : Native.ShareAll;
            using (SafeFileHandle handle = Native.Open(path, access, share))
            {
                Native.FileInfo info = Native.GetInfo(handle, path);
                if (info.IsFolder != isFolder) throw new GuardException("This changed while FileGuard was working on it. Try again: " + path);

                if (before != null) before(path, handle, info);
                if (isFolder)
                {
                    foreach (Native.Entry child in Native.Children(path))
                        Walk(Paths.Join(path, child.Name), child.IsFolder, before, after, depth + 1);
                }
                if (after != null) after(path, handle, info);
            }
        }
    }
}
