using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace FileGuard
{
    /// <summary>
    /// Windows file calls. .NET 3.5 cannot open paths over 260 characters, and it follows links,
    /// so file work goes through here. Paths are plain ("C:\x") outside this class.
    /// </summary>
    internal static class Native
    {
        public const uint ReadData = 0x1;
        public const uint WriteData = 0x2;
        public const uint AppendData = 0x4;
        public const uint ReadAttributes = 0x80;
        public const uint WriteAttributes = 0x100;
        public const uint Delete = 0x10000;
        public const uint ReadControl = 0x20000;
        public const uint WriteDac = 0x40000;
        public const uint WriteOwner = 0x80000;
        public const uint Synchronize = 0x100000;
        public const uint SystemSecurity = 0x1000000;

        public const uint ShareRead = 1;
        public const uint ShareWrite = 2;
        public const uint ShareDelete = 4;
        public const uint ShareAll = ShareRead | ShareWrite | ShareDelete;

        public const uint CreateNew = 1;
        public const uint OpenExisting = 3;

        private const uint BackupSemantics = 0x02000000;
        private const uint OpenReparsePoint = 0x00200000;

        public const uint OwnerInfo = 1;
        public const uint GroupInfo = 2;
        public const uint DaclInfo = 4;
        public const uint SaclInfo = 8;
        private const uint ProtectedDacl = 0x80000000;
        private const uint UnprotectedDacl = 0x20000000;

        private const int ErrorFileNotFound = 2;
        private const int ErrorNoMoreFiles = 18;

        public struct FileInfo
        {
            public FileAttributes Attributes;
            public uint Links;
            public long Size;

            public bool IsLink { get { return (Attributes & FileAttributes.ReparsePoint) != 0; } }

            /// <summary>A real folder. Junctions and folder links do not count.</summary>
            public bool IsFolder { get { return !IsLink && (Attributes & FileAttributes.Directory) != 0; } }
        }

        public struct Entry
        {
            public string Name;
            public FileAttributes Attributes;

            public bool IsLink { get { return (Attributes & FileAttributes.ReparsePoint) != 0; } }
            public bool IsFolder { get { return !IsLink && (Attributes & FileAttributes.Directory) != 0; } }
        }

        public static string Long(string path)
        {
            if (path.StartsWith(@"\\?\")) return path;
            return path.StartsWith(@"\\") ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
        }

        public static Win32Exception Error(string path)
        {
            return Error(path, Marshal.GetLastWin32Error());
        }

        public static Win32Exception Error(string path, int code)
        {
            return new Win32Exception(code, new Win32Exception(code).Message + " (" + path + ")");
        }

        /// <summary>Opens a file or folder. Links are opened themselves, never followed.</summary>
        public static SafeFileHandle Open(string path, uint access, uint share)
        {
            return Open(path, access, share, OpenExisting, false);
        }

        public static SafeFileHandle Open(string path, uint access, uint share, uint disposition, bool followLinks)
        {
            uint flags = BackupSemantics | (followLinks ? 0 : OpenReparsePoint);
            SafeFileHandle handle = CreateFileW(Long(path), access | Synchronize, share, IntPtr.Zero, disposition, flags, IntPtr.Zero);
            if (handle.IsInvalid) throw Error(path);
            return handle;
        }

        public static FileInfo GetInfo(SafeFileHandle handle, string path)
        {
            ByHandleInfo info;
            if (!GetFileInformationByHandle(handle, out info)) throw Error(path);
            return new FileInfo
            {
                Attributes = (FileAttributes)info.Attributes,
                Links = info.Links,
                Size = ((long)info.SizeHigh << 32) | info.SizeLow
            };
        }

        public static FileInfo GetInfo(string path)
        {
            using (SafeFileHandle handle = Open(path, ReadAttributes, ShareAll)) return GetInfo(handle, path);
        }

        public static bool Exists(string path)
        {
            return GetFileAttributesW(Long(path)) != 0xFFFFFFFF;
        }

        /// <summary>The real path: links, short names, mapped drives and letter case resolved.</summary>
        public static string FinalPath(SafeFileHandle handle, string path)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            if (length == 0) throw Error(path);
            string result = buffer.ToString();
            if (result.StartsWith(@"\\?\UNC\")) return @"\\" + result.Substring(8);
            return result.StartsWith(@"\\?\") ? result.Substring(4) : result;
        }

        public static string FullPath(string path)
        {
            StringBuilder buffer = new StringBuilder(32768);
            if (GetFullPathNameW(path, (uint)buffer.Capacity, buffer, IntPtr.Zero) == 0) throw Error(path);
            return buffer.ToString();
        }

        public static List<Entry> Children(string folder)
        {
            List<Entry> result = new List<Entry>();
            FindData data;
            IntPtr find = FindFirstFileW(Long(folder).TrimEnd('\\') + @"\*", out data);
            if (find == new IntPtr(-1))
            {
                if (Marshal.GetLastWin32Error() == ErrorFileNotFound) return result;
                throw Error(folder);
            }
            try
            {
                do
                {
                    if (data.Name != "." && data.Name != "..")
                        result.Add(new Entry { Name = data.Name, Attributes = (FileAttributes)data.Attributes });
                }
                while (FindNextFileW(find, out data));
                int error = Marshal.GetLastWin32Error();
                if (error != ErrorNoMoreFiles) throw Error(folder, error);
            }
            finally
            {
                FindClose(find);
            }
            return result;
        }

        public static RawSecurityDescriptor GetSecurity(SafeFileHandle handle, uint info, string path)
        {
            uint needed;
            GetKernelObjectSecurity(handle, info, null, 0, out needed);
            byte[] buffer = new byte[needed];
            if (needed == 0 || !GetKernelObjectSecurity(handle, info, buffer, needed, out needed)) throw Error(path);
            return new RawSecurityDescriptor(buffer, 0);
        }

        /// <summary>Sets exactly this descriptor on one item. Nothing is inherited or passed on.</summary>
        public static void SetSecurity(SafeFileHandle handle, uint info, RawSecurityDescriptor security, string path)
        {
            if ((info & DaclInfo) != 0)
            {
                bool isProtected = (security.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
                info |= isProtected ? ProtectedDacl : UnprotectedDacl;
            }
            byte[] buffer = new byte[security.BinaryLength];
            security.GetBinaryForm(buffer, 0);
            if (!SetKernelObjectSecurity(handle, info, buffer)) throw Error(path);
        }

        /// <summary>Gives the item the permissions a new file in the same folder would have.</summary>
        public static void InheritSecurity(SafeFileHandle handle, byte[] owner, string path)
        {
            byte[] emptyAcl = new byte[8];
            new RawAcl(GenericAcl.AclRevision, 0).GetBinaryForm(emptyAcl, 0);
            int error = SetSecurityInfo(handle, 1, OwnerInfo | DaclInfo | UnprotectedDacl, owner, null, emptyAcl, null);
            if (error != 0) throw Error(path, error);
        }

        public static void DeleteFile(string path)
        {
            if (!DeleteFileW(Long(path))) throw Error(path);
        }

        public static void RemoveFolder(string path)
        {
            if (!RemoveDirectoryW(Long(path))) throw Error(path);
        }

        public static void CreateFolder(string path)
        {
            if (!CreateDirectoryW(Long(path), IntPtr.Zero)) throw Error(path);
        }

        public static void SetAttributes(string path, FileAttributes attributes)
        {
            if (!SetFileAttributesW(Long(path), (uint)attributes)) throw Error(path);
        }

        /// <summary>Renames within one drive. Returns only after the change is on disk.</summary>
        public static void Move(string from, string to, bool replace)
        {
            const uint replaceExisting = 1, writeThrough = 8;
            if (!MoveFileExW(Long(from), Long(to), writeThrough | (replace ? replaceExisting : 0))) throw Error(from);
        }

        public static void CopyTimes(SafeFileHandle from, SafeFileHandle to)
        {
            long created, accessed, written;
            if (GetFileTime(from, out created, out accessed, out written)) SetFileTime(to, ref created, ref accessed, ref written);
        }

        public static void Flush(SafeFileHandle handle, string path)
        {
            if (!FlushFileBuffers(handle)) throw Error(path);
        }

        /// <summary>Lets this process (the service) read and set security on any file.</summary>
        public static void SetPrivileges(bool on)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
            try
            {
                foreach (string name in new[] { "SeBackupPrivilege", "SeRestorePrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege" })
                {
                    Privilege privilege = new Privilege { Count = 1, Attributes = on ? 2u : 0 };
                    if (!LookupPrivilegeValueW(null, name, out privilege.Luid)) throw new Win32Exception();
                    bool ok = AdjustTokenPrivileges(token, false, ref privilege, 0, IntPtr.Zero, IntPtr.Zero);
                    int error = Marshal.GetLastWin32Error();
                    if (!ok || error != 0) throw new Win32Exception(error);
                }
            }
            finally
            {
                CloseHandle(token);
            }
        }

        // FILETIME is 4-byte aligned, so the longs need Pack = 4.
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct ByHandleInfo
        {
            public uint Attributes;
            public long Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            public uint Attributes;
            public uint CreatedLow, CreatedHigh, AccessedLow, AccessedHigh, WrittenLow, WrittenHigh;
            public uint SizeHigh, SizeLow, Reserved0, Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct Privilege
        {
            public uint Count;
            public long Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleInfo info);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string path);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetFileAttributesW(string path, uint attributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFullPathNameW(string path, uint length, StringBuilder buffer, IntPtr filePart);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string pattern, out FindData data);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool FindNextFileW(IntPtr find, out FindData data);

        [DllImport("kernel32.dll")]
        private static extern bool FindClose(IntPtr find);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool DeleteFileW(string path);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool RemoveDirectoryW(string path);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateDirectoryW(string path, IntPtr security);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileExW(string from, string to, uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileTime(SafeFileHandle handle, out long created, out long accessed, out long written);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileTime(SafeFileHandle handle, ref long created, ref long accessed, ref long written);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FlushFileBuffers(SafeFileHandle handle);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetKernelObjectSecurity(SafeFileHandle handle, uint info, byte[] buffer, uint length, out uint needed);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetKernelObjectSecurity(SafeFileHandle handle, uint info, byte[] security);

        [DllImport("advapi32.dll")]
        private static extern int SetSecurityInfo(SafeFileHandle handle, int type, uint info, byte[] owner, byte[] group, byte[] dacl, byte[] sacl);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValueW(string system, string name, out long luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref Privilege state, uint length, IntPtr previous, IntPtr needed);
    }
}
