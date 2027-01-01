using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace FileGuard
{
    /// <summary>A problem the user can understand and act on. The message is shown as it is.</summary>
    internal class GuardException : Exception
    {
        public GuardException(string message) : base(message) { }
    }

    internal static class Paths
    {
        /// <summary>The real path of an existing item, so two spellings of one file always match.</summary>
        public static string Canonical(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 3 || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
                throw new GuardException("This needs to be a full path on a local drive: " + path);
            string full = Native.FullPath(path);
            if (full.Length > 3) full = full.TrimEnd('\\');
            if (full.IndexOf(':', 2) >= 0) throw new GuardException("Alternate data streams are not supported: " + path);
            using (SafeFileHandle handle = Native.Open(full, Native.ReadAttributes, Native.ShareAll))
                return Native.FinalPath(handle, full);
        }

        /// <summary>True if the path is the folder itself or anything below it.</summary>
        public static bool IsWithin(string path, string folder)
        {
            if (string.Equals(path, folder, StringComparison.OrdinalIgnoreCase)) return true;
            return path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        }

        // Path.GetDirectoryName and Path.Combine reject long paths and some valid names on .NET 3.5.
        public static string Parent(string path)
        {
            int slash = path.LastIndexOf('\\');
            return slash <= 2 ? path.Substring(0, 3) : path.Substring(0, slash);
        }

        public static string Name(string path)
        {
            return path.Substring(path.LastIndexOf('\\') + 1);
        }

        public static string Join(string folder, string name)
        {
            return folder.TrimEnd('\\') + "\\" + name;
        }

        public static void CheckName(string name)
        {
            string stem = (name ?? "").Split('.')[0].TrimEnd().ToUpperInvariant();
            bool reserved = stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL"
                || (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && char.IsDigit(stem[3]));
            if (string.IsNullOrEmpty(name) || name.Length > 255 || reserved || name.EndsWith(".") || name.EndsWith(" ")
                || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new GuardException("Windows does not allow this name: " + name);
        }

        /// <summary>Refuses places where read-only files would break Windows or a user account.</summary>
        public static void CheckCanProtect(string path)
        {
            if (path.Length <= 3) throw new GuardException("A whole drive cannot be protected. Choose a folder on it.");

            string volume = Volume(path);
            if (DriveType(volume) != 3 || FileSystem(volume) != "NTFS")
                throw new GuardException("Only internal drives formatted as NTFS can be protected.");

            foreach (string folder in SystemFolders())
            {
                if (IsWithin(path, folder) || IsWithin(folder, path))
                    throw new GuardException("This folder is used by Windows or installed programs and cannot be protected.");
            }
            foreach (string profile in Profiles())
            {
                if (IsWithin(profile, path) || IsWithin(path, Join(profile, "AppData")) || IsWithin(path, Join(profile, "NTUSER.DAT")))
                    throw new GuardException("A whole user account folder cannot be protected. Choose a folder inside it, such as Documents.");
            }
        }

        private static IEnumerable<string> SystemFolders()
        {
            foreach (string name in new[] { "SystemRoot", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432" })
            {
                string value = Environment.GetEnvironmentVariable(name);
                if (!string.IsNullOrEmpty(value)) yield return value;
            }
        }

        private static List<string> Profiles()
        {
            List<string> result = new List<string>();
            using (RegistryKey list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
            {
                foreach (string sid in list.GetSubKeyNames())
                {
                    using (RegistryKey key = list.OpenSubKey(sid))
                    {
                        string path = key.GetValue("ProfileImagePath") as string;
                        if (!string.IsNullOrEmpty(path)) result.Add(path);
                    }
                }
            }
            return result;
        }

        public static string Volume(string path)
        {
            StringBuilder buffer = new StringBuilder(32768);
            if (!GetVolumePathNameW(path, buffer, (uint)buffer.Capacity)) throw Native.Error(path);
            return buffer.ToString();
        }

        private static string FileSystem(string volume)
        {
            StringBuilder name = new StringBuilder(64);
            if (!GetVolumeInformationW(volume, null, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, name, (uint)name.Capacity)) throw Native.Error(volume);
            return name.ToString();
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetDriveTypeW")]
        private static extern uint DriveType(string volume);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumePathNameW(string path, StringBuilder volume, uint length);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeInformationW(string volume, StringBuilder label, uint labelLength, IntPtr serial, IntPtr maxLength, IntPtr flags, StringBuilder fileSystem, uint fileSystemLength);
    }
}
