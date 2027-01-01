using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace FileGuard
{
    /// <summary>The Windows switch that records refused file access in the Security log.</summary>
    internal static class AuditPolicy
    {
        private const uint Failure = 2;
        private const uint None = 4;

        // Called by ID, because auditpol.exe uses translated names.
        private static readonly Guid FileSystem = new Guid("0CCE921D-69AE-11D9-BED3-505054503030");

        /// <summary>Turns recording of refused access on or off and returns the previous setting.</summary>
        public static bool RecordFailures(bool on)
        {
            IntPtr buffer;
            if (!AuditQuerySystemPolicy(new[] { FileSystem }, 1, out buffer)) throw new Win32Exception();
            PolicyInfo policy = (PolicyInfo)Marshal.PtrToStructure(buffer, typeof(PolicyInfo));
            AuditFree(buffer);

            bool wasOn = (policy.Setting & Failure) != 0;
            if (wasOn == on) return wasOn;

            uint setting = on ? policy.Setting | Failure : policy.Setting & ~Failure;
            setting &= ~None;
            policy.Setting = setting == 0 ? None : setting;
            if (!AuditSetSystemPolicy(new[] { policy }, 1)) throw new Win32Exception();
            return wasOn;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PolicyInfo
        {
            public Guid Subcategory;
            public uint Setting;
            public Guid Category;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditQuerySystemPolicy(Guid[] subcategories, uint count, out IntPtr policy);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditSetSystemPolicy(PolicyInfo[] policy, uint count);

        [DllImport("advapi32.dll")]
        private static extern void AuditFree(IntPtr buffer);
    }
}
