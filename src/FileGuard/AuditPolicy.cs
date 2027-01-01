using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace FileGuard
{
    /// <summary>The Windows switches that record refused file access in the Security log.</summary>
    internal static class AuditPolicy
    {
        private const uint Failure = 2;
        private const uint None = 4;

        // Set by ID, because auditpol.exe uses translated names. Windows logs a refused open only if both are on.
        private static readonly Guid[] Categories =
        {
            new Guid("0CCE921D-69AE-11D9-BED3-505054503030"), // File System
            new Guid("0CCE9223-69AE-11D9-BED3-505054503030")  // Handle Manipulation
        };

        /// <summary>Turns recording on. Returns what was off before, for <see cref="Disable"/>.</summary>
        public static int Enable()
        {
            return Set(3, true);
        }

        /// <summary>Turns off only what <see cref="Enable"/> turned on.</summary>
        public static void Disable(int changed)
        {
            Set(changed, false);
        }

        private static int Set(int which, bool on)
        {
            int changed = 0;
            for (int i = 0; i < Categories.Length; i++)
            {
                if ((which & (1 << i)) == 0) continue;
                IntPtr buffer;
                if (!AuditQuerySystemPolicy(new[] { Categories[i] }, 1, out buffer)) throw new Win32Exception();
                PolicyInfo policy = (PolicyInfo)Marshal.PtrToStructure(buffer, typeof(PolicyInfo));
                AuditFree(buffer);
                if (((policy.Setting & Failure) != 0) == on) continue;

                uint setting = (on ? policy.Setting | Failure : policy.Setting & ~Failure) & ~None;
                policy.Setting = setting == 0 ? None : setting;
                if (!AuditSetSystemPolicy(new[] { policy }, 1)) throw new Win32Exception();
                changed |= 1 << i;
            }
            return changed;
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
