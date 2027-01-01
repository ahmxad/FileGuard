using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace FileGuard.Tests
{
    /// <summary>A real, temporary, non-administrator Windows account.</summary>
    internal sealed class StandardUser : IDisposable
    {
        private const string Password = "Fg!7testUserPw";
        private readonly IntPtr token;

        public string Name { get; }

        public StandardUser()
        {
            Name = "fgtest" + Guid.NewGuid().ToString("N").Substring(0, 8);
            Net("user " + Name + " " + Password + " /add");
            if (!LogonUserW(Name, ".", Password, 2, 0, out token)) throw new Win32Exception();
        }

        public void Run(Action action)
        {
            using (WindowsIdentity.Impersonate(token)) action();
        }

        public void Dispose()
        {
            Native.CloseHandle(token);
            Net("user " + Name + " /delete");
        }

        private static void Net(string arguments)
        {
            using (Process process = Process.Start(new ProcessStartInfo("net.exe", arguments) { UseShellExecute = false, CreateNoWindow = true }))
            {
                process.WaitForExit();
                if (process.ExitCode != 0) throw new InvalidOperationException("net.exe failed. The tests need an administrator prompt.");
            }
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LogonUserW(string user, string domain, string password, int type, int provider, out IntPtr token);
    }
}
