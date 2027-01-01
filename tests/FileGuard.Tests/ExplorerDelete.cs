using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

namespace FileGuard.Tests
{
    /// <summary>Makes the running Explorer process itself delete a file, as the Delete key does.</summary>
    internal static class ExplorerDelete
    {
        public static void Start(string path)
        {
            if (Process.GetProcessesByName("explorer").Length == 0)
            {
                Process.Start("explorer.exe");
                Thread.Sleep(5000);
            }
            Thread thread = new Thread(() =>
            {
                // The desktop's own automation object lives in explorer.exe, so the work happens there.
                dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
                int window;
                dynamic desktop = shell.Windows().FindWindowSW(0, null, 8 /* desktop */, out window, 1 /* need dispatch */);
                dynamic item = desktop.Document.Application.NameSpace(Path.GetDirectoryName(path)).ParseName(Path.GetFileName(path));
                item.InvokeVerb("delete");
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.IsBackground = true;
            thread.Start();
        }
    }
}
